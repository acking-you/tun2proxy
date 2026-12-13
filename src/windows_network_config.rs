//! Transactional Windows route, interface, and DNS setup.
//!
//! All routing changes use the IP Helper API.  In particular, this module
//! never deletes or rewrites the machine's existing default route.  Traffic is
//! captured with two more-specific `/1` routes, while proxy and user bypasses
//! are installed through the physical route selected before capture begins.
//! IPv4 forwarding is enabled only on the TUN and WSL HNS interfaces that need
//! it, and every changed interface property is restored exactly.

use std::{
    collections::{HashMap, HashSet},
    fmt, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex, Weak, mpsc},
    thread,
    time::{Duration, Instant},
};

use tproxy_config::{IpCidr, TproxyArgs};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, FreeLibrary, HMODULE, NO_ERROR},
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToAlias, ConvertInterfaceLuidToGuid, CreateIpForwardEntry2,
                DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_NAMESERVER, DeleteIpForwardEntry2, FreeMibTable,
                GetBestRoute2, GetIpForwardTable2, GetIpInterfaceEntry, GetIpInterfaceTable, IP_ADDRESS_PREFIX, InitializeIpForwardEntry,
                InitializeIpInterfaceEntry, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, SetIpInterfaceEntry,
            },
            Ndis::{IF_MAX_STRING_SIZE, NET_LUID_LH},
        },
        Networking::WinSock::{
            AF_INET, AF_INET6, AF_UNSPEC, IN_ADDR, IN_ADDR_0, IN6_ADDR, MIB_IPPROTO_NETMGMT, NlroManual, SOCKADDR_IN, SOCKADDR_IN6,
            SOCKADDR_IN6_0, SOCKADDR_INET,
        },
        System::LibraryLoader::{GetProcAddress, LoadLibraryW},
    },
    core::GUID,
};

const CAPTURE_ROUTE_METRIC: u32 = 6;
const BYPASS_ROUTE_METRIC: u32 = 1;
const FORWARDING_RECONCILE_INTERVAL: Duration = Duration::from_secs(1);
const BYPASS_UPDATE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ENDPOINT_ROUTES: usize = 256;
// Commit, rollback and shutdown must be deliverable even during a probe burst.
// A cancelled request retains its slot until the monitor dequeues it.
static ENDPOINT_REQUESTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(128);

#[derive(Debug)]
enum NetworkCommand {
    Stop,
    LeaseEndpoint {
        address: IpAddr,
        reply: tokio::sync::oneshot::Sender<io::Result<Arc<()>>>,
        _slot: tokio::sync::SemaphorePermit<'static>,
    },
    PrepareBypasses {
        addresses: Vec<IpAddr>,
        reply: tokio::sync::oneshot::Sender<io::Result<()>>,
    },
    CommitBypasses,
    RollbackBypasses,
}

/// Adds upstream host routes to a live Windows TUN without recreating its
/// adapter or changing DNS. Routes remain owned by the session until teardown,
/// including old upstreams still used by established connections.
#[derive(Clone, Debug, Default)]
pub struct WindowsRouteBypass {
    sender: Arc<Mutex<Option<mpsc::Sender<NetworkCommand>>>>,
    operation: Arc<tokio::sync::Mutex<()>>,
    physical_egress: Option<tokio::sync::watch::Sender<Option<(u32, u32)>>>,
}

/// A prepared route update. Dropping it rolls back only routes created by this
/// update; committing retains them for the lifetime of the TUN session.
#[derive(Debug)]
pub struct WindowsPreparedBypass {
    sender: mpsc::Sender<NetworkCommand>,
    _operation: tokio::sync::OwnedMutexGuard<()>,
    committed: bool,
}

impl WindowsPreparedBypass {
    pub fn commit(mut self) -> io::Result<()> {
        self.sender
            .send(NetworkCommand::CommitBypasses)
            .map_err(|_| io::Error::new(io::ErrorKind::NotConnected, "TUN route controller has stopped"))?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for WindowsPreparedBypass {
    fn drop(&mut self) {
        if !self.committed {
            // Send before releasing the operation guard so a following update
            // cannot borrow a provisional route that is about to be removed.
            let _ = self.sender.send(NetworkCommand::RollbackBypasses);
        }
    }
}

impl WindowsRouteBypass {
    /// Notify the embedder of physical (IPv4, IPv6) indices before installing
    /// capture routes and on network changes, for binding its carrier sockets.
    pub fn with_physical_egress(mut self, sender: tokio::sync::watch::Sender<Option<(u32, u32)>>) -> Self {
        self.physical_egress = Some(sender);
        self
    }

    pub(crate) fn publish_egress(&self, iface: &crate::direct::BindInterface) {
        if let Some(egress) = &self.physical_egress {
            egress.send_replace(Some((iface.ipv4_index, iface.ipv6_index)));
        }
    }

    fn attach(&self, sender: mpsc::Sender<NetworkCommand>) {
        *self.sender.lock().unwrap_or_else(|error| error.into_inner()) = Some(sender);
    }

    fn monitor(&self) -> io::Result<mpsc::Sender<NetworkCommand>> {
        self.sender
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "TUN route controller is not ready"))
    }

    /// Request a host route for one physical carrier. Keep the returned token
    /// alive through the connection, including a shared QUIC connection's idle
    /// period. Dropping the receiver also cancels an unanswered request.
    ///
    /// Independent of the switch mutex: the switch's own QUIC handshake can
    /// request the very row the pending transaction has just installed.
    pub fn request_endpoint_route(&self, address: IpAddr, reply: tokio::sync::oneshot::Sender<io::Result<Arc<()>>>) -> io::Result<()> {
        let slot = ENDPOINT_REQUESTS
            .try_acquire()
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "TUN endpoint route queue full"))?;
        self.monitor()?
            .send(NetworkCommand::LeaseEndpoint {
                address,
                reply,
                _slot: slot,
            })
            .map_err(|_| io::Error::new(io::ErrorKind::NotConnected, "TUN route controller has stopped"))
    }

    /// Wait for confirmed installation before publishing a new upstream.
    /// Timeout never authorizes the caller to change its endpoint. An OS call
    /// already in progress may finish later; its route is still tracked for
    /// cleanup, but the worker never changes the application's upstream.
    pub async fn add_addresses(&self, addresses: Vec<IpAddr>) -> io::Result<()> {
        self.prepare_addresses(addresses).await?.commit()
    }

    /// Prepare routes for a probe. Keep the returned guard until the endpoint
    /// can be published; cancellation and every error path roll the update back.
    pub async fn prepare_addresses(&self, addresses: Vec<IpAddr>) -> io::Result<WindowsPreparedBypass> {
        let operation = tokio::time::timeout(BYPASS_UPDATE_TIMEOUT, self.operation.clone().lock_owned())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "another TUN bypass preparation is still pending"))?;
        let sender = self.monitor()?;
        let prepared = WindowsPreparedBypass {
            sender: sender.clone(),
            _operation: operation,
            committed: false,
        };
        let (reply, receiver) = tokio::sync::oneshot::channel();
        sender
            .send(NetworkCommand::PrepareBypasses { addresses, reply })
            .map_err(|_| io::Error::new(io::ErrorKind::NotConnected, "TUN route controller has stopped"))?;
        tokio::time::timeout(BYPASS_UPDATE_TIMEOUT, receiver)
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "TUN upstream bypass update exceeded 5 seconds; previous upstream retained",
                )
            })?
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "TUN route worker ended before confirming the upstream bypass",
                )
            })??;
        Ok(prepared)
    }
}

type GetInterfaceDnsSettingsFn = unsafe extern "system" fn(GUID, *mut DNS_INTERFACE_SETTINGS) -> u32;
type SetInterfaceDnsSettingsFn = unsafe extern "system" fn(GUID, *const DNS_INTERFACE_SETTINGS) -> u32;
type FreeInterfaceDnsSettingsFn = unsafe extern "system" fn(*mut DNS_INTERFACE_SETTINGS);

/// The interface DNS APIs were added in Windows 10 version 2004. Loading them
/// dynamically keeps the executable launchable on older Windows releases and
/// turns an unsupported setup request into a useful runtime error instead of
/// a loader-time failure before argument parsing or logging can start.
struct InterfaceDnsApi {
    module: HMODULE,
    get: GetInterfaceDnsSettingsFn,
    set: SetInterfaceDnsSettingsFn,
    free: FreeInterfaceDnsSettingsFn,
}

impl InterfaceDnsApi {
    fn load() -> io::Result<Self> {
        let module = unsafe { LoadLibraryW(wide_string("iphlpapi.dll").as_ptr()) };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }

        let get = unsafe { GetProcAddress(module, c"GetInterfaceDnsSettings".as_ptr().cast()) };
        let set = unsafe { GetProcAddress(module, c"SetInterfaceDnsSettings".as_ptr().cast()) };
        let free = unsafe { GetProcAddress(module, c"FreeInterfaceDnsSettings".as_ptr().cast()) };
        let (Some(get), Some(set), Some(free)) = (get, set, free) else {
            unsafe { FreeLibrary(module) };
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "transactional Windows TUN DNS setup requires Windows 10 version 2004 (build 19041) or newer",
            ));
        };

        // GetProcAddress returns an untyped function address. These casts are
        // kept next to the exact SDK signatures above so their ABI is auditable.
        Ok(Self {
            module,
            get: unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, GetInterfaceDnsSettingsFn>(get) },
            set: unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, SetInterfaceDnsSettingsFn>(set) },
            free: unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, FreeInterfaceDnsSettingsFn>(free) },
        })
    }
}

impl Drop for InterfaceDnsApi {
    fn drop(&mut self) {
        unsafe { FreeLibrary(self.module) };
    }
}

/// An address retained in a route includes the IPv6 scope ID.  Discarding the
/// scope makes link-local physical gateways impossible to delete precisely.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct RouteAddress {
    ip: IpAddr,
    scope_id: u32,
}

impl RouteAddress {
    const fn new(ip: IpAddr) -> Self {
        Self { ip, scope_id: 0 }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct RouteSpec {
    destination: IpAddr,
    prefix_len: u8,
    next_hop: RouteAddress,
    interface_luid: u64,
    metric: u32,
}

impl fmt::Display for RouteSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{} via {} on LUID {:#x}, metric {}",
            self.destination, self.prefix_len, self.next_hop.ip, self.interface_luid, self.metric
        )
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct DnsSnapshot {
    name_servers: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AddOutcome {
    Created,
    Preexisting,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InterfaceRole {
    Tun,
    WslHns,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct InterfaceTarget {
    luid: u64,
    alias: String,
    role: InterfaceRole,
}

impl fmt::Display for InterfaceTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} interface {:?} (LUID {:#x})", self.role, self.alias, self.luid)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct InterfaceSettings {
    forwarding: bool,
    weak_host_send: bool,
    weak_host_receive: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct InterfacePatch {
    forwarding: Option<bool>,
    weak_host_send: Option<bool>,
    weak_host_receive: Option<bool>,
}

impl InterfacePatch {
    const fn is_empty(self) -> bool {
        self.forwarding.is_none() && self.weak_host_send.is_none() && self.weak_host_receive.is_none()
    }

    fn merge_owned(&mut self, patch: Self, before: InterfaceSettings) {
        if patch.forwarding.is_some() && self.forwarding.is_none() {
            self.forwarding = Some(before.forwarding);
        }
        if patch.weak_host_send.is_some() && self.weak_host_send.is_none() {
            self.weak_host_send = Some(before.weak_host_send);
        }
        if patch.weak_host_receive.is_some() && self.weak_host_receive.is_none() {
            self.weak_host_receive = Some(before.weak_host_receive);
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct InterfaceSnapshot {
    target: InterfaceTarget,
    before: InterfaceSettings,
    restore: InterfacePatch,
}

trait NetworkOperations {
    fn interface_luid(&mut self, alias: &str) -> io::Result<u64>;
    fn best_route(&mut self, destination: IpAddr) -> io::Result<(u64, RouteAddress)>;
    fn physical_routes(&mut self) -> io::Result<Vec<(RouteSpec, u32)>>;
    fn create_route(&mut self, route: &RouteSpec) -> io::Result<AddOutcome>;
    fn delete_route(&mut self, route: &RouteSpec) -> io::Result<()>;
    fn wsl_hns_interfaces(&mut self) -> io::Result<Vec<InterfaceTarget>>;
    fn interface_settings(&mut self, interface_luid: u64) -> io::Result<InterfaceSettings>;
    fn apply_interface_patch(&mut self, interface_luid: u64, patch: InterfacePatch) -> io::Result<()>;
    fn snapshot_dns(&mut self, interface_luid: u64) -> io::Result<DnsSnapshot>;
    fn set_dns(&mut self, interface_luid: u64, name_servers: Option<&str>) -> io::Result<()>;
}

#[derive(Debug)]
struct InstallRecord {
    tun_luid: u64,
    dns_before: DnsSnapshot,
    dns_changed: bool,
    owned_routes: Vec<RouteSpec>,
    // Required bypasses survive borrowing a preexisting row. Only owned_routes
    // grants permission to delete a row during recovery or teardown.
    desired_bypasses: Vec<RouteSpec>,
    // Only transient host routes have a weak token. Permanent upstreams and
    // user bypasses have no entry, even when borrowed by an active carrier.
    endpoint_leases: HashMap<IpAddr, Weak<()>>,
    interface_snapshots: Arc<Mutex<Vec<InterfaceSnapshot>>>,
    removed: bool,
}

#[derive(Debug, Default)]
struct PreparedBypasses {
    added: Vec<RouteSpec>,
    desired: Vec<RouteSpec>,
}

#[derive(Debug)]
struct InterfaceMonitor {
    stop: mpsc::Sender<NetworkCommand>,
    thread: Option<thread::JoinHandle<()>>,
}

impl InterfaceMonitor {
    fn start(tun_target: InterfaceTarget, record: Arc<Mutex<InstallRecord>>) -> io::Result<Self> {
        let (stop, receiver) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("tun2proxy-windows-interface-monitor".into())
            .spawn(move || {
                let mut pending = None;
                let mut rollback_routes = Vec::<RouteSpec>::new();
                let mut next_refresh = Instant::now() + FORWARDING_RECONCILE_INTERVAL;
                loop {
                    // A continuous stream of dials must not starve cleanup.
                    let remaining = next_refresh.saturating_duration_since(Instant::now());
                    let command = if remaining.is_zero() {
                        Err(mpsc::RecvTimeoutError::Timeout)
                    } else {
                        receiver.recv_timeout(remaining)
                    };
                    match command {
                        Ok(NetworkCommand::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Ok(NetworkCommand::LeaseEndpoint { address, reply, .. }) => {
                            if reply.is_closed() {
                                continue;
                            }
                            let mut operations = IpHelperOperations;
                            let mut record = record.lock().unwrap_or_else(|error| error.into_inner());
                            let result = if rollback_routes.iter().any(|route| route.is_host(address)) {
                                Err(io::Error::new(io::ErrorKind::WouldBlock, "endpoint route cleanup still pending"))
                            } else {
                                lease_endpoint(&mut operations, &mut record, address)
                            };
                            let _ = reply.send(result);
                        }
                        Ok(NetworkCommand::PrepareBypasses { addresses, reply }) => {
                            // Expired requests queued behind an OS operation must
                            // not start another network mutation.
                            if reply.is_closed() {
                                continue;
                            }
                            let mut operations = IpHelperOperations;
                            let mut record = record.lock().unwrap_or_else(|error| error.into_inner());
                            rollback_upstream_bypasses(&mut operations, &mut record, &mut rollback_routes);
                            let result = if rollback_routes.is_empty() {
                                let update = pending.insert(PreparedBypasses::default());
                                add_upstream_bypasses(&mut operations, &mut record, &addresses, update)
                            } else {
                                Err(io::Error::other(
                                    "previous upstream bypass rollback is still pending; retry after cleanup",
                                ))
                            };
                            let _ = reply.send(result);
                        }
                        Ok(NetworkCommand::CommitBypasses) => {
                            if let Some(update) = pending.take() {
                                let mut record = record.lock().unwrap_or_else(|error| error.into_inner());
                                commit_upstream_bypasses(&mut record, update);
                            }
                        }
                        Ok(NetworkCommand::RollbackBypasses) => {
                            if let Some(update) = pending.take() {
                                rollback_routes.extend(update.added);
                            }
                            let mut operations = IpHelperOperations;
                            let mut record = record.lock().unwrap_or_else(|error| error.into_inner());
                            rollback_upstream_bypasses(&mut operations, &mut record, &mut rollback_routes);
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            let mut operations = IpHelperOperations;
                            let mut record = record.lock().unwrap_or_else(|error| error.into_inner());
                            expire_endpoints(&mut record, pending.as_ref(), &mut rollback_routes);
                            if let Err(error) = reconcile_interface_settings(&mut operations, &tun_target, &record.interface_snapshots) {
                                log::warn!("Could not reconcile Windows TUN/WSL forwarding settings; retrying: {error}");
                            }
                            rollback_upstream_bypasses(&mut operations, &mut record, &mut rollback_routes);
                            // A probe owns provisional rows until its decision.
                            // Do not replace those rows during that short window.
                            if pending.is_none()
                                && let Err(error) = reconcile_bypass_routes(&mut operations, &mut record)
                            {
                                log::debug!("Could not refresh physical bypass routes; retrying: {error}");
                            }
                            next_refresh = Instant::now() + FORWARDING_RECONCILE_INTERVAL;
                        }
                    }
                }
            })
            .map_err(|error| contextual_error("start the Windows TUN/WSL forwarding monitor", error))?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    fn stop(&mut self) {
        let _ = self.stop.send(NetworkCommand::Stop);
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            log::error!("Windows TUN/WSL forwarding monitor panicked during shutdown");
        }
    }
}

/// Owns exactly the Windows network rows installed for one TUN session.
///
/// `Drop` is intentionally synchronous: cleanup must still run if the async
/// forwarding task exits with an error or its future is cancelled.
#[derive(Debug)]
pub(crate) struct WindowsNetworkConfig {
    record: Arc<Mutex<InstallRecord>>,
    interface_monitor: Option<InterfaceMonitor>,
}

impl WindowsNetworkConfig {
    pub(crate) fn attach_upstream_bypass(&self, controller: &WindowsRouteBypass) {
        if let Some(monitor) = &self.interface_monitor {
            controller.attach(monitor.stop.clone());
        }
    }

    pub(crate) fn install(args: &TproxyArgs) -> io::Result<Self> {
        let mut operations = IpHelperOperations;
        let record = Arc::new(Mutex::new(install_transaction(&mut operations, args)?));
        let interface_monitor = if args.ipv4_default_route {
            let target = InterfaceTarget {
                luid: record.lock().unwrap_or_else(|error| error.into_inner()).tun_luid,
                alias: args.tun_name.clone(),
                role: InterfaceRole::Tun,
            };
            match InterfaceMonitor::start(target, Arc::clone(&record)) {
                Ok(monitor) => Some(monitor),
                Err(error) => {
                    return Err(rollback_after_setup_failure(
                        &mut operations,
                        &mut record.lock().unwrap_or_else(|error| error.into_inner()),
                        error,
                    ));
                }
            }
        } else {
            None
        };
        Ok(Self { record, interface_monitor })
    }

    pub(crate) fn remove(mut self) -> io::Result<()> {
        self.stop_interface_monitor();
        let mut operations = IpHelperOperations;
        cleanup_transaction(&mut operations, &mut self.record.lock().unwrap_or_else(|error| error.into_inner()))
    }

    fn stop_interface_monitor(&mut self) {
        if let Some(mut monitor) = self.interface_monitor.take() {
            monitor.stop();
        }
    }
}

impl Drop for WindowsNetworkConfig {
    fn drop(&mut self) {
        self.stop_interface_monitor();
        if self.record.lock().unwrap_or_else(|error| error.into_inner()).removed {
            return;
        }
        log::warn!("Windows network configuration guard dropped before explicit teardown; restoring owned settings now");
        let mut operations = IpHelperOperations;
        if let Err(error) = cleanup_transaction(&mut operations, &mut self.record.lock().unwrap_or_else(|error| error.into_inner())) {
            log::error!("Failed to fully restore Windows TUN network configuration during drop: {error}");
        }
    }
}

fn install_transaction<O: NetworkOperations>(operations: &mut O, args: &TproxyArgs) -> io::Result<InstallRecord> {
    log::info!(
        "Preparing transactional Windows TUN setup for adapter {:?}; existing default routes will be preserved",
        args.tun_name
    );

    let tun_luid = operations.interface_luid(&args.tun_name).map_err(|error| {
        contextual_error(
            "resolve the TUN adapter through ConvertInterfaceAliasToLuid; the adapter may not be ready or its name may conflict",
            error,
        )
    })?;
    let dns_before = operations
        .snapshot_dns(tun_luid)
        .map_err(|error| contextual_error("snapshot the TUN adapter DNS configuration before changing it", error))?;

    // Resolve every physical path before adding capture routes.  Looking it up
    // afterwards can select the TUN itself and create a forwarding loop.
    let mut bypass_cidrs = args.bypass_ips.clone();
    let proxy_ip = args.proxy_addr.ip();
    if !tproxy_config::is_private_ip(proxy_ip) && !bypass_cidrs.iter().any(|cidr| cidr.contains(&proxy_ip)) {
        let proxy_host = IpCidr::new_host(proxy_ip);
        log::info!("Automatically excluding remote proxy {proxy_host} from TUN capture to prevent a routing loop");
        bypass_cidrs.push(proxy_host);
    }

    let mut planned = Vec::with_capacity(bypass_cidrs.len() + 3);
    let mut unique = HashSet::new();
    for cidr in bypass_cidrs {
        if !unique.insert(cidr) {
            log::debug!("Skipping duplicate Windows bypass route {cidr}");
            continue;
        }
        if cidr.is_ipv4() && cidr.network_length() <= 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Windows bypass {cidr} is too broad for the two /1 TUN capture routes; use prefixes longer than /1"),
            ));
        }
        let destination = cidr.first_address();
        let probe = if destination.is_unspecified() {
            match destination {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V6(_) => "2606:4700:4700::1111".parse().expect("constant IPv6 address"),
            }
        } else {
            destination
        };
        let (physical_luid, next_hop) = operations.best_route(probe).map_err(|error| {
            contextual_error(
                &format!("resolve the physical route for bypass {cidr} before enabling TUN capture"),
                error,
            )
        })?;
        if physical_luid == tun_luid {
            return Err(io::Error::other(format!(
                "Bypass {cidr} resolves back to TUN adapter {:?}; remove stale TUN routes or choose a non-conflicting destination before retrying",
                args.tun_name
            )));
        }
        let route = RouteSpec {
            destination,
            prefix_len: cidr.network_length(),
            next_hop,
            interface_luid: physical_luid,
            metric: BYPASS_ROUTE_METRIC,
        };
        log::info!("Planned physical bypass route: {route}");
        planned.push(route);
    }

    if args.ipv4_default_route {
        let gateway = RouteAddress::new(args.tun_gateway);
        if !gateway.ip.is_ipv4() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Windows IPv4 capture requires an IPv4 TUN gateway, got {}", gateway.ip),
            ));
        }
        // Keep an owned 0/0 row as well as the two /1 capture rows. Ordinary
        // host traffic follows the more-specific /1 rows, while forwarding
        // consumers such as WSL HNS NAT select their egress from actual
        // default-route rows when they initialize. The physical 0/0 remains
        // untouched and becomes effective again when this exact TUN row is
        // removed.
        planned.extend([
            RouteSpec {
                destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                prefix_len: 0,
                next_hop: gateway,
                interface_luid: tun_luid,
                metric: CAPTURE_ROUTE_METRIC,
            },
            RouteSpec {
                destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                prefix_len: 1,
                next_hop: gateway,
                interface_luid: tun_luid,
                metric: CAPTURE_ROUTE_METRIC,
            },
            RouteSpec {
                destination: IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)),
                prefix_len: 1,
                next_hop: gateway,
                interface_luid: tun_luid,
                metric: CAPTURE_ROUTE_METRIC,
            },
        ]);
    }
    if args.ipv6_default_route {
        log::warn!(
            "IPv6 TUN capture was requested, but this Windows adapter is configured with only an IPv4 gateway; preserving the existing IPv6 routes"
        );
    }

    let mut record = InstallRecord {
        tun_luid,
        dns_before,
        dns_changed: false,
        owned_routes: Vec::with_capacity(planned.len()),
        desired_bypasses: planned.iter().filter(|route| route.interface_luid != tun_luid).cloned().collect(),
        endpoint_leases: HashMap::new(),
        interface_snapshots: Arc::new(Mutex::new(Vec::new())),
        removed: false,
    };

    if args.ipv4_default_route {
        let tun_target = InterfaceTarget {
            luid: tun_luid,
            alias: args.tun_name.clone(),
            role: InterfaceRole::Tun,
        };
        if let Err(error) = reconcile_interface_settings(operations, &tun_target, &record.interface_snapshots) {
            let setup_error = contextual_error("enable transactional IPv4 forwarding for Windows TUN and WSL HNS interfaces", error);
            return Err(rollback_after_setup_failure(operations, &mut record, setup_error));
        }
    }

    for route in planned {
        log::debug!("Creating Windows route with CreateIpForwardEntry2: {route}");
        match operations.create_route(&route) {
            Ok(AddOutcome::Created) => {
                log::info!("Installed Windows route owned by this TUN session: {route}");
                record.owned_routes.push(route);
            }
            Ok(AddOutcome::Preexisting) => {
                // Never claim an existing row: teardown must not delete routes
                // that this process did not create.
                log::warn!("Required Windows route already existed and will not be removed on teardown: {route}");
            }
            Err(error) => {
                let setup_error = contextual_error(&format!("create Windows route {route}"), error);
                return Err(rollback_after_setup_failure(operations, &mut record, setup_error));
            }
        }
    }

    record.dns_changed = true;
    // Point Windows at the DNS endpoint inside the TUN.  The userspace stack
    // then applies the selected direct/over-TCP/virtual DNS strategy.  Setting
    // a public resolver here would let Windows route DNS independently of that
    // strategy and is especially fragile with Fake-IP mode.
    if let Err(error) = operations.set_dns(tun_luid, Some(&args.tun_gateway.to_string())) {
        let setup_error = contextual_error(
            &format!("set DNS server {} on TUN adapter {:?}", args.tun_gateway, args.tun_name),
            error,
        );
        return Err(rollback_after_setup_failure(operations, &mut record, setup_error));
    }
    log::info!(
        "Windows TUN setup committed: {} owned route(s), {} tracked interface(s), DNS {}; original default routes remain untouched",
        record.owned_routes.len(),
        lock_interface_snapshots(&record.interface_snapshots).len(),
        args.tun_gateway
    );
    Ok(record)
}

fn reconcile_interface_settings<O: NetworkOperations>(
    operations: &mut O,
    tun_target: &InterfaceTarget,
    snapshots: &Arc<Mutex<Vec<InterfaceSnapshot>>>,
) -> io::Result<()> {
    let mut targets = vec![tun_target.clone()];
    targets.extend(operations.wsl_hns_interfaces()?);

    let mut unique = HashSet::new();
    for target in targets {
        if !unique.insert(target.luid) {
            continue;
        }

        let current = match operations.interface_settings(target.luid) {
            Ok(settings) => settings,
            Err(error) if is_missing_interface_error(&error) && target.role == InterfaceRole::WslHns => {
                log::debug!("WSL HNS interface disappeared before forwarding could be reconciled: {target}");
                continue;
            }
            Err(error) => return Err(contextual_error(&format!("read IPv4 settings for {target}"), error)),
        };
        let required = required_interface_patch(target.role, current);

        let mut snapshots = lock_interface_snapshots(snapshots);
        let index = snapshots.iter().position(|snapshot| snapshot.target.luid == target.luid);
        let snapshot_index = match index {
            Some(index) => index,
            None => {
                snapshots.push(InterfaceSnapshot {
                    target: target.clone(),
                    before: current,
                    restore: InterfacePatch::default(),
                });
                snapshots.len() - 1
            }
        };
        if required.is_empty() {
            continue;
        }

        let snapshot = &mut snapshots[snapshot_index];
        snapshot.restore.merge_owned(required, snapshot.before);
        log::info!("Enabling required IPv4 forwarding settings on {target}: {required:?}");
        operations
            .apply_interface_patch(target.luid, required)
            .map_err(|error| contextual_error(&format!("enable IPv4 forwarding settings on {target}"), error))?;
    }
    Ok(())
}

fn required_interface_patch(role: InterfaceRole, current: InterfaceSettings) -> InterfacePatch {
    let forwarding = (!current.forwarding).then_some(true);
    match role {
        InterfaceRole::Tun => InterfacePatch {
            forwarding,
            weak_host_send: (!current.weak_host_send).then_some(true),
            weak_host_receive: (!current.weak_host_receive).then_some(true),
        },
        InterfaceRole::WslHns => InterfacePatch {
            forwarding,
            ..Default::default()
        },
    }
}

fn lock_interface_snapshots(snapshots: &Arc<Mutex<Vec<InterfaceSnapshot>>>) -> std::sync::MutexGuard<'_, Vec<InterfaceSnapshot>> {
    snapshots.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn rollback_after_setup_failure<O: NetworkOperations>(operations: &mut O, record: &mut InstallRecord, setup_error: io::Error) -> io::Error {
    log::error!("Windows TUN setup failed; rolling back every change made by this transaction: {setup_error}");
    match cleanup_transaction(operations, record) {
        Ok(()) => setup_error,
        Err(first_rollback_error) => {
            // Failed rows and DNS state remain in `record`, so a transient IP
            // Helper failure can be retried without touching anything that the
            // first attempt already removed successfully.
            log::warn!("Initial Windows TUN rollback was incomplete; retrying the remaining owned changes once: {first_rollback_error}");
            match cleanup_transaction(operations, record) {
                Ok(()) => {
                    log::info!("Windows TUN rollback retry removed all remaining owned changes");
                    setup_error
                }
                Err(second_rollback_error) => io::Error::other(format!(
                    "{setup_error}; first rollback attempt reported: {first_rollback_error}; retry reported: {second_rollback_error}"
                )),
            }
        }
    }
}

fn cleanup_transaction<O: NetworkOperations>(operations: &mut O, record: &mut InstallRecord) -> io::Result<()> {
    if record.removed {
        log::debug!("Windows TUN network configuration was already removed; skipping duplicate teardown");
        return Ok(());
    }

    let mut failures = Vec::new();
    let mut failed_routes = Vec::new();
    for route in std::mem::take(&mut record.owned_routes).into_iter().rev() {
        log::debug!("Deleting exact Windows route owned by this TUN session: {route}");
        if let Err(error) = operations.delete_route(&route) {
            log::error!("Could not delete owned Windows route {route}: {error}");
            failures.push(format!("delete route {route}: {error}"));
            failed_routes.push(route);
        } else {
            log::info!("Removed owned Windows route: {route}");
        }
    }
    // Preserve installation order so a later retry still tears down in exact
    // reverse order.  Crucially, failed rows remain owned instead of being
    // forgotten and left on the machine until reboot.
    failed_routes.reverse();
    record.owned_routes = failed_routes;

    if record.dns_changed {
        log::debug!("Restoring previous DNS settings on TUN interface LUID {:#x}", record.tun_luid);
        if let Err(error) = operations.set_dns(record.tun_luid, record.dns_before.name_servers.as_deref()) {
            log::error!("Could not restore TUN adapter DNS settings: {error}");
            failures.push(format!("restore TUN DNS: {error}"));
        } else {
            log::info!("Restored previous TUN adapter DNS settings");
        }
        if failures.last().is_none_or(|failure| !failure.starts_with("restore TUN DNS:")) {
            record.dns_changed = false;
        }
    }

    let mut interface_snapshots = lock_interface_snapshots(&record.interface_snapshots);
    let mut failed_snapshots = Vec::new();
    for snapshot in std::mem::take(&mut *interface_snapshots).into_iter().rev() {
        if snapshot.restore.is_empty() {
            continue;
        }
        log::debug!(
            "Restoring exact IPv4 interface settings changed by this TUN session on {}: {:?}",
            snapshot.target,
            snapshot.restore
        );
        match operations.apply_interface_patch(snapshot.target.luid, snapshot.restore) {
            Ok(()) => {
                log::info!("Restored previous IPv4 interface settings on {}", snapshot.target);
            }
            Err(error) if is_missing_interface_error(&error) && snapshot.target.role == InterfaceRole::WslHns => {
                log::debug!("WSL HNS interface was already removed during teardown: {}", snapshot.target);
            }
            Err(error) => {
                log::error!("Could not restore IPv4 interface settings on {}: {error}", snapshot.target);
                failures.push(format!("restore IPv4 settings on {}: {error}", snapshot.target));
                failed_snapshots.push(snapshot);
            }
        }
    }
    failed_snapshots.reverse();
    *interface_snapshots = failed_snapshots;
    drop(interface_snapshots);

    if failures.is_empty() {
        record.removed = true;
        log::info!("Windows TUN network teardown restored owned routes, interface settings, and DNS");
        Ok(())
    } else {
        record.removed = false;
        Err(io::Error::other(failures.join("; ")))
    }
}

fn contains_destination(route: &RouteSpec, destination: IpAddr) -> bool {
    match (route.destination, destination) {
        (IpAddr::V4(network), IpAddr::V4(ip)) if route.prefix_len <= 32 => {
            let mask = u32::MAX.checked_shl(u32::from(32 - route.prefix_len)).unwrap_or(0);
            u32::from(network) & mask == u32::from(ip) & mask
        }
        (IpAddr::V6(network), IpAddr::V6(ip)) if route.prefix_len <= 128 => {
            let mask = u128::MAX.checked_shl(u32::from(128 - route.prefix_len)).unwrap_or(0);
            u128::from(network) & mask == u128::from(ip) & mask
        }
        _ => false,
    }
}

fn select_physical_route<'a>(
    routes: &'a [(RouteSpec, u32)],
    destination: IpAddr,
    tun_luid: u64,
    owned: &[RouteSpec],
) -> Option<&'a RouteSpec> {
    routes
        .iter()
        .filter(|(route, _)| route.interface_luid != tun_luid && !owned.contains(route) && contains_destination(route, destination))
        .min_by_key(|(route, metric)| (std::cmp::Reverse(route.prefix_len), u64::from(route.metric) + u64::from(*metric)))
        .map(|(route, _)| route)
}

fn reconcile_bypass_routes<O: NetworkOperations>(operations: &mut O, record: &mut InstallRecord) -> io::Result<()> {
    let routes = operations.physical_routes()?;
    for desired in &mut record.desired_bypasses {
        let Some(physical) = select_physical_route(&routes, desired.destination, record.tun_luid, &record.owned_routes) else {
            // Offline is not permission to remove the loop barrier or capture routes.
            continue;
        };
        let new = RouteSpec {
            interface_luid: physical.interface_luid,
            next_hop: physical.next_hop,
            ..desired.clone()
        };
        // Install first, then retire only a row this session owns. Keep both
        // ownership records if deletion fails, so teardown can retry safely.
        if !routes.iter().any(|(route, _)| route == &new)
            && operations.create_route(&new)? == AddOutcome::Created
            && !record.owned_routes.contains(&new)
        {
            record.owned_routes.push(new.clone());
        }
        *desired = new;
        let mut index = 0;
        while index < record.owned_routes.len() {
            let old = &record.owned_routes[index];
            if old.interface_luid != record.tun_luid
                && old.destination == desired.destination
                && old.prefix_len == desired.prefix_len
                && old != desired
            {
                operations.delete_route(old)?;
                log::info!("Physical bypass route refreshed after network change: {old} -> {desired}");
                record.owned_routes.remove(index);
            } else {
                index += 1;
            }
        }
    }
    Ok(())
}

fn add_upstream_bypasses<O: NetworkOperations>(
    operations: &mut O,
    record: &mut InstallRecord,
    addresses: &[IpAddr],
    update: &mut PreparedBypasses,
) -> io::Result<()> {
    if record.removed {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "TUN network configuration has been removed",
        ));
    }
    let routes = operations.physical_routes()?;
    let mut planned = Vec::new();
    for &destination in addresses {
        if destination.is_loopback() || destination.is_unspecified() {
            continue;
        }
        let physical = select_physical_route(&routes, destination, record.tun_luid, &record.owned_routes).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                format!("no physical route for upstream {destination}"),
            )
        })?;
        let route = RouteSpec {
            destination,
            prefix_len: if destination.is_ipv4() { 32 } else { 128 },
            next_hop: physical.next_hop,
            interface_luid: physical.interface_luid,
            metric: BYPASS_ROUTE_METRIC,
        };
        if !planned.contains(&route) {
            planned.push(route);
        }
    }
    // Do not retire old upstreams: established TCP/UDP associations still use
    // them. Track every successful addition even if a later address fails, so
    // teardown can remove it without ever touching borrowed or capture routes.
    for route in planned {
        if operations
            .create_route(&route)
            .map_err(|error| contextual_error(&format!("install live upstream bypass {route}"), error))?
            == AddOutcome::Created
            && !record.owned_routes.contains(&route)
        {
            record.owned_routes.push(route.clone());
            update.added.push(route.clone());
        }
        log::info!("Live upstream physical bypass confirmed: {route}");
        update.desired.push(route);
    }
    Ok(())
}

impl RouteSpec {
    fn is_host(&self, address: IpAddr) -> bool {
        self.destination == address && self.prefix_len == if address.is_ipv4() { 32 } else { 128 }
    }
}

fn lease_endpoint<O: NetworkOperations>(operations: &mut O, record: &mut InstallRecord, address: IpAddr) -> io::Result<Arc<()>> {
    let ip = address.to_canonical();
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip == Ipv4Addr::BROADCAST {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "expected a unicast proxy endpoint"));
    }
    if record.removed {
        return Err(io::Error::new(io::ErrorKind::NotConnected, "TUN has stopped"));
    }
    let token = record.endpoint_leases.get(&address).and_then(Weak::upgrade);
    let interface = if let Some(route) = record.desired_bypasses.iter().find(|route| route.is_host(address)) {
        route.interface_luid
    } else {
        if record.endpoint_leases.len() >= MAX_ENDPOINT_ROUTES {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "too many concurrent TUN endpoint routes"));
        }
        // Exactly one address, never the entire catalogue or DNS answer set.
        let mut update = PreparedBypasses::default();
        add_upstream_bypasses(operations, record, &[address], &mut update)?;
        let route = update
            .desired
            .pop()
            .ok_or_else(|| io::Error::other("missing physical endpoint route"))?;
        let interface = route.interface_luid;
        record.desired_bypasses.push(route);
        record.endpoint_leases.insert(address, Weak::new());
        interface
    };
    // A more preferred conflicting route can win even after a successful
    // CreateIpForwardEntry2. Never authorize an unbound connect in that case.
    let (selected, _) = operations.best_route(address)?;
    if selected == record.tun_luid || selected != interface {
        return Err(io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "physical endpoint route did not win",
        ));
    }
    Ok(token.unwrap_or_else(|| {
        let token = Arc::new(());
        if let Some(weak) = record.endpoint_leases.get_mut(&address) {
            *weak = Arc::downgrade(&token);
        }
        token
    }))
}

fn expire_endpoints(record: &mut InstallRecord, pending: Option<&PreparedBypasses>, rollback: &mut Vec<RouteSpec>) {
    record.endpoint_leases.retain(|&address, lease| {
        if lease.strong_count() != 0 || pending.is_some_and(|update| update.desired.iter().any(|route| route.is_host(address))) {
            return true;
        }
        record.desired_bypasses.retain(|route| !route.is_host(address));
        // Refresh may have left a previous gateway's row pending removal.
        // Delete only owned host rows, never a borrowed or a capture route.
        rollback.extend(record.owned_routes.iter().filter(|route| route.is_host(address)).cloned());
        false
    });
}

fn commit_upstream_bypasses(record: &mut InstallRecord, update: PreparedBypasses) {
    for route in update.desired {
        record.endpoint_leases.remove(&route.destination);
        if let Some(desired) = record
            .desired_bypasses
            .iter_mut()
            .find(|old| old.destination == route.destination && old.prefix_len == route.prefix_len)
        {
            *desired = route;
        } else {
            record.desired_bypasses.push(route);
        }
    }
}

fn rollback_upstream_bypasses<O: NetworkOperations>(operations: &mut O, record: &mut InstallRecord, routes: &mut Vec<RouteSpec>) {
    // A parallel dial may have borrowed a switch's provisional row. In that
    // case its lease owns retirement, even if the switch was cancelled.
    routes.retain(|route| !record.desired_bypasses.contains(route));
    routes.retain(|route| match operations.delete_route(route) {
        Ok(()) => {
            record.owned_routes.retain(|owned| owned != route);
            log::info!("Rolled back provisional upstream bypass: {route}");
            false
        }
        Err(error) => {
            log::warn!("Could not roll back provisional upstream bypass {route}; retaining ownership and retrying: {error}");
            true
        }
    });
}

fn physical_route_metric(route: &MIB_IPFORWARD_ROW2, iface: &MIB_IPINTERFACE_ROW) -> Option<u32> {
    (iface.Connected
        && !(iface.DisableDefaultRoutes && route.DestinationPrefix.PrefixLength == 0)
        && route.ValidLifetime != 0
        && !route.Loopback)
        .then_some(iface.Metric)
}

pub(crate) fn physical_default_interface(tun_name: Option<&str>, candidates: &[u32]) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToIndex;
    let mut operations = IpHelperOperations;
    let tun_luid = tun_name.and_then(|name| operations.interface_luid(name).ok()).unwrap_or(0);
    let mut routes = operations.physical_routes().ok()?;
    routes.retain(|(route, _)| {
        let luid = NET_LUID_LH {
            Value: route.interface_luid,
        };
        let mut index = 0;
        // SAFETY: input LUID comes from the OS snapshot and output is writable.
        (unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) }) == NO_ERROR && candidates.contains(&index)
    });
    let route = select_physical_route(&routes, IpAddr::V4(Ipv4Addr::UNSPECIFIED), tun_luid, &[])?;
    let luid = NET_LUID_LH {
        Value: route.interface_luid,
    };
    let mut index = 0;
    win32_result(unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) }).ok()?;
    Some(index)
}

fn contextual_error(context: &str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("Failed to {context}: {error}"))
}

struct IpHelperOperations;

struct MibTable(*mut std::ffi::c_void);

impl Drop for MibTable {
    fn drop(&mut self) {
        // Both table APIs transfer this allocation to the caller.
        unsafe { FreeMibTable(self.0) };
    }
}

impl NetworkOperations for IpHelperOperations {
    fn interface_luid(&mut self, alias: &str) -> io::Result<u64> {
        let alias = wide_string(alias);
        let mut luid = NET_LUID_LH::default();
        let status = unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) };
        win32_result(status)?;
        Ok(unsafe { luid.Value })
    }

    fn best_route(&mut self, destination: IpAddr) -> io::Result<(u64, RouteAddress)> {
        let destination = sockaddr(destination, 0);
        let mut route = MIB_IPFORWARD_ROW2::default();
        let mut source = SOCKADDR_INET::default();
        let status = unsafe { GetBestRoute2(std::ptr::null(), 0, std::ptr::null(), &destination, 0, &mut route, &mut source) };
        win32_result(status)?;
        let luid = unsafe { route.InterfaceLuid.Value };
        let next_hop = route_address(&route.NextHop)?;
        log::debug!(
            "GetBestRoute2 selected physical interface LUID {luid:#x}, next hop {} for {}",
            next_hop.ip,
            route_address(&destination)?.ip
        );
        Ok((luid, next_hop))
    }

    fn physical_routes(&mut self) -> io::Result<Vec<(RouteSpec, u32)>> {
        let mut table = std::ptr::null_mut();
        win32_result(unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) })?;
        if table.is_null() {
            return Err(io::Error::other("GetIpForwardTable2 returned a null table"));
        }
        let _table = MibTable(table.cast());
        // Borrow the OS rows until the guard releases them, including on errors.
        let rows = unsafe {
            let table_ref = &*table;
            std::slice::from_raw_parts(table_ref.Table.as_ptr(), table_ref.NumEntries as usize)
        };
        let mut interfaces = HashMap::new();
        let mut routes = Vec::new();
        for row in rows {
            let luid = unsafe { row.InterfaceLuid.Value };
            let family = unsafe { row.DestinationPrefix.Prefix.si_family };
            let iface = interfaces.entry((luid, family)).or_insert_with(|| {
                let mut iface = MIB_IPINTERFACE_ROW::default();
                unsafe { InitializeIpInterfaceEntry(&mut iface) };
                iface.Family = family;
                iface.InterfaceLuid = NET_LUID_LH { Value: luid };
                let status = unsafe { GetIpInterfaceEntry(&mut iface) };
                (status == NO_ERROR).then_some(iface)
            });
            let Some(metric) = iface.as_ref().and_then(|iface| physical_route_metric(row, iface)) else {
                continue;
            };
            routes.push((
                RouteSpec {
                    destination: route_address(&row.DestinationPrefix.Prefix)?.ip,
                    prefix_len: row.DestinationPrefix.PrefixLength,
                    next_hop: route_address(&row.NextHop)?,
                    interface_luid: luid,
                    metric: row.Metric,
                },
                metric,
            ));
        }
        Ok(routes)
    }

    fn create_route(&mut self, route: &RouteSpec) -> io::Result<AddOutcome> {
        let row = route_row(route);
        let status = unsafe { CreateIpForwardEntry2(&row) };
        if status == ERROR_OBJECT_ALREADY_EXISTS {
            return Ok(AddOutcome::Preexisting);
        }
        win32_result(status)?;
        Ok(AddOutcome::Created)
    }

    fn delete_route(&mut self, route: &RouteSpec) -> io::Result<()> {
        let row = route_row(route);
        let status = unsafe { DeleteIpForwardEntry2(&row) };
        if status == ERROR_NOT_FOUND {
            log::debug!("Owned route was already absent during idempotent teardown: {route}");
            return Ok(());
        }
        win32_result(status)
    }

    fn wsl_hns_interfaces(&mut self) -> io::Result<Vec<InterfaceTarget>> {
        let mut table = std::ptr::null_mut();
        let status = unsafe { GetIpInterfaceTable(AF_INET, &mut table) };
        win32_result(status)?;
        if table.is_null() {
            return Err(io::Error::other("GetIpInterfaceTable returned a null IPv4 interface table"));
        }
        let _table = MibTable(table.cast());

        let mut targets = Vec::new();
        let table_ref = unsafe { &*table };
        let rows = unsafe { std::slice::from_raw_parts(table_ref.Table.as_ptr(), table_ref.NumEntries as usize) };
        for row in rows {
            let luid = unsafe { row.InterfaceLuid.Value };
            let alias = match interface_alias(luid) {
                Ok(alias) => alias,
                Err(error) => {
                    log::debug!("Could not resolve IPv4 interface LUID {luid:#x} while discovering WSL HNS adapters: {error}");
                    continue;
                }
            };
            if is_wsl_hns_alias(&alias) {
                targets.push(InterfaceTarget {
                    luid,
                    alias,
                    role: InterfaceRole::WslHns,
                });
            }
        }
        Ok(targets)
    }

    fn interface_settings(&mut self, interface_luid: u64) -> io::Result<InterfaceSettings> {
        let row = ip_interface_row(interface_luid)?;
        Ok(InterfaceSettings {
            forwarding: row.ForwardingEnabled,
            weak_host_send: row.WeakHostSend,
            weak_host_receive: row.WeakHostReceive,
        })
    }

    fn apply_interface_patch(&mut self, interface_luid: u64, patch: InterfacePatch) -> io::Result<()> {
        if patch.is_empty() {
            return Ok(());
        }
        let mut row = ip_interface_row(interface_luid)?;
        if let Some(value) = patch.forwarding {
            row.ForwardingEnabled = value;
        }
        if let Some(value) = patch.weak_host_send {
            row.WeakHostSend = value;
        }
        if let Some(value) = patch.weak_host_receive {
            row.WeakHostReceive = value;
        }
        let status = unsafe { SetIpInterfaceEntry(&mut row) };
        win32_result(status)
    }

    fn snapshot_dns(&mut self, interface_luid: u64) -> io::Result<DnsSnapshot> {
        let api = InterfaceDnsApi::load()?;
        let guid = luid_to_guid(interface_luid)?;
        let mut settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            ..Default::default()
        };
        let status = unsafe { (api.get)(guid, &mut settings) };
        win32_result(status)?;
        let snapshot = DnsSnapshot {
            name_servers: unsafe { optional_wide_string(settings.NameServer) },
        };
        unsafe { (api.free)(&mut settings) };
        log::debug!("Snapshotted TUN DNS name servers: {:?}", snapshot.name_servers);
        Ok(snapshot)
    }

    fn set_dns(&mut self, interface_luid: u64, name_servers: Option<&str>) -> io::Result<()> {
        let api = InterfaceDnsApi::load()?;
        let guid = luid_to_guid(interface_luid)?;
        let mut encoded = name_servers.map(wide_string);
        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: DNS_SETTING_NAMESERVER as u64,
            NameServer: encoded.as_mut().map_or(std::ptr::null_mut(), |value| value.as_mut_ptr()),
            ..Default::default()
        };
        let status = unsafe { (api.set)(guid, &settings) };
        win32_result(status)
    }
}

fn route_row(route: &RouteSpec) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = NET_LUID_LH {
        Value: route.interface_luid,
    };
    row.DestinationPrefix = IP_ADDRESS_PREFIX {
        Prefix: sockaddr(route.destination, 0),
        PrefixLength: route.prefix_len,
    };
    row.NextHop = sockaddr(route.next_hop.ip, route.next_hop.scope_id);
    row.Metric = route.metric;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row.Origin = NlroManual;
    row
}

fn sockaddr(ip: IpAddr, scope_id: u32) -> SOCKADDR_INET {
    match ip {
        IpAddr::V4(ip) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(ip.octets()),
                    },
                },
                sin_zero: [0; 8],
            },
        },
        IpAddr::V6(ip) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR {
                    u: windows_sys::Win32::Networking::WinSock::IN6_ADDR_0 { Byte: ip.octets() },
                },
                Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: scope_id },
            },
        },
    }
}

fn route_address(address: &SOCKADDR_INET) -> io::Result<RouteAddress> {
    let family = unsafe { address.si_family };
    match family {
        AF_INET => {
            let address = unsafe { address.Ipv4 };
            let raw = unsafe { address.sin_addr.S_un.S_addr };
            Ok(RouteAddress::new(IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes()))))
        }
        AF_INET6 => {
            let address = unsafe { address.Ipv6 };
            let octets = unsafe { address.sin6_addr.u.Byte };
            Ok(RouteAddress {
                ip: IpAddr::V6(Ipv6Addr::from(octets)),
                scope_id: unsafe { address.Anonymous.sin6_scope_id },
            })
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("IP Helper returned unsupported address family {other}"),
        )),
    }
}

fn luid_to_guid(luid: u64) -> io::Result<GUID> {
    let luid = NET_LUID_LH { Value: luid };
    let mut guid = GUID::default();
    let status = unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) };
    win32_result(status)?;
    Ok(guid)
}

fn interface_alias(luid: u64) -> io::Result<String> {
    let luid = NET_LUID_LH { Value: luid };
    let mut alias = vec![0; IF_MAX_STRING_SIZE as usize + 1];
    let status = unsafe { ConvertInterfaceLuidToAlias(&luid, alias.as_mut_ptr(), alias.len()) };
    win32_result(status)?;
    let len = alias.iter().position(|value| *value == 0).unwrap_or(alias.len());
    Ok(String::from_utf16_lossy(&alias[..len]))
}

fn is_wsl_hns_alias(alias: &str) -> bool {
    let normalized = alias.to_ascii_lowercase();
    normalized.starts_with("vethernet (") && normalized.contains("wsl")
}

fn ip_interface_row(luid: u64) -> io::Result<MIB_IPINTERFACE_ROW> {
    let mut row = MIB_IPINTERFACE_ROW::default();
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = AF_INET;
    row.InterfaceLuid = NET_LUID_LH { Value: luid };
    let status = unsafe { GetIpInterfaceEntry(&mut row) };
    win32_result(status)?;
    Ok(row)
}

fn win32_result(status: u32) -> io::Result<()> {
    if status == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

fn is_missing_interface_error(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(code) if code == ERROR_FILE_NOT_FOUND as i32 || code == ERROR_NOT_FOUND as i32
    )
}

fn wide_string(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn optional_wide_string(value: *const u16) -> Option<String> {
    if value.is_null() {
        return None;
    }
    let mut len = 0;
    while unsafe { *value.add(len) } != 0 {
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(value, len) };
    Some(String::from_utf16_lossy(slice))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::{HashMap, VecDeque},
        str::FromStr,
    };

    #[derive(Default)]
    struct MockOperations {
        events: Vec<String>,
        routes: Vec<(RouteSpec, u32)>,
        add_results: VecDeque<io::Result<AddOutcome>>,
        delete_failures_remaining: usize,
        dns_failure: bool,
        best_route_luid: Option<u64>,
        wsl_targets: Vec<InterfaceTarget>,
        interface_values: HashMap<u64, InterfaceSettings>,
        interface_apply_failures: VecDeque<bool>,
    }

    impl NetworkOperations for MockOperations {
        fn interface_luid(&mut self, alias: &str) -> io::Result<u64> {
            self.events.push(format!("luid:{alias}"));
            Ok(0x55)
        }

        fn best_route(&mut self, destination: IpAddr) -> io::Result<(u64, RouteAddress)> {
            self.events.push(format!("best:{destination}"));
            Ok((
                self.best_route_luid.unwrap_or(0x77),
                RouteAddress::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            ))
        }

        fn physical_routes(&mut self) -> io::Result<Vec<(RouteSpec, u32)>> {
            Ok(self.routes.clone())
        }

        fn create_route(&mut self, route: &RouteSpec) -> io::Result<AddOutcome> {
            self.events.push(format!("add:{}/{}", route.destination, route.prefix_len));
            self.add_results.pop_front().unwrap_or(Ok(AddOutcome::Created))
        }

        fn delete_route(&mut self, route: &RouteSpec) -> io::Result<()> {
            self.events.push(format!("delete:{}/{}", route.destination, route.prefix_len));
            if self.delete_failures_remaining > 0 {
                self.delete_failures_remaining -= 1;
                Err(io::Error::other("injected delete failure"))
            } else {
                Ok(())
            }
        }

        fn wsl_hns_interfaces(&mut self) -> io::Result<Vec<InterfaceTarget>> {
            self.events.push("interfaces:wsl".into());
            Ok(self.wsl_targets.clone())
        }

        fn interface_settings(&mut self, interface_luid: u64) -> io::Result<InterfaceSettings> {
            self.events.push(format!("interface:get:{interface_luid:#x}"));
            Ok(*self.interface_values.get(&interface_luid).unwrap_or(&InterfaceSettings::default()))
        }

        fn apply_interface_patch(&mut self, interface_luid: u64, patch: InterfacePatch) -> io::Result<()> {
            self.events.push(format!("interface:set:{interface_luid:#x}:{patch:?}"));
            if self.interface_apply_failures.pop_front().unwrap_or(false) {
                return Err(io::Error::other("injected interface failure"));
            }
            let settings = self.interface_values.entry(interface_luid).or_default();
            if let Some(value) = patch.forwarding {
                settings.forwarding = value;
            }
            if let Some(value) = patch.weak_host_send {
                settings.weak_host_send = value;
            }
            if let Some(value) = patch.weak_host_receive {
                settings.weak_host_receive = value;
            }
            Ok(())
        }

        fn snapshot_dns(&mut self, _: u64) -> io::Result<DnsSnapshot> {
            self.events.push("dns:snapshot".into());
            Ok(DnsSnapshot {
                name_servers: Some("9.9.9.9".into()),
            })
        }

        fn set_dns(&mut self, _: u64, name_servers: Option<&str>) -> io::Result<()> {
            self.events.push(format!("dns:set:{name_servers:?}"));
            if self.dns_failure && name_servers != Some("9.9.9.9") {
                Err(io::Error::other("injected DNS failure"))
            } else {
                Ok(())
            }
        }
    }

    fn test_args() -> TproxyArgs {
        TproxyArgs::new()
            .tun_name("test-tun")
            .proxy_addr("203.0.113.8:1080".parse().unwrap())
            .bypass_ips(&[IpCidr::from_str("192.0.2.0/24").unwrap()])
    }

    fn wsl_target(luid: u64) -> InterfaceTarget {
        InterfaceTarget {
            luid,
            alias: "vEthernet (WSL (Hyper-V firewall))".into(),
            role: InterfaceRole::WslHns,
        }
    }

    fn default_route(luid: u64, gateway: &str) -> RouteSpec {
        RouteSpec {
            destination: "0.0.0.0".parse().unwrap(),
            prefix_len: 0,
            next_hop: RouteAddress::new(gateway.parse().unwrap()),
            interface_luid: luid,
            metric: 10,
        }
    }

    #[test]
    fn endpoint_routes_follow_live_carriers_and_only_release_owned_rows() {
        let mut operations = MockOperations::default();
        let mut record = install_transaction(&mut operations, &test_args()).unwrap();
        let before = record.owned_routes.clone();
        let desired = record.desired_bypasses.clone();
        operations.routes = vec![
            (default_route(record.tun_luid, "10.0.0.1"), 1),
            (default_route(0x77, "192.0.2.1"), 25),
        ];
        operations.events.clear();
        let ip = "198.51.100.7".parse().unwrap();
        let first = lease_endpoint(&mut operations, &mut record, ip).unwrap();
        let sibling = lease_endpoint(&mut operations, &mut record, ip).unwrap();
        assert!(Arc::ptr_eq(&first, &sibling));
        drop(first);
        let mut rollback = Vec::new();
        expire_endpoints(&mut record, None, &mut rollback);
        assert!(rollback.is_empty());
        assert_eq!(record.owned_routes.len(), before.len() + 1);
        drop(sibling);
        expire_endpoints(&mut record, None, &mut rollback);
        operations.delete_failures_remaining = 1;
        rollback_upstream_bypasses(&mut operations, &mut record, &mut rollback);
        assert_eq!(rollback.len(), 1);
        rollback_upstream_bypasses(&mut operations, &mut record, &mut rollback);
        assert_eq!(record.owned_routes, before);
        assert_eq!(record.desired_bypasses, desired);

        operations.add_results.push_back(Ok(AddOutcome::Preexisting));
        let borrowed = lease_endpoint(&mut operations, &mut record, ip).unwrap();
        drop(borrowed);
        expire_endpoints(&mut record, None, &mut rollback);
        assert!(rollback.is_empty());
        assert_eq!(record.desired_bypasses, desired);

        operations.best_route_luid = Some(record.tun_luid);
        assert_eq!(
            lease_endpoint(&mut operations, &mut record, ip).unwrap_err().kind(),
            io::ErrorKind::NetworkUnreachable
        );
        expire_endpoints(&mut record, None, &mut rollback);
        rollback_upstream_bypasses(&mut operations, &mut record, &mut rollback);
        assert_eq!(record.owned_routes, before);
        assert_eq!(record.desired_bypasses, desired);
    }

    #[test]
    fn a_switch_and_a_probe_sharing_an_endpoint_cannot_retire_each_others_route() {
        let mut operations = MockOperations::default();
        let mut record = install_transaction(&mut operations, &test_args()).unwrap();
        operations.routes = vec![(default_route(0x77, "192.0.2.1"), 25)];
        let ip = "198.51.100.7".parse().unwrap();
        let mut update = PreparedBypasses::default();
        add_upstream_bypasses(&mut operations, &mut record, &[ip], &mut update).unwrap();
        operations.add_results.push_back(Ok(AddOutcome::Preexisting));
        let lease = lease_endpoint(&mut operations, &mut record, ip).unwrap();
        rollback_upstream_bypasses(&mut operations, &mut record, &mut update.added);
        assert!(update.added.is_empty());
        assert!(record.owned_routes.iter().any(|row| row.is_host(ip)));

        let mut next = PreparedBypasses::default();
        operations.add_results.push_back(Ok(AddOutcome::Preexisting));
        add_upstream_bypasses(&mut operations, &mut record, &[ip], &mut next).unwrap();
        drop(lease);
        let mut rollback = Vec::new();
        expire_endpoints(&mut record, Some(&next), &mut rollback);
        assert!(rollback.is_empty());
        commit_upstream_bypasses(&mut record, next);
        expire_endpoints(&mut record, None, &mut rollback);
        assert!(rollback.is_empty());
        assert!(record.endpoint_leases.is_empty());
        assert!(record.desired_bypasses.iter().any(|row| row.is_host(ip)));
        assert!(record.owned_routes.iter().any(|row| row.is_host(ip)));
    }

    #[test]
    fn live_upstream_addition_preserves_capture_dns_and_old_connections() {
        let mut operations = MockOperations::default();
        let mut record = install_transaction(&mut operations, &test_args()).unwrap();
        let old_routes = record.owned_routes.clone();
        operations.routes = vec![
            (default_route(record.tun_luid, "10.0.0.1"), 1),
            (default_route(0x88, "192.168.21.1"), 25),
        ];
        operations.events.clear();
        let ip = "198.51.100.7".parse().unwrap();
        let mut update = PreparedBypasses::default();
        add_upstream_bypasses(&mut operations, &mut record, &[ip, ip], &mut update).unwrap();
        commit_upstream_bypasses(&mut record, update);
        assert_eq!(operations.events, ["add:198.51.100.7/32"]);
        assert!(old_routes.iter().all(|route| record.owned_routes.contains(route)));
        assert_eq!(record.owned_routes.last().unwrap().interface_luid, 0x88);
        assert!(record.dns_changed);

        // Re-selecting the same endpoint borrows the existing row, without
        // duplicating ownership. A borrowed route is never deleted by teardown.
        operations.add_results.push_back(Ok(AddOutcome::Preexisting));
        let mut update = PreparedBypasses::default();
        add_upstream_bypasses(&mut operations, &mut record, &[ip], &mut update).unwrap();
        commit_upstream_bypasses(&mut record, update);
        assert_eq!(record.owned_routes.len(), old_routes.len() + 1);
        operations.add_results.push_back(Ok(AddOutcome::Preexisting));
        let mut update = PreparedBypasses::default();
        add_upstream_bypasses(&mut operations, &mut record, &["198.51.100.8".parse().unwrap()], &mut update).unwrap();
        commit_upstream_bypasses(&mut record, update);
        operations.events.clear();
        cleanup_transaction(&mut operations, &mut record).unwrap();
        assert_eq!(
            operations.events.iter().filter(|event| *event == "delete:198.51.100.7/32").count(),
            1
        );
        assert!(!operations.events.iter().any(|event| event == "delete:198.51.100.8/32"));
    }

    #[test]
    fn failed_live_update_rolls_back_only_new_routes_and_retries_cleanup() {
        let mut operations = MockOperations::default();
        let mut record = install_transaction(&mut operations, &test_args()).unwrap();
        let before = record.owned_routes.clone();
        let desired_before = record.desired_bypasses.clone();
        operations.routes = vec![(default_route(0x88, "192.168.21.1"), 25)];
        operations.events.clear();
        operations.add_results.extend([
            Ok(AddOutcome::Preexisting),
            Ok(AddOutcome::Created),
            Err(io::Error::other("injected route installation failure")),
        ]);
        let mut update = PreparedBypasses::default();
        let error = add_upstream_bypasses(
            &mut operations,
            &mut record,
            &[
                "198.51.100.6".parse().unwrap(),
                "198.51.100.7".parse().unwrap(),
                "198.51.100.8".parse().unwrap(),
            ],
            &mut update,
        )
        .unwrap_err();
        assert!(error.to_string().contains("198.51.100.8"));
        assert!(before.iter().all(|route| record.owned_routes.contains(route)));
        assert!(operations.events.iter().all(|event| event.starts_with("add:")));
        operations.events.clear();
        operations.delete_failures_remaining = 1;
        rollback_upstream_bypasses(&mut operations, &mut record, &mut update.added);
        assert_eq!(update.added.len(), 1);
        assert!(record.owned_routes.contains(&update.added[0]));
        rollback_upstream_bypasses(&mut operations, &mut record, &mut update.added);
        assert!(update.added.is_empty());
        assert_eq!(record.owned_routes, before);
        assert_eq!(record.desired_bypasses, desired_before);
        assert_eq!(operations.events, ["delete:198.51.100.7/32", "delete:198.51.100.7/32"]);
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_route_worker_times_out_and_marks_queued_request_cancelled() {
        let controller = WindowsRouteBypass::default();
        let (sender, receiver) = mpsc::channel();
        controller.attach(sender);
        let error = controller.add_addresses(vec!["198.51.100.7".parse().unwrap()]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let NetworkCommand::PrepareBypasses { reply, .. } = receiver.try_recv().unwrap() else {
            panic!("expected upstream route request");
        };
        assert!(reply.is_closed(), "a delayed worker must skip the expired request");
        assert!(matches!(receiver.try_recv().unwrap(), NetworkCommand::RollbackBypasses));
        drop(receiver);
        assert_eq!(
            controller.add_addresses(Vec::new()).await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
    }

    #[tokio::test]
    async fn probe_guard_commits_or_rolls_back_before_the_next_preparation() {
        let controller = WindowsRouteBypass::default();
        let (sender, receiver) = mpsc::channel();
        controller.attach(sender);
        for commit in [false, true] {
            let prepare = controller.prepare_addresses(vec!["198.51.100.7".parse().unwrap()]);
            let respond = async {
                tokio::task::yield_now().await;
                let NetworkCommand::PrepareBypasses { reply, .. } = receiver.try_recv().unwrap() else {
                    panic!("expected preparation");
                };
                reply.send(Ok(())).unwrap();
            };
            let (result, ()) = tokio::join!(prepare, respond);
            let prepared = result.unwrap();
            assert!(controller.operation.try_lock().is_err());
            if commit {
                prepared.commit().unwrap();
                assert!(matches!(receiver.try_recv().unwrap(), NetworkCommand::CommitBypasses));
            } else {
                drop(prepared);
                assert!(matches!(receiver.try_recv().unwrap(), NetworkCommand::RollbackBypasses));
            }
            assert!(controller.operation.try_lock().is_ok());
        }
    }

    #[test]
    fn recovery_replaces_only_owned_bypasses_and_preserves_capture() {
        let mut operations = MockOperations::default();
        let mut record = install_transaction(&mut operations, &test_args()).unwrap();
        let captured = record
            .owned_routes
            .iter()
            .filter(|route| route.interface_luid == record.tun_luid)
            .cloned()
            .collect::<Vec<_>>();
        operations.routes = vec![(default_route(0x88, "192.168.21.1"), 25)];
        operations.events.clear();
        reconcile_bypass_routes(&mut operations, &mut record).unwrap();
        assert!(
            record
                .owned_routes
                .iter()
                .filter(|route| route.interface_luid != record.tun_luid)
                .all(|route| route.interface_luid == 0x88)
        );
        assert!(captured.iter().all(|route| record.owned_routes.contains(route)));
        assert!(operations.events[0].starts_with("add:"));
        assert!(operations.events[1].starts_with("delete:"));
        assert!(!operations.events.iter().any(|event| event.contains("0.0.0.0/0")));
    }

    #[test]
    fn failed_replacement_or_offline_network_keeps_the_loop_barrier() {
        let mut operations = MockOperations::default();
        let mut record = install_transaction(&mut operations, &test_args()).unwrap();
        let before = record.owned_routes.clone();
        reconcile_bypass_routes(&mut operations, &mut record).unwrap();
        assert_eq!(record.owned_routes, before);
        operations.routes = vec![(default_route(0x88, "192.168.21.1"), 25)];
        operations.add_results.push_back(Err(io::Error::other("injected add failure")));
        assert!(reconcile_bypass_routes(&mut operations, &mut record).is_err());
        assert_eq!(record.owned_routes, before);
    }

    #[test]
    fn failed_old_route_deletion_retains_both_ownership_records_for_cleanup() {
        let mut operations = MockOperations::default();
        let mut record = install_transaction(&mut operations, &test_args()).unwrap();
        let before = record.owned_routes.clone();
        operations.routes = vec![(default_route(0x88, "192.168.21.1"), 25)];
        operations.delete_failures_remaining = 1;
        assert!(reconcile_bypass_routes(&mut operations, &mut record).is_err());
        assert_eq!(record.owned_routes.len(), before.len() + 1);
        assert!(before.iter().all(|route| record.owned_routes.contains(route)));
        cleanup_transaction(&mut operations, &mut record).unwrap();
        assert!(record.owned_routes.is_empty());
    }

    #[test]
    fn existing_replacement_route_is_never_claimed_for_teardown() {
        let mut operations = MockOperations::default();
        let mut record = install_transaction(&mut operations, &test_args()).unwrap();
        operations.routes = vec![(default_route(0x88, "192.168.21.1"), 25)];
        operations
            .add_results
            .extend([Ok(AddOutcome::Preexisting), Ok(AddOutcome::Preexisting)]);
        reconcile_bypass_routes(&mut operations, &mut record).unwrap();
        assert!(record.owned_routes.iter().all(|route| route.interface_luid == record.tun_luid));
        assert_eq!(record.desired_bypasses.len(), 2);

        // The borrowed adapter disappears. Both destinations must still be
        // reconciled on a subsequent network change.
        operations.routes = vec![(default_route(0x99, "192.168.22.1"), 10)];
        operations.events.clear();
        reconcile_bypass_routes(&mut operations, &mut record).unwrap();
        assert_eq!(operations.events.iter().filter(|event| event.starts_with("add:")).count(), 2);
        assert!(!operations.events.iter().any(|event| event.starts_with("delete:")));
        assert!(record.desired_bypasses.iter().all(|route| route.interface_luid == 0x99));
        assert_eq!(record.owned_routes.iter().filter(|route| route.interface_luid == 0x99).count(), 2);
        assert!(!record.owned_routes.iter().any(|route| route.interface_luid == 0x88));
    }

    #[test]
    fn initially_preexisting_bypasses_are_restored_if_removed() {
        let mut operations = MockOperations::default();
        operations
            .add_results
            .extend([Ok(AddOutcome::Preexisting), Ok(AddOutcome::Preexisting)]);
        let mut record = install_transaction(&mut operations, &test_args()).unwrap();
        assert_eq!(record.desired_bypasses.len(), 2);
        assert!(record.owned_routes.iter().all(|route| route.interface_luid == record.tun_luid));

        // Recreate a missing borrowed row on the same adapter and own only the
        // replacement we actually installed.
        operations.routes = vec![(default_route(0x77, "192.0.2.1"), 10)];
        reconcile_bypass_routes(&mut operations, &mut record).unwrap();
        assert!(record.desired_bypasses.iter().all(|route| record.owned_routes.contains(route)));
        operations.events.clear();
        cleanup_transaction(&mut operations, &mut record).unwrap();
        assert_eq!(operations.events.iter().filter(|event| event.starts_with("delete:")).count(), 5);
    }

    #[test]
    fn disabled_default_routes_do_not_hide_valid_specific_routes() {
        let mut route = MIB_IPFORWARD_ROW2 {
            ValidLifetime: u32::MAX,
            ..Default::default()
        };
        let mut iface = MIB_IPINTERFACE_ROW {
            Connected: true,
            Metric: 10,
            DisableDefaultRoutes: true,
            ..Default::default()
        };
        assert_eq!(physical_route_metric(&route, &iface), None);
        route.DestinationPrefix.PrefixLength = 24;
        assert_eq!(physical_route_metric(&route, &iface), Some(10));
        iface.Connected = false;
        assert_eq!(physical_route_metric(&route, &iface), None);
        iface.Connected = true;
        iface.DisableDefaultRoutes = false;
        route.DestinationPrefix.PrefixLength = 0;
        assert_eq!(physical_route_metric(&route, &iface), Some(10));
        route.ValidLifetime = 0;
        assert_eq!(physical_route_metric(&route, &iface), None);
    }

    #[test]
    fn physical_selection_ignores_our_routes_and_obeys_prefix_then_total_metric() {
        let tun = default_route(0x55, "10.0.0.1");
        let old = default_route(0x77, "192.0.2.1");
        let preferred = default_route(0x88, "192.168.21.1");
        let routes = vec![(tun, 0), (old.clone(), 1), (preferred.clone(), 20)];
        assert_eq!(
            select_physical_route(&routes, "8.8.8.8".parse().unwrap(), 0x55, &[old]),
            Some(&preferred)
        );
        assert!(!contains_destination(&preferred, "::1".parse().unwrap()));
    }

    #[test]
    fn egress_refresh_excludes_capture_routes_using_the_created_adapter_luid() {
        let mut capture = default_route(0x55, "10.0.0.1");
        capture.prefix_len = 1;
        let preferred = default_route(0x88, "192.168.21.1");
        let routes = vec![(capture.clone(), 0), (preferred.clone(), 20)];
        let probe = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        // A missing automatically assigned name previously became LUID 0.
        assert_eq!(select_physical_route(&routes, probe, 0, &[]), Some(&capture));
        assert_eq!(select_physical_route(&routes, probe, 0x55, &[]), Some(&preferred));
    }

    #[test]
    fn adds_owned_default_for_forwarding_consumers_and_preserves_physical_route() {
        let mut operations = MockOperations {
            wsl_targets: vec![wsl_target(0x66), wsl_target(0x67)],
            interface_values: HashMap::from([(
                0x67,
                InterfaceSettings {
                    forwarding: true,
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };
        let mut record = install_transaction(&mut operations, &test_args()).unwrap();

        assert!(operations.events.contains(&"add:0.0.0.0/0".into()));
        assert!(operations.events.contains(&"add:0.0.0.0/1".into()));
        assert!(operations.events.contains(&"add:128.0.0.0/1".into()));
        assert_eq!(record.owned_routes.len(), 5); // explicit bypass, proxy host, compatibility 0/0, and two /1 capture rows
        assert_eq!(
            operations.interface_values[&0x55],
            InterfaceSettings {
                forwarding: true,
                weak_host_send: true,
                weak_host_receive: true,
            }
        );
        assert!(operations.interface_values[&0x66].forwarding);
        assert!(operations.interface_values[&0x67].forwarding);

        cleanup_transaction(&mut operations, &mut record).unwrap();
        let deletes: Vec<_> = operations
            .events
            .iter()
            .filter(|event| event.starts_with("delete:"))
            .cloned()
            .collect();
        assert_eq!(
            deletes,
            [
                "delete:128.0.0.0/1",
                "delete:0.0.0.0/1",
                "delete:0.0.0.0/0",
                "delete:203.0.113.8/32",
                "delete:192.0.2.0/24"
            ]
        );
        assert!(operations.events.contains(&"dns:set:Some(\"9.9.9.9\")".into()));
        assert_eq!(operations.interface_values[&0x55], InterfaceSettings::default());
        assert_eq!(operations.interface_values[&0x66], InterfaceSettings::default());
        assert!(operations.interface_values[&0x67].forwarding);
    }

    #[test]
    fn discovers_and_restores_wsl_interface_created_after_initial_setup() {
        let mut operations = MockOperations::default();
        let mut record = install_transaction(&mut operations, &test_args()).unwrap();
        operations.wsl_targets.push(wsl_target(0x68));
        let tun_target = InterfaceTarget {
            luid: record.tun_luid,
            alias: "test-tun".into(),
            role: InterfaceRole::Tun,
        };

        reconcile_interface_settings(&mut operations, &tun_target, &record.interface_snapshots).unwrap();

        assert!(operations.interface_values[&0x68].forwarding);
        assert_eq!(lock_interface_snapshots(&record.interface_snapshots).len(), 2);
        cleanup_transaction(&mut operations, &mut record).unwrap();
        assert_eq!(operations.interface_values[&0x68], InterfaceSettings::default());
    }

    #[test]
    fn interface_setup_failure_restores_already_changed_interfaces_before_routes() {
        let mut operations = MockOperations {
            wsl_targets: vec![wsl_target(0x66)],
            interface_apply_failures: VecDeque::from([false, true]),
            ..Default::default()
        };

        let error = install_transaction(&mut operations, &test_args()).unwrap_err();

        assert!(error.to_string().contains("injected interface failure"));
        assert!(!operations.events.iter().any(|event| event.starts_with("add:")));
        assert_eq!(operations.interface_values[&0x55], InterfaceSettings::default());
    }

    #[test]
    fn rollback_deletes_only_routes_created_by_this_transaction() {
        let mut operations = MockOperations {
            add_results: VecDeque::from([
                Ok(AddOutcome::Preexisting),
                Ok(AddOutcome::Created),
                Err(io::Error::other("injected create failure")),
            ]),
            ..Default::default()
        };

        let error = install_transaction(&mut operations, &test_args()).unwrap_err();
        assert!(error.to_string().contains("injected create failure"));
        let deletes: Vec<_> = operations
            .events
            .iter()
            .filter(|event| event.starts_with("delete:"))
            .cloned()
            .collect();
        assert_eq!(deletes, ["delete:203.0.113.8/32"]);
        assert!(!operations.events.iter().any(|event| event == "delete:192.0.2.0/24"));
    }

    #[test]
    fn dns_failure_restores_dns_and_rolls_routes_back_in_reverse_order() {
        let mut operations = MockOperations {
            dns_failure: true,
            ..Default::default()
        };

        let error = install_transaction(&mut operations, &test_args()).unwrap_err();
        assert!(error.to_string().contains("injected DNS failure"));
        let deletes: Vec<_> = operations
            .events
            .iter()
            .filter(|event| event.starts_with("delete:"))
            .cloned()
            .collect();
        assert_eq!(
            deletes,
            [
                "delete:128.0.0.0/1",
                "delete:0.0.0.0/1",
                "delete:0.0.0.0/0",
                "delete:203.0.113.8/32",
                "delete:192.0.2.0/24"
            ]
        );
        assert!(operations.events.contains(&"dns:set:Some(\"9.9.9.9\")".into()));
        assert_eq!(operations.interface_values[&0x55], InterfaceSettings::default());
    }

    #[test]
    fn setup_rollback_retries_only_the_owned_route_that_failed_to_delete() {
        let mut operations = MockOperations {
            add_results: VecDeque::from([
                Ok(AddOutcome::Created),
                Ok(AddOutcome::Created),
                Err(io::Error::other("injected create failure")),
            ]),
            delete_failures_remaining: 1,
            ..Default::default()
        };

        let error = install_transaction(&mut operations, &test_args()).unwrap_err();
        assert!(error.to_string().contains("injected create failure"));
        let deletes: Vec<_> = operations
            .events
            .iter()
            .filter(|event| event.starts_with("delete:"))
            .cloned()
            .collect();
        assert_eq!(deletes, ["delete:203.0.113.8/32", "delete:192.0.2.0/24", "delete:203.0.113.8/32"]);
    }

    #[test]
    fn teardown_attempts_dns_restore_even_when_route_deletion_fails() {
        let mut operations = MockOperations::default();
        let mut record = install_transaction(&mut operations, &test_args()).unwrap();
        operations.delete_failures_remaining = record.owned_routes.len();

        let error = cleanup_transaction(&mut operations, &mut record).unwrap_err();
        assert!(error.to_string().contains("injected delete failure"));
        assert!(operations.events.contains(&"dns:set:Some(\"9.9.9.9\")".into()));
        assert_eq!(operations.interface_values[&0x55], InterfaceSettings::default());
        assert!(!record.removed);
        assert_eq!(record.owned_routes.len(), 5);
    }

    #[test]
    fn teardown_retries_only_interface_settings_that_failed_to_restore() {
        let mut operations = MockOperations::default();
        let mut record = install_transaction(&mut operations, &test_args()).unwrap();
        operations.interface_apply_failures.push_back(true);

        let error = cleanup_transaction(&mut operations, &mut record).unwrap_err();

        assert!(error.to_string().contains("injected interface failure"));
        assert_eq!(lock_interface_snapshots(&record.interface_snapshots).len(), 1);
        assert!(!record.removed);

        cleanup_transaction(&mut operations, &mut record).unwrap();
        assert!(lock_interface_snapshots(&record.interface_snapshots).is_empty());
        assert!(record.removed);
        assert_eq!(operations.interface_values[&0x55], InterfaceSettings::default());
    }

    #[test]
    fn rejects_bypass_that_routes_back_into_the_tun() {
        let mut operations = MockOperations {
            best_route_luid: Some(0x55),
            ..Default::default()
        };

        let error = install_transaction(&mut operations, &test_args()).unwrap_err();

        assert!(error.to_string().contains("resolves back to TUN adapter"));
        assert!(!operations.events.iter().any(|event| event.starts_with("add:")));
    }

    #[test]
    fn rejects_bypass_prefixes_that_cannot_outrank_capture_routes() {
        for cidr in ["0.0.0.0/0", "128.0.0.0/1"] {
            let args = TproxyArgs::new()
                .tun_name("test-tun")
                .proxy_addr("127.0.0.1:1080".parse().unwrap())
                .bypass_ips(&[IpCidr::from_str(cidr).unwrap()]);
            let mut operations = MockOperations::default();

            let error = install_transaction(&mut operations, &args).unwrap_err();

            assert!(error.to_string().contains("too broad"));
            assert!(!operations.events.iter().any(|event| event.starts_with("add:")));
        }
    }

    #[test]
    fn recognizes_only_wsl_hns_virtual_ethernet_aliases() {
        assert!(is_wsl_hns_alias("vEthernet (WSL)"));
        assert!(is_wsl_hns_alias("vEthernet (WSL (Hyper-V firewall))"));
        assert!(!is_wsl_hns_alias("vEthernet (Default Switch)"));
        assert!(!is_wsl_hns_alias("Corporate WSL VPN"));
    }
}
