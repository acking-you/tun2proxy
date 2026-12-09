//! Transactional macOS route, service DNS, and physical-egress reconciliation.
//!
//! `tproxy-config` snapshots the primary gateway and network service only once at
//! TUN startup. When a Mac roams across Wi-Fi networks, switches between Wi-Fi
//! and Ethernet/hotspot, or wakes onto a different subnet, the static `/32`
//! proxy bypass route and `-ifscope` physical route remain pinned to the departed
//! gateway, causing the kernel to reject every upstream packet with
//! `EADDRNOTAVAIL` (`os error 49`).
//!
//! This module owns all macOS network mutations for a TUN session, reconciles
//! bypass routes, scoped/unscoped default routes, and per-service DNS whenever
//! `SCDynamicStore` reports a physical primary change or DHCP overwrites our
//! routes/DNS, and restores every touched service on teardown or `Drop`.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::{IpAddr, Ipv4Addr},
    str::FromStr,
    sync::{Arc, Mutex, mpsc},
    thread,
    time::Duration,
};

use system_configuration::{
    core_foundation::{
        array::CFArray,
        base::TCFType,
        dictionary::CFDictionary,
        propertylist::{CFPropertyList, CFPropertyListSubClass},
        string::CFString,
    },
    dynamic_store::SCDynamicStoreBuilder,
};
use tproxy_config::{IpCidr, TproxyArgs};

const ETC_RESOLV_CONF_FILE: &str = "/etc/resolv.conf";
const RECONCILE_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, PartialEq, Eq)]
struct PrimaryIpv4 {
    gateway: Ipv4Addr,
    interface: String,
    service_id: String,
    service_name: Option<String>,
    addresses: Vec<Ipv4Addr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ServiceDnsSnapshot {
    service_name: Option<String>,
    /// `networksetup -getdnsservers` snapshot (`None` means DHCP / "Empty").
    setup_servers: Option<Vec<IpAddr>>,
    /// `State:/Network/Service/<id>/DNS` `ServerAddresses` before override.
    state_servers: Option<Vec<IpAddr>>,
}

#[derive(Debug)]
struct InstallRecord {
    tun_name: String,
    tun_gateway: IpAddr,
    ipv4_default_route: bool,
    desired_bypasses: Vec<IpCidr>,
    /// Installed `(cidr, gateway)` host/network bypass routes owned by this session.
    owned_bypasses: Vec<(IpCidr, IpAddr)>,
    /// Installed `default -ifscope <iface> -> <gateway>` route owned by this session.
    owned_scoped_default: Option<(String, IpAddr)>,
    /// Latest known physical gateway so teardown restores the current network, not a stale startup gateway.
    latest_gateway: IpAddr,
    /// Active primary snapshot last reconciled against.
    active_primary: PrimaryIpv4,
    /// Original DNS settings of every network service overridden during this session.
    modified_services: BTreeMap<String, ServiceDnsSnapshot>,
    /// Currently overridden service ID.
    active_dns_service: Option<String>,
    restore_resolv_conf: Option<Vec<u8>>,
    original_ipv4_forwarding: Option<bool>,
    removed: bool,
}

trait MacosOps {
    fn primary_ipv4(&mut self, tun_name: &str, tun_gateway: IpAddr) -> io::Result<Option<PrimaryIpv4>>;
    fn default_route_is_tun(&mut self, tun_name: &str) -> bool;
    fn capture_service_dns(&mut self, service_id: &str, service_name: Option<&str>) -> io::Result<ServiceDnsSnapshot>;
    fn service_state_dns(&mut self, service_id: &str) -> io::Result<Option<Vec<IpAddr>>>;
    fn set_service_dns(&mut self, service_id: &str, service_name: Option<&str>, servers: &[IpAddr]) -> io::Result<()>;
    fn restore_service_dns(&mut self, service_id: &str, snapshot: &ServiceDnsSnapshot) -> io::Result<()>;
    fn read_resolv_conf(&mut self) -> io::Result<Option<Vec<u8>>>;
    fn write_resolv_conf(&mut self, contents: &[u8]) -> io::Result<()>;
    fn get_ipv4_forwarding(&mut self) -> io::Result<bool>;
    fn set_ipv4_forwarding(&mut self, enabled: bool) -> io::Result<()>;
    fn configure_tun_interface(&mut self, tun_name: &str, tun_ip: IpAddr, tun_gateway: IpAddr, tun_netmask: IpAddr) -> io::Result<()>;
    fn set_unscoped_default_route(&mut self, gateway: IpAddr) -> io::Result<()>;
    fn delete_unscoped_default_route(&mut self) -> io::Result<()>;
    fn set_scoped_default_route(&mut self, gateway: IpAddr, interface: &str) -> io::Result<()>;
    fn delete_scoped_default_route(&mut self, interface: &str) -> io::Result<()>;
    fn add_bypass_route(&mut self, cidr: IpCidr, gateway: IpAddr) -> io::Result<bool>;
    fn delete_bypass_route(&mut self, cidr: IpCidr, gateway: IpAddr) -> io::Result<()>;
    fn flush_dns_cache(&mut self);
}

#[derive(Debug)]
enum MonitorCommand {
    Stop,
}

#[derive(Debug)]
struct InterfaceMonitor {
    stop: mpsc::Sender<MonitorCommand>,
    thread: Option<thread::JoinHandle<()>>,
}

impl InterfaceMonitor {
    fn start(record: Arc<Mutex<InstallRecord>>) -> io::Result<Self> {
        let (stop, receiver) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("tun2proxy-macos-network-monitor".into())
            .spawn(move || {
                let mut ops = SystemMacosOps;
                loop {
                    match receiver.recv_timeout(RECONCILE_INTERVAL) {
                        Ok(MonitorCommand::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            let mut guard = record.lock().unwrap_or_else(|error| error.into_inner());
                            if guard.removed {
                                break;
                            }
                            if let Err(error) = reconcile_transaction(&mut ops, &mut guard) {
                                log::debug!("macOS TUN route/DNS reconciliation deferred; retrying: {error}");
                            }
                        }
                    }
                }
            })
            .map_err(|error| io::Error::other(format!("failed to start macOS TUN network monitor: {error}")))?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    fn stop(&mut self) {
        let _ = self.stop.send(MonitorCommand::Stop);
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            log::error!("macOS TUN network monitor panicked during shutdown");
        }
    }
}

/// Owns the routes, DNS overrides, and forwarding state installed for a macOS TUN session.
#[derive(Debug)]
pub(crate) struct MacosNetworkConfig {
    record: Arc<Mutex<InstallRecord>>,
    monitor: Option<InterfaceMonitor>,
}

impl MacosNetworkConfig {
    pub(crate) fn install(args: &TproxyArgs) -> io::Result<Self> {
        let mut ops = SystemMacosOps;
        let record = Arc::new(Mutex::new(install_transaction(&mut ops, args)?));
        let monitor = match InterfaceMonitor::start(Arc::clone(&record)) {
            Ok(monitor) => Some(monitor),
            Err(error) => {
                let mut guard = record.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                let _ = cleanup_transaction(&mut ops, &mut guard);
                return Err(error);
            }
        };
        Ok(Self { record, monitor })
    }

    pub(crate) fn remove(mut self) -> io::Result<()> {
        self.stop_monitor();
        let mut ops = SystemMacosOps;
        let mut guard = self.record.lock().unwrap_or_else(|error| error.into_inner());
        cleanup_transaction(&mut ops, &mut guard)
    }

    fn stop_monitor(&mut self) {
        if let Some(mut monitor) = self.monitor.take() {
            monitor.stop();
        }
    }
}

impl Drop for MacosNetworkConfig {
    fn drop(&mut self) {
        self.stop_monitor();
        let mut guard = self.record.lock().unwrap_or_else(|error| error.into_inner());
        if guard.removed {
            return;
        }
        log::warn!("macOS network configuration guard dropped before explicit teardown; restoring owned settings now");
        let mut ops = SystemMacosOps;
        if let Err(error) = cleanup_transaction(&mut ops, &mut guard) {
            log::error!("Failed to fully restore macOS TUN network configuration during drop: {error}");
        }
    }
}

/// Physical primary interface reported by `SCDynamicStore`, ignoring tunnel interfaces.
pub(crate) fn physical_primary_interface(tun_name: Option<&str>) -> Option<String> {
    let store = SCDynamicStoreBuilder::new("tun2proxy macos primary interface").build()?;
    for path in ["State:/Network/Global/IPv4", "State:/Network/Global/IPv6"] {
        let Some(plist) = store.get(path) else {
            continue;
        };
        let Some(dict) = plist.downcast::<CFDictionary>() else {
            continue;
        };
        let Some(iface) = cf_dict_string(&dict, "PrimaryInterface") else {
            continue;
        };
        if tun_name.is_some_and(|tun| iface.eq_ignore_ascii_case(tun)) {
            continue;
        }
        if iface.starts_with("utun") || iface.starts_with("lo") {
            continue;
        }
        return Some(iface);
    }
    None
}

fn planned_bypasses(args: &TproxyArgs) -> Vec<IpCidr> {
    let mut seen = BTreeSet::new();
    let mut bypasses = Vec::new();
    for cidr in &args.bypass_ips {
        // macOS capture installs an IPv4 default route; IPv6 destinations already
        // egress directly via the physical IPv6 route and cannot target an IPv4 gateway.
        if cidr.is_ipv4() && seen.insert(*cidr) {
            bypasses.push(*cidr);
        }
    }
    let proxy_ip = args.proxy_addr.ip();
    if proxy_ip.is_ipv4()
        && !proxy_ip.is_unspecified()
        && !tproxy_config::is_private_ip(proxy_ip)
        && !bypasses.iter().any(|cidr| cidr.contains(&proxy_ip))
    {
        let host = IpCidr::new_host(proxy_ip);
        if seen.insert(host) {
            bypasses.push(host);
        }
    }
    bypasses
}

fn resolv_conf_bytes(tun_gateway: IpAddr) -> Vec<u8> {
    format!("nameserver {tun_gateway}\n\n").into_bytes()
}

fn install_transaction<O: MacosOps>(ops: &mut O, args: &TproxyArgs) -> io::Result<InstallRecord> {
    ops.flush_dns_cache();

    let primary = ops.primary_ipv4(&args.tun_name, args.tun_gateway)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no active physical IPv4 network service found on macOS",
        )
    })?;

    let gateway = IpAddr::V4(primary.gateway);
    let original_ipv4_forwarding = ops.get_ipv4_forwarding().ok();
    let restore_resolv_conf = ops.read_resolv_conf()?;
    let initial_dns_snapshot = ops.capture_service_dns(&primary.service_id, primary.service_name.as_deref())?;
    let mut modified_services = BTreeMap::new();
    modified_services.insert(primary.service_id.clone(), initial_dns_snapshot);

    let desired_bypasses = planned_bypasses(args);
    let mut record = InstallRecord {
        tun_name: args.tun_name.clone(),
        tun_gateway: args.tun_gateway,
        ipv4_default_route: args.ipv4_default_route,
        desired_bypasses,
        owned_bypasses: Vec::new(),
        owned_scoped_default: None,
        latest_gateway: gateway,
        active_primary: primary.clone(),
        modified_services,
        active_dns_service: None,
        restore_resolv_conf,
        original_ipv4_forwarding,
        removed: false,
    };

    let setup_result = (|| -> io::Result<()> {
        if original_ipv4_forwarding != Some(true) {
            ops.set_ipv4_forwarding(true)?;
        }
        ops.configure_tun_interface(&args.tun_name, args.tun_ip, args.tun_gateway, args.tun_netmask)?;

        // Install physical bypass routes before replacing the default route so
        // concurrent upstream traffic never transiently enters the TUN.
        install_bypass_routes(ops, &mut record, gateway)?;

        if args.ipv4_default_route {
            ops.set_scoped_default_route(gateway, &primary.interface)?;
            record.owned_scoped_default = Some((primary.interface.clone(), gateway));
            ops.set_unscoped_default_route(args.tun_gateway)?;
        }

        ops.write_resolv_conf(&resolv_conf_bytes(args.tun_gateway))?;
        ops.set_service_dns(&primary.service_id, primary.service_name.as_deref(), &[args.tun_gateway])?;
        record.active_dns_service = Some(primary.service_id.clone());
        ops.flush_dns_cache();
        Ok(())
    })();

    if let Err(error) = setup_result {
        let _ = cleanup_transaction(ops, &mut record);
        return Err(error);
    }

    log::info!(
        "macOS TUN setup committed on {} (gateway {}, service {}): {} bypass route(s), DNS {}",
        record.active_primary.interface,
        record.latest_gateway,
        record.active_primary.service_id,
        record.owned_bypasses.len(),
        record.tun_gateway
    );
    Ok(record)
}

fn install_bypass_routes<O: MacosOps>(ops: &mut O, record: &mut InstallRecord, gateway: IpAddr) -> io::Result<()> {
    for cidr in record.desired_bypasses.clone() {
        match ops.add_bypass_route(cidr, gateway) {
            Ok(true) => record.owned_bypasses.push((cidr, gateway)),
            Ok(false) => {
                log::debug!("macOS bypass route {cidr} already existed; preserving existing ownership");
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn replace_bypass_routes<O: MacosOps>(ops: &mut O, record: &mut InstallRecord, new_gateway: IpAddr) -> io::Result<()> {
    let previous = std::mem::take(&mut record.owned_bypasses);
    for (cidr, old_gateway) in previous {
        if let Err(error) = ops.delete_bypass_route(cidr, old_gateway) {
            log::debug!("Could not delete previous macOS bypass route {cidr} -> {old_gateway}: {error}");
        }
    }
    install_bypass_routes(ops, record, new_gateway)
}

fn reconcile_transaction<O: MacosOps>(ops: &mut O, record: &mut InstallRecord) -> io::Result<()> {
    let Some(next) = ops.primary_ipv4(&record.tun_name, record.tun_gateway)? else {
        // Offline / between Wi-Fi associations: retain owned state until a
        // physical IPv4 network returns.
        return Ok(());
    };

    let next_gateway = IpAddr::V4(next.gateway);
    let gateway_changed = next_gateway != record.latest_gateway;
    let interface_changed = next.interface != record.active_primary.interface;
    let service_changed = next.service_id != record.active_primary.service_id;
    let address_changed = next.addresses != record.active_primary.addresses;
    let default_stolen = record.ipv4_default_route && !ops.default_route_is_tun(&record.tun_name);
    let dns_drifted = match ops.service_state_dns(&next.service_id) {
        Ok(Some(servers)) => servers.as_slice() != [record.tun_gateway],
        Ok(None) => true,
        Err(_) => false,
    };

    if !gateway_changed && !interface_changed && !service_changed && !address_changed && !default_stolen && !dns_drifted {
        return Ok(());
    }

    log::info!(
        "Reconciling macOS TUN network state: interface {} -> {}, gateway {} -> {}, service {} -> {} \
         (default_stolen={}, dns_drifted={})",
        record.active_primary.interface,
        next.interface,
        record.latest_gateway,
        next_gateway,
        record.active_primary.service_id,
        next.service_id,
        default_stolen,
        dns_drifted
    );

    if gateway_changed || interface_changed || address_changed {
        replace_bypass_routes(ops, record, next_gateway)?;
    }

    if record.ipv4_default_route && (gateway_changed || interface_changed || default_stolen) {
        if let Some((old_iface, _)) = record.owned_scoped_default.take()
            && old_iface != next.interface
        {
            let _ = ops.delete_scoped_default_route(&old_iface);
        }
        ops.set_scoped_default_route(next_gateway, &next.interface)?;
        record.owned_scoped_default = Some((next.interface.clone(), next_gateway));
        ops.set_unscoped_default_route(record.tun_gateway)?;
    }

    // Commit route state before DNS mutations so a transient `networksetup`
    // error retries only DNS on the next tick instead of churning live routes.
    record.latest_gateway = next_gateway;
    record.active_primary.gateway = next.gateway;
    record.active_primary.interface = next.interface.clone();
    record.active_primary.addresses = next.addresses.clone();

    if service_changed {
        if !record.modified_services.contains_key(&next.service_id) {
            let snapshot = ops.capture_service_dns(&next.service_id, next.service_name.as_deref())?;
            record.modified_services.insert(next.service_id.clone(), snapshot);
        }
        if let Some(previous_service) = record.active_dns_service.take()
            && previous_service != next.service_id
            && let Some(snapshot) = record.modified_services.get(&previous_service)
            && let Err(error) = ops.restore_service_dns(&previous_service, snapshot)
        {
            log::debug!("Deferred restoring departed macOS service {previous_service} DNS until teardown: {error}");
        }
    }

    if service_changed || dns_drifted {
        ops.write_resolv_conf(&resolv_conf_bytes(record.tun_gateway))?;
        ops.set_service_dns(&next.service_id, next.service_name.as_deref(), &[record.tun_gateway])?;
        record.active_dns_service = Some(next.service_id.clone());
    }

    record.active_primary = next;
    ops.flush_dns_cache();
    Ok(())
}

fn cleanup_transaction<O: MacosOps>(ops: &mut O, record: &mut InstallRecord) -> io::Result<()> {
    if record.removed {
        return Ok(());
    }
    record.removed = true;

    // Refresh the latest physical gateway before restoring the default route in
    // case the network changed right before Stop arrived.
    if let Ok(Some(current)) = ops.primary_ipv4(&record.tun_name, record.tun_gateway) {
        record.latest_gateway = IpAddr::V4(current.gateway);
    }

    let mut first_error: Option<io::Error> = None;
    let mut remember_err = |result: io::Result<()>| {
        if let Err(error) = result
            && first_error.is_none()
        {
            first_error = Some(error);
        }
    };

    for (service_id, snapshot) in &record.modified_services {
        if let Err(error) = ops.restore_service_dns(service_id, snapshot) {
            log::warn!("Could not restore DNS on macOS service {service_id}: {error}");
            remember_err(Err(error));
        }
    }

    for (cidr, gateway) in std::mem::take(&mut record.owned_bypasses) {
        if let Err(error) = ops.delete_bypass_route(cidr, gateway) {
            log::debug!("Could not remove macOS bypass route {cidr} -> {gateway}: {error}");
        }
    }

    if record.ipv4_default_route {
        let _ = ops.delete_unscoped_default_route();
        if let Some((scoped_iface, _)) = record.owned_scoped_default.take() {
            let _ = ops.delete_scoped_default_route(&scoped_iface);
        }
        if let Err(error) = ops.set_unscoped_default_route(record.latest_gateway) {
            log::warn!("Could not restore macOS default route to {}: {error}", record.latest_gateway);
            remember_err(Err(error));
        }
    }

    if let Some(contents) = &record.restore_resolv_conf {
        remember_err(ops.write_resolv_conf(contents));
    }

    if let Some(original_forwarding) = record.original_ipv4_forwarding {
        remember_err(ops.set_ipv4_forwarding(original_forwarding));
    }

    ops.flush_dns_cache();
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

struct SystemMacosOps;

impl MacosOps for SystemMacosOps {
    fn primary_ipv4(&mut self, tun_name: &str, tun_gateway: IpAddr) -> io::Result<Option<PrimaryIpv4>> {
        let store = SCDynamicStoreBuilder::new("tun2proxy macos primary ipv4")
            .build()
            .ok_or_else(|| io::Error::other("failed to open macOS SCDynamicStore"))?;
        let Some(plist) = store.get("State:/Network/Global/IPv4") else {
            return Ok(None);
        };
        let Some(dict) = plist.downcast::<CFDictionary>() else {
            return Ok(None);
        };
        let Some(router_str) = cf_dict_string(&dict, "Router") else {
            return Ok(None);
        };
        let Some(interface) = cf_dict_string(&dict, "PrimaryInterface") else {
            return Ok(None);
        };
        let Some(service_id) = cf_dict_string(&dict, "PrimaryService") else {
            return Ok(None);
        };
        if (!tun_name.is_empty() && interface.eq_ignore_ascii_case(tun_name))
            || interface.starts_with("utun")
            || interface.starts_with("lo")
        {
            return Ok(None);
        }
        let Ok(gateway) = Ipv4Addr::from_str(&router_str) else {
            return Ok(None);
        };
        if IpAddr::V4(gateway) == tun_gateway {
            return Ok(None);
        }

        let service_name = lookup_service_friendly_name(&store, &service_id);
        let addresses = lookup_service_ipv4_addresses(&store, &service_id);
        Ok(Some(PrimaryIpv4 {
            gateway,
            interface,
            service_id,
            service_name,
            addresses,
        }))
    }

    fn default_route_is_tun(&mut self, tun_name: &str) -> bool {
        if tun_name.is_empty() {
            return true;
        }
        match netdev::get_default_interface() {
            Ok(iface) => iface.name.eq_ignore_ascii_case(tun_name),
            Err(_) => false,
        }
    }

    fn capture_service_dns(&mut self, service_id: &str, service_name: Option<&str>) -> io::Result<ServiceDnsSnapshot> {
        let resolved_name = match service_name {
            Some(name) if !name.is_empty() => Some(name.to_owned()),
            _ => {
                let store = SCDynamicStoreBuilder::new("tun2proxy macos service name")
                    .build()
                    .ok_or_else(|| io::Error::other("failed to open macOS SCDynamicStore"))?;
                lookup_service_friendly_name(&store, service_id)
            }
        };
        let setup_servers = match resolved_name.as_deref() {
            Some(name) => read_networksetup_dns(name)?,
            None => None,
        };
        let state_servers = self.service_state_dns(service_id)?;
        Ok(ServiceDnsSnapshot {
            service_name: resolved_name,
            setup_servers,
            state_servers,
        })
    }

    fn service_state_dns(&mut self, service_id: &str) -> io::Result<Option<Vec<IpAddr>>> {
        let store = SCDynamicStoreBuilder::new("tun2proxy macos get dns")
            .build()
            .ok_or_else(|| io::Error::other("failed to open macOS SCDynamicStore"))?;
        let key: CFString = format!("State:/Network/Service/{service_id}/DNS").as_str().into();
        let Some(result) = store.get(key) else {
            return Ok(None);
        };
        let Some(dict) = result.downcast::<CFDictionary>() else {
            return Ok(None);
        };
        let Some(addrs) = cf_dict_string_list(&dict, "ServerAddresses") else {
            return Ok(None);
        };
        let mut parsed = Vec::with_capacity(addrs.len());
        for addr in addrs {
            if let Ok(ip) = IpAddr::from_str(&addr) {
                parsed.push(ip);
            }
        }
        Ok((!parsed.is_empty()).then_some(parsed))
    }

    fn set_service_dns(&mut self, service_id: &str, service_name: Option<&str>, servers: &[IpAddr]) -> io::Result<()> {
        if servers.is_empty() {
            return Ok(());
        }
        write_dynamic_store_dns(service_id, Some(servers))?;
        let resolved_name = match service_name {
            Some(name) if !name.is_empty() => Some(name.to_owned()),
            _ => SCDynamicStoreBuilder::new("tun2proxy macos resolve service")
                .build()
                .and_then(|store| lookup_service_friendly_name(&store, service_id)),
        };
        if let Some(name) = resolved_name {
            let formatted = servers.iter().map(ToString::to_string).collect::<Vec<_>>();
            let mut args = Vec::with_capacity(formatted.len() + 2);
            args.push("-setdnsservers");
            args.push(name.as_str());
            args.extend(formatted.iter().map(String::as_str));
            run_checked("/usr/sbin/networksetup", &args)?;
        }
        Ok(())
    }

    fn restore_service_dns(&mut self, service_id: &str, snapshot: &ServiceDnsSnapshot) -> io::Result<()> {
        let resolved_name = SCDynamicStoreBuilder::new("tun2proxy macos restore service")
            .build()
            .and_then(|store| lookup_service_friendly_name(&store, service_id))
            .or_else(|| snapshot.service_name.clone());

        if let Some(name) = resolved_name.as_deref() {
            match &snapshot.setup_servers {
                Some(servers) if !servers.is_empty() => {
                    let formatted = servers.iter().map(ToString::to_string).collect::<Vec<_>>();
                    let mut args = Vec::with_capacity(formatted.len() + 2);
                    args.push("-setdnsservers");
                    args.push(name);
                    args.extend(formatted.iter().map(String::as_str));
                    run_checked("/usr/sbin/networksetup", &args)?;
                    let _ = write_dynamic_store_dns(service_id, Some(servers));
                }
                _ => {
                    run_checked("/usr/sbin/networksetup", &["-setdnsservers", name, "Empty"])?;
                    if let Some(state_servers) = &snapshot.state_servers
                        && !state_servers.is_empty()
                    {
                        let _ = write_dynamic_store_dns(service_id, Some(state_servers));
                    }
                }
            }
        } else if let Some(state_servers) = &snapshot.state_servers {
            let _ = write_dynamic_store_dns(service_id, Some(state_servers));
        }
        Ok(())
    }

    fn read_resolv_conf(&mut self) -> io::Result<Option<Vec<u8>>> {
        match std::fs::read(ETC_RESOLV_CONF_FILE) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn write_resolv_conf(&mut self, contents: &[u8]) -> io::Result<()> {
        if let Ok(current) = std::fs::read(ETC_RESOLV_CONF_FILE)
            && current == contents
        {
            return Ok(());
        }
        std::fs::write(ETC_RESOLV_CONF_FILE, contents)
    }

    fn get_ipv4_forwarding(&mut self) -> io::Result<bool> {
        let out = run_checked("/usr/sbin/sysctl", &["-n", "net.inet.ip.forwarding"])?;
        match out.trim() {
            "1" => Ok(true),
            "0" => Ok(false),
            other => Err(io::Error::other(format!("unexpected net.inet.ip.forwarding value `{other}`"))),
        }
    }

    fn set_ipv4_forwarding(&mut self, enabled: bool) -> io::Result<()> {
        if self.get_ipv4_forwarding().ok() == Some(enabled) {
            return Ok(());
        }
        let arg = if enabled {
            "net.inet.ip.forwarding=1"
        } else {
            "net.inet.ip.forwarding=0"
        };
        run_checked("/usr/sbin/sysctl", &["-w", arg]).map(|_| ())
    }

    fn configure_tun_interface(&mut self, tun_name: &str, tun_ip: IpAddr, tun_gateway: IpAddr, tun_netmask: IpAddr) -> io::Result<()> {
        let ip = tun_ip.to_string();
        let gw = tun_gateway.to_string();
        let mask = tun_netmask.to_string();
        run_checked("/sbin/ifconfig", &[tun_name, &ip, &gw, "netmask", &mask]).map(|_| ())
    }

    fn set_unscoped_default_route(&mut self, gateway: IpAddr) -> io::Result<()> {
        let _ = run_checked("/sbin/route", &["-n", "delete", "default"]);
        let gw = gateway.to_string();
        run_checked("/sbin/route", &["-n", "add", "default", &gw]).map(|_| ())
    }

    fn delete_unscoped_default_route(&mut self) -> io::Result<()> {
        let _ = run_checked("/sbin/route", &["-n", "delete", "default"]);
        Ok(())
    }

    fn set_scoped_default_route(&mut self, gateway: IpAddr, interface: &str) -> io::Result<()> {
        let _ = run_checked("/sbin/route", &["-n", "delete", "default", "-ifscope", interface]);
        let gw = gateway.to_string();
        run_checked("/sbin/route", &["-n", "add", "default", &gw, "-ifscope", interface]).map(|_| ())
    }

    fn delete_scoped_default_route(&mut self, interface: &str) -> io::Result<()> {
        let _ = run_checked("/sbin/route", &["-n", "delete", "default", "-ifscope", interface]);
        Ok(())
    }

    fn add_bypass_route(&mut self, cidr: IpCidr, gateway: IpAddr) -> io::Result<bool> {
        let dest = cidr.to_string();
        let gw = gateway.to_string();
        let output = std::process::Command::new("/sbin/route")
            .env("LC_ALL", "C")
            .args(["-n", "add", "-net", &dest, &gw])
            .output()?;
        if output.status.success() {
            return Ok(true);
        }
        let detail = command_detail(&output);
        if detail.contains("File exists") {
            return Ok(false);
        }
        Err(io::Error::other(format!("route -n add -net {dest} {gw} failed: {detail}")))
    }

    fn delete_bypass_route(&mut self, cidr: IpCidr, gateway: IpAddr) -> io::Result<()> {
        let dest = cidr.to_string();
        let gw = gateway.to_string();
        let output = std::process::Command::new("/sbin/route")
            .env("LC_ALL", "C")
            .args(["-n", "delete", "-net", &dest, &gw])
            .output()?;
        if output.status.success() {
            return Ok(());
        }
        let detail = command_detail(&output);
        if detail.contains("not in table") || detail.contains("No such process") {
            return Ok(());
        }
        Err(io::Error::other(format!("route -n delete -net {dest} {gw} failed: {detail}")))
    }

    fn flush_dns_cache(&mut self) {
        let _ = std::process::Command::new("/usr/bin/dscacheutil").arg("-flushcache").output();
        let _ = std::process::Command::new("/usr/bin/killall")
            .args(["-HUP", "mDNSResponder"])
            .output();
    }
}

fn write_dynamic_store_dns(service_id: &str, servers: Option<&[IpAddr]>) -> io::Result<()> {
    let Some(servers) = servers else {
        return Ok(());
    };
    if servers.is_empty() {
        return Ok(());
    }
    let store = SCDynamicStoreBuilder::new("tun2proxy macos set dns")
        .build()
        .ok_or_else(|| io::Error::other("failed to open macOS SCDynamicStore"))?;
    let cf_strings = servers.iter().map(|ip| CFString::from(ip.to_string().as_str())).collect::<Vec<_>>();
    let array = CFArray::from_CFTypes(&cf_strings);
    let dict = CFDictionary::from_CFType_pairs(&[(CFString::from("ServerAddresses"), array)]);
    let key: CFString = format!("State:/Network/Service/{service_id}/DNS").as_str().into();
    if !store.set::<CFString, CFDictionary>(key, dict.to_untyped()) {
        log::debug!("Could not write State:/Network/Service/{service_id}/DNS in SCDynamicStore");
    }
    Ok(())
}

fn read_networksetup_dns(service_name: &str) -> io::Result<Option<Vec<IpAddr>>> {
    let out = run_checked("/usr/sbin/networksetup", &["-getdnsservers", service_name])?;
    if out.contains("aren't any DNS Servers set") {
        return Ok(None);
    }
    let mut servers = Vec::new();
    for line in out.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let ip = IpAddr::from_str(line).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        servers.push(ip);
    }
    Ok((!servers.is_empty()).then_some(servers))
}

fn run_checked(program: &str, args: &[&str]) -> io::Result<String> {
    let output = std::process::Command::new(program).env("LC_ALL", "C").args(args).output()?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    Err(io::Error::other(format!(
        "{program} {} failed: {}",
        args.join(" "),
        command_detail(&output)
    )))
}

fn command_detail(output: &std::process::Output) -> String {
    let bytes = if output.stderr.is_empty() { &output.stdout } else { &output.stderr };
    String::from_utf8_lossy(bytes).trim().to_owned()
}

fn cf_dict_entry<T: CFPropertyListSubClass>(dict: &CFDictionary, key: &str) -> Option<T> {
    let cf_key = CFString::from(key);
    let result = dict.find(cf_key.as_CFTypeRef())?;
    if result.is_null() {
        return None;
    }
    // SAFETY: `result` is a non-null CFTypeRef borrowed from `dict` for the duration of this call.
    let plist = unsafe { CFPropertyList::wrap_under_get_rule(*result) };
    plist.downcast::<T>()
}

fn cf_dict_string(dict: &CFDictionary, key: &str) -> Option<String> {
    cf_dict_entry::<CFString>(dict, key).map(|s| s.to_string())
}

fn cf_dict_string_list(dict: &CFDictionary, key: &str) -> Option<Vec<String>> {
    let array = cf_dict_entry::<CFArray>(dict, key)?;
    let mut out = Vec::with_capacity(array.len() as usize);
    for item in array.iter() {
        if item.is_null() {
            continue;
        }
        // SAFETY: `item` is a non-null CFTypeRef element borrowed from `array`.
        let plist = unsafe { CFPropertyList::wrap_under_get_rule(*item) };
        if let Some(value) = plist.downcast::<CFString>() {
            out.push(value.to_string());
        }
    }
    Some(out)
}

fn lookup_service_friendly_name(store: &system_configuration::dynamic_store::SCDynamicStore, service_id: &str) -> Option<String> {
    let path: CFString = format!("Setup:/Network/Service/{service_id}").as_str().into();
    let plist = store.get(path)?;
    let service_dict = plist.downcast::<CFDictionary>()?;
    cf_dict_string(&service_dict, "UserDefinedName")
}

fn lookup_service_ipv4_addresses(store: &system_configuration::dynamic_store::SCDynamicStore, service_id: &str) -> Vec<Ipv4Addr> {
    let path: CFString = format!("State:/Network/Service/{service_id}/IPv4").as_str().into();
    let Some(plist) = store.get(path) else {
        return Vec::new();
    };
    let Some(dict) = plist.downcast::<CFDictionary>() else {
        return Vec::new();
    };
    let Some(list) = cf_dict_string_list(&dict, "Addresses") else {
        return Vec::new();
    };
    list.into_iter().filter_map(|value| Ipv4Addr::from_str(&value).ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    struct FakeMacosOps {
        primary: Option<PrimaryIpv4>,
        unscoped_default: Option<IpAddr>,
        scoped_defaults: BTreeMap<String, IpAddr>,
        bypasses: BTreeMap<IpCidr, IpAddr>,
        service_setup_dns: BTreeMap<String, Option<Vec<IpAddr>>>,
        service_state_dns: BTreeMap<String, Option<Vec<IpAddr>>>,
        resolv_conf: Option<Vec<u8>>,
        forwarding: bool,
        flushes: usize,
    }

    impl FakeMacosOps {
        fn wifi_initial() -> Self {
            let mut service_setup_dns = BTreeMap::new();
            service_setup_dns.insert("svc-wifi".into(), None);
            service_setup_dns.insert("svc-eth".into(), Some(vec!["9.9.9.9".parse().unwrap()]));

            let mut service_state_dns = BTreeMap::new();
            service_state_dns.insert("svc-wifi".into(), Some(vec!["192.168.21.1".parse().unwrap()]));
            service_state_dns.insert("svc-eth".into(), Some(vec!["9.9.9.9".parse().unwrap()]));

            Self {
                primary: Some(PrimaryIpv4 {
                    gateway: Ipv4Addr::new(192, 168, 21, 1),
                    interface: "en1".into(),
                    service_id: "svc-wifi".into(),
                    service_name: Some("Wi-Fi".into()),
                    addresses: vec![Ipv4Addr::new(192, 168, 21, 37)],
                }),
                unscoped_default: Some("192.168.21.1".parse().unwrap()),
                scoped_defaults: BTreeMap::new(),
                bypasses: BTreeMap::new(),
                service_setup_dns,
                service_state_dns,
                resolv_conf: Some(b"nameserver 192.168.21.1\n".to_vec()),
                forwarding: false,
                flushes: 0,
            }
        }
    }

    impl MacosOps for FakeMacosOps {
        fn primary_ipv4(&mut self, _tun_name: &str, _tun_gateway: IpAddr) -> io::Result<Option<PrimaryIpv4>> {
            Ok(self.primary.clone())
        }

        fn default_route_is_tun(&mut self, _tun_name: &str) -> bool {
            self.unscoped_default == Some("10.0.0.1".parse().unwrap())
        }

        fn capture_service_dns(&mut self, service_id: &str, service_name: Option<&str>) -> io::Result<ServiceDnsSnapshot> {
            Ok(ServiceDnsSnapshot {
                service_name: service_name.map(ToOwned::to_owned),
                setup_servers: self.service_setup_dns.get(service_id).cloned().flatten(),
                state_servers: self.service_state_dns.get(service_id).cloned().flatten(),
            })
        }

        fn service_state_dns(&mut self, service_id: &str) -> io::Result<Option<Vec<IpAddr>>> {
            Ok(self.service_state_dns.get(service_id).cloned().flatten())
        }

        fn set_service_dns(&mut self, service_id: &str, _service_name: Option<&str>, servers: &[IpAddr]) -> io::Result<()> {
            self.service_setup_dns.insert(service_id.to_owned(), Some(servers.to_vec()));
            self.service_state_dns.insert(service_id.to_owned(), Some(servers.to_vec()));
            Ok(())
        }

        fn restore_service_dns(&mut self, service_id: &str, snapshot: &ServiceDnsSnapshot) -> io::Result<()> {
            self.service_setup_dns.insert(service_id.to_owned(), snapshot.setup_servers.clone());
            self.service_state_dns.insert(service_id.to_owned(), snapshot.state_servers.clone());
            Ok(())
        }

        fn read_resolv_conf(&mut self) -> io::Result<Option<Vec<u8>>> {
            Ok(self.resolv_conf.clone())
        }

        fn write_resolv_conf(&mut self, contents: &[u8]) -> io::Result<()> {
            self.resolv_conf = Some(contents.to_vec());
            Ok(())
        }

        fn get_ipv4_forwarding(&mut self) -> io::Result<bool> {
            Ok(self.forwarding)
        }

        fn set_ipv4_forwarding(&mut self, enabled: bool) -> io::Result<()> {
            self.forwarding = enabled;
            Ok(())
        }

        fn configure_tun_interface(
            &mut self,
            _tun_name: &str,
            _tun_ip: IpAddr,
            _tun_gateway: IpAddr,
            _tun_netmask: IpAddr,
        ) -> io::Result<()> {
            Ok(())
        }

        fn set_unscoped_default_route(&mut self, gateway: IpAddr) -> io::Result<()> {
            self.unscoped_default = Some(gateway);
            Ok(())
        }

        fn delete_unscoped_default_route(&mut self) -> io::Result<()> {
            self.unscoped_default = None;
            Ok(())
        }

        fn set_scoped_default_route(&mut self, gateway: IpAddr, interface: &str) -> io::Result<()> {
            self.scoped_defaults.insert(interface.to_owned(), gateway);
            Ok(())
        }

        fn delete_scoped_default_route(&mut self, interface: &str) -> io::Result<()> {
            self.scoped_defaults.remove(interface);
            Ok(())
        }

        fn add_bypass_route(&mut self, cidr: IpCidr, gateway: IpAddr) -> io::Result<bool> {
            if self.bypasses.contains_key(&cidr) {
                return Ok(false);
            }
            self.bypasses.insert(cidr, gateway);
            Ok(true)
        }

        fn delete_bypass_route(&mut self, cidr: IpCidr, gateway: IpAddr) -> io::Result<()> {
            if self.bypasses.get(&cidr) == Some(&gateway) {
                self.bypasses.remove(&cidr);
            }
            Ok(())
        }

        fn flush_dns_cache(&mut self) {
            self.flushes += 1;
        }
    }

    fn test_args(node: IpCidr) -> TproxyArgs {
        TproxyArgs::new()
            .tun_name("utun6")
            .proxy_addr(SocketAddr::from(([127, 0, 0, 1], 10801)))
            .bypass_ips(&[node, IpCidr::from_str("2001:db8::1/128").unwrap()])
    }

    #[test]
    fn gateway_and_subnet_roam_updates_proxy_bypass_and_scoped_default_routes() {
        let node = IpCidr::from_str("179.253.238.60/32").unwrap();
        let args = test_args(node);
        let mut ops = FakeMacosOps::wifi_initial();
        let mut record = install_transaction(&mut ops, &args).unwrap();

        assert!(ops.forwarding);
        assert_eq!(ops.bypasses.get(&node), Some(&"192.168.21.1".parse().unwrap()));
        assert_eq!(ops.bypasses.len(), 1, "IPv6 bypass CIDRs must not target IPv4 gateways");
        assert_eq!(ops.scoped_defaults.get("en1"), Some(&"192.168.21.1".parse().unwrap()));
        assert_eq!(ops.unscoped_default, Some("10.0.0.1".parse().unwrap()));

        // Transient Wi-Fi drop followed by re-association onto 10.156.223.0/24
        // (and DHCP temporarily rewriting the default route + service DNS).
        ops.primary = None;
        reconcile_transaction(&mut ops, &mut record).unwrap();
        assert_eq!(ops.bypasses.get(&node), Some(&"192.168.21.1".parse().unwrap()));

        ops.primary = Some(PrimaryIpv4 {
            gateway: Ipv4Addr::new(10, 156, 223, 1),
            interface: "en1".into(),
            service_id: "svc-wifi".into(),
            service_name: Some("Wi-Fi".into()),
            addresses: vec![Ipv4Addr::new(10, 156, 223, 29)],
        });
        ops.unscoped_default = Some("10.156.223.1".parse().unwrap());
        ops.service_state_dns
            .insert("svc-wifi".into(), Some(vec!["10.156.223.1".parse().unwrap()]));

        reconcile_transaction(&mut ops, &mut record).unwrap();
        assert_eq!(ops.bypasses.get(&node), Some(&"10.156.223.1".parse().unwrap()));
        assert_eq!(ops.scoped_defaults.get("en1"), Some(&"10.156.223.1".parse().unwrap()));
        assert_eq!(ops.unscoped_default, Some("10.0.0.1".parse().unwrap()));
        assert_eq!(
            ops.service_state_dns.get("svc-wifi"),
            Some(&Some(vec!["10.0.0.1".parse().unwrap()]))
        );

        cleanup_transaction(&mut ops, &mut record).unwrap();
        assert!(ops.bypasses.is_empty());
        assert!(ops.scoped_defaults.is_empty());
        // Teardown restores the CURRENT physical gateway, not the departed 192.168.21.1.
        assert_eq!(ops.unscoped_default, Some("10.156.223.1".parse().unwrap()));
        assert_eq!(ops.service_setup_dns.get("svc-wifi"), Some(&None));
        assert!(!ops.forwarding);
        assert_eq!(ops.resolv_conf.as_deref(), Some(b"nameserver 192.168.21.1\n".as_slice()));
    }

    #[test]
    fn switching_network_services_restores_departed_service_dns_and_cleans_up_all() {
        let node = IpCidr::from_str("179.253.238.60/32").unwrap();
        let args = test_args(node);
        let mut ops = FakeMacosOps::wifi_initial();
        let mut record = install_transaction(&mut ops, &args).unwrap();

        ops.primary = Some(PrimaryIpv4 {
            gateway: Ipv4Addr::new(10, 0, 5, 1),
            interface: "en8".into(),
            service_id: "svc-eth".into(),
            service_name: Some("USB Ethernet".into()),
            addresses: vec![Ipv4Addr::new(10, 0, 5, 42)],
        });
        reconcile_transaction(&mut ops, &mut record).unwrap();

        assert!(!ops.scoped_defaults.contains_key("en1"));
        assert_eq!(ops.scoped_defaults.get("en8"), Some(&"10.0.5.1".parse().unwrap()));
        assert_eq!(ops.bypasses.get(&node), Some(&"10.0.5.1".parse().unwrap()));
        // Departed Wi-Fi service was restored immediately to DHCP (None), while Ethernet is now 10.0.0.1.
        assert_eq!(ops.service_setup_dns.get("svc-wifi"), Some(&None));
        assert_eq!(ops.service_setup_dns.get("svc-eth"), Some(&Some(vec!["10.0.0.1".parse().unwrap()])));

        cleanup_transaction(&mut ops, &mut record).unwrap();
        assert_eq!(ops.service_setup_dns.get("svc-eth"), Some(&Some(vec!["9.9.9.9".parse().unwrap()])));
        assert_eq!(ops.unscoped_default, Some("10.0.5.1".parse().unwrap()));
    }
}
