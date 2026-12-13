#[cfg(all(target_os = "linux", feature = "unshare"))]
extern crate bincode_next as bincode;

#[cfg(feature = "udpgw")]
use crate::udpgw::UdpGwClient;
use crate::{
    directions::{IncomingDataEvent, IncomingDirection, OutgoingDirection},
    dns_routing::DnsOverride,
    http::HttpManager,
    no_proxy::NoProxyManager,
    session_info::{IpProtocol, SessionInfo},
    virtual_dns::VirtualDns,
};
pub use clap::ValueEnum;
use ipstack::{IpStackStream, IpStackTcpStream, IpStackUdpStream, IpStackUnknownTransport};
use proxy_handler::{ProxyHandler, ProxyHandlerManager};
use socks::SocksProxyManager;
pub use socks5_impl::UserKey;
#[cfg(feature = "udpgw")]
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::{
    io::ErrorKind,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpSocket, TcpStream, UdpSocket},
    sync::{Mutex, mpsc::Receiver},
};
pub use tokio_util::sync::CancellationToken;
use tproxy_config::is_private_ip;
#[cfg(feature = "udpgw")]
use udpgw::{UDPGW_KEEPALIVE_TIME, UDPGW_MAX_CONNECTIONS, UdpGwClientStream, UdpGwResponse};

pub use log::LevelFilter;
pub use socks5_impl::{ProxyParameters, ProxyType};
pub use {
    args::{ArgDns, ArgUdpStrategy, Args},
    error::{BoxError, Error, Result},
    process_bypass::{ProcessBypass, normalize_process_name},
    traffic_status::{TrafficStatus, tun2proxy_set_traffic_status_callback},
    virtual_dns::VirtualDnsState,
};

pub use dns_routing::TunDnsResolver;
#[cfg(target_os = "macos")]
pub use general_api::validate_macos_capture_routes;
pub use general_api::{
    NetworkTeardownError, general_run_async, general_run_async_with_process_bypass, general_run_async_with_process_bypass_and_ready,
    general_run_async_with_process_bypass_and_ready_and_virtual_dns, general_run_async_with_process_bypass_and_virtual_dns,
};
#[cfg(windows)]
pub use windows_network_config::{WindowsPreparedBypass, WindowsRouteBypass};

pub const FORCE_EXIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Packet MTU used by tun2proxy unless the caller explicitly overrides it.
///
/// The `tun` crate exposes Wintun's maximum packet size (`u16::MAX`) as its
/// Windows default. That is a driver buffer limit, not a generally routable
/// interface MTU. In particular, WSL mirrored networking presents the Wintun
/// route through a 1500-byte virtual NIC and silently loses oversized TCP
/// packets. Keep the default at the Ethernet-safe value on every platform.
pub const DEFAULT_MTU: u16 = 1500;

mod android;
mod args;
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
pub mod direct;
mod directions;
mod dns;
mod dns_routing;
mod dns_transactions;
mod dump_logger;
mod error;
mod general_api;
mod http;
pub mod icmp;
#[cfg(target_os = "macos")]
mod macos_network_config;
#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
mod network_config;
mod no_proxy;
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
mod physical_dns;
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
mod process;
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
pub use process::{LocalProcessMatcher, SessionPolicy};
mod process_bypass;
mod process_profile;
pub use process_profile::ProcessProfile;
mod proxy_handler;
mod session_info;
pub mod socket_transfer;
mod socks;
mod traffic_status;
#[cfg(windows)]
mod udp_bypass;
#[cfg(feature = "udpgw")]
pub mod udpgw;
mod virtual_dns;
#[doc(hidden)]
pub mod win_svc;
#[cfg(windows)]
#[doc(hidden)]
#[path = "bin/windows_elevation/mod.rs"]
pub mod windows_elevation;
#[cfg(windows)]
mod windows_network_config;

const DNS_PORT: u16 = 53;
const DNS_OVER_TLS_PORT: u16 = 853;
const MAX_OUTSTANDING_DNS_QUERIES: usize = 256;
const ICMP_V4_PROTOCOL: u8 = 1;
const ICMP_V6_PROTOCOL: u8 = 58;

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos", test))]
fn is_local_multicast_destination(address: IpAddr) -> bool {
    address.is_multicast()
}

fn icmp_type_code(protocol: u8, payload: &[u8]) -> Option<(u8, u8)> {
    if protocol != ICMP_V4_PROTOCOL && protocol != ICMP_V6_PROTOCOL {
        return None;
    }
    payload.first().zip(payload.get(1)).map(|(&kind, &code)| (kind, code))
}

fn log_unknown_transport(packet: &IpStackUnknownTransport) {
    let protocol = packet.ip_protocol().0;
    let payload = packet.payload();
    let type_code = icmp_type_code(protocol, payload);
    match (protocol, type_code) {
        // Android emits this after a QUIC/UDP socket has already closed and a
        // late relayed response reaches its old port. It is feedback about the
        // dead UDP flow, not evidence that the VPN itself has no connectivity.
        (ICMP_V4_PROTOCOL, Some((3, 3))) | (ICMP_V6_PROTOCOL, Some((1, 4))) => log::debug!(
            "Discarding late UDP port-unreachable feedback {} -> {}, payload {} bytes",
            packet.src_addr(),
            packet.dst_addr(),
            payload.len()
        ),
        (ICMP_V4_PROTOCOL, Some((3, 4))) | (ICMP_V6_PROTOCOL, Some((2, _))) => log::warn!(
            "Discarding path-MTU feedback {} -> {}, ICMP type/code {:?}, payload {} bytes; consider lowering the VPN MTU",
            packet.src_addr(),
            packet.dst_addr(),
            type_code,
            payload.len()
        ),
        (_, Some((kind, code))) => log::info!(
            "Unhandled ICMP transport {} -> {}, protocol {protocol}, type {kind}, code {code}, payload {} bytes",
            packet.src_addr(),
            packet.dst_addr(),
            payload.len()
        ),
        _ => log::info!(
            "Unhandled transport {} -> {}, IP protocol {:?}, payload {} bytes",
            packet.src_addr(),
            packet.dst_addr(),
            packet.ip_protocol(),
            payload.len()
        ),
    }
}

#[derive(Debug, Default)]
struct SessionCounts {
    total: AtomicUsize,
    tcp: AtomicUsize,
    udp: AtomicUsize,
    rejected_udp: AtomicUsize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SessionCountSnapshot {
    total: usize,
    tcp: usize,
    udp: usize,
}

impl SessionCounts {
    /// Admission runs on one task. Leave an eighth of the slots available for
    /// TCP and DNS when short-lived UDP sources churn faster than expiry.
    /// Count UDP, not the total, so a busy TCP workload can still start UDP.
    fn reserve_for_tcp_and_dns(&self, destination_port: u16, max_sessions: usize) -> bool {
        let reserve = max_sessions / 8;
        if reserve == 0 || destination_port == DNS_PORT || self.udp.load(Relaxed) < max_sessions - reserve {
            return false;
        }
        if self.rejected_udp.fetch_add(1, Relaxed) == 0 {
            log::warn!("TUN UDP limit reached; reserving {reserve}/{max_sessions} slots for TCP and DNS");
        }
        true
    }

    fn try_acquire(self: &Arc<Self>, protocol: IpProtocol, max_sessions: usize) -> Option<SessionPermit> {
        self.total
            .try_update(Relaxed, Relaxed, |count| (count < max_sessions).then_some(count + 1))
            .ok()?;
        self.protocol_count(protocol).fetch_add(1, Relaxed);
        let snapshot = self.snapshot();
        log::trace!("Session count total={}, TCP={}, UDP={}", snapshot.total, snapshot.tcp, snapshot.udp);
        Some(SessionPermit {
            counts: Arc::clone(self),
            protocol,
        })
    }

    fn snapshot(&self) -> SessionCountSnapshot {
        SessionCountSnapshot {
            total: self.total.load(Relaxed),
            tcp: self.tcp.load(Relaxed),
            udp: self.udp.load(Relaxed),
        }
    }

    fn protocol_count(&self, protocol: IpProtocol) -> &AtomicUsize {
        match protocol {
            IpProtocol::Tcp => &self.tcp,
            IpProtocol::Udp => &self.udp,
            _ => unreachable!("only TCP and UDP sessions are admitted"),
        }
    }
}

#[derive(Debug)]
struct SessionPermit {
    counts: Arc<SessionCounts>,
    protocol: IpProtocol,
}

impl Drop for SessionPermit {
    fn drop(&mut self) {
        self.counts.protocol_count(self.protocol).fetch_sub(1, Relaxed);
        self.counts.total.fetch_sub(1, Relaxed);
        let snapshot = self.counts.snapshot();
        log::trace!("Session count total={}, TCP={}, UDP={}", snapshot.total, snapshot.tcp, snapshot.udp);
    }
}

fn log_session_limit(protocol: IpProtocol, max_sessions: usize, counts: &SessionCounts) {
    let snapshot = counts.snapshot();
    log::warn!(
        "TUN session limit reached: total={}/{}, TCP={}, UDP={}; dropping new {} session",
        snapshot.total,
        max_sessions,
        snapshot.tcp,
        snapshot.udp,
        protocol
    );
}

/// Physical interface a process-bypass direct relay egresses through. On
/// platforms without the feature this is an uninhabited type, so the threaded
/// `Option<DirectBind>` is always `None` and carries zero cost.
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
type DirectBind = Arc<direct::BindInterface>;
#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
type DirectBind = std::convert::Infallible;

/// Outcome of constructing a per-session proxy handler.
type HandlerResult = std::io::Result<Arc<Mutex<dyn ProxyHandler>>>;

/// Run one established relay until it finishes normally or a live process
/// policy update changes whether its source process should bypass the proxy.
/// A `None` result requires the TCP caller to explicitly reset the captured
/// stream: dropping a userspace relay alone does not notify the application.
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
async fn run_until_process_policy_change<F, T>(relay: F, policy: Option<process::SessionPolicy>) -> Option<T>
where
    F: std::future::Future<Output = T>,
{
    let Some(policy) = policy else {
        return Some(relay.await);
    };
    tokio::select! {
        result = relay => Some(result),
        _ = policy.wait_for_routing_change() => None,
    }
}

#[derive(Hash, Copy, Clone, Eq, PartialEq, Debug)]
#[cfg_attr(
    all(target_os = "linux", feature = "unshare"),
    derive(bincode::Encode, bincode::Decode, serde::Serialize, serde::Deserialize)
)]
pub enum SocketProtocol {
    Tcp,
    Udp,
}

#[derive(Hash, Copy, Clone, Eq, PartialEq, Debug)]
#[cfg_attr(
    all(target_os = "linux", feature = "unshare"),
    derive(bincode::Encode, bincode::Decode, serde::Serialize, serde::Deserialize)
)]
pub enum SocketDomain {
    IpV4,
    IpV6,
}

impl From<IpAddr> for SocketDomain {
    fn from(value: IpAddr) -> Self {
        match value {
            IpAddr::V4(_) => Self::IpV4,
            IpAddr::V6(_) => Self::IpV6,
        }
    }
}

struct SocketQueue {
    tcp_v4: Mutex<Receiver<TcpSocket>>,
    tcp_v6: Option<Mutex<Receiver<TcpSocket>>>,
    udp_v4: Mutex<Receiver<UdpSocket>>,
    udp_v6: Option<Mutex<Receiver<UdpSocket>>>,
}

impl SocketQueue {
    async fn recv_tcp(&self, domain: SocketDomain) -> Result<TcpSocket, std::io::Error> {
        let receiver = match domain {
            SocketDomain::IpV4 => &self.tcp_v4,
            SocketDomain::IpV6 => self.tcp_v6.as_ref().ok_or_else(|| std::io::Error::from(ErrorKind::Unsupported))?,
        };
        receiver.lock().await.recv().await.ok_or(ErrorKind::Other.into())
    }
    async fn recv_udp(&self, domain: SocketDomain) -> Result<UdpSocket, std::io::Error> {
        let receiver = match domain {
            SocketDomain::IpV4 => &self.udp_v4,
            SocketDomain::IpV6 => self.udp_v6.as_ref().ok_or_else(|| std::io::Error::from(ErrorKind::Unsupported))?,
        };
        receiver.lock().await.recv().await.ok_or(ErrorKind::Other.into())
    }
}

#[cfg(all(target_os = "linux", feature = "unshare"))]
fn create_socket_queue(
    socket: Arc<Mutex<tokio::net::UnixDatagram>>,
    ipv6_enabled: bool,
    tasks: &mut tokio::task::JoinSet<()>,
) -> SocketQueue {
    use crate::socket_transfer::request_sockets;
    use tokio::sync::mpsc::channel;

    macro_rules! create_receiver {
        ($domain:ident) => {{
            const SOCKETS_PER_REQUEST: usize = 64;

            let socket = socket.clone();
            let (tx, rx) = channel(SOCKETS_PER_REQUEST);
            tasks.spawn(async move {
                loop {
                    let sockets = match request_sockets(socket.lock().await, SocketDomain::$domain, SOCKETS_PER_REQUEST as u32).await {
                        Ok(sockets) => sockets,
                        Err(err) => {
                            log::warn!("Socket allocation request failed: {err}");
                            continue;
                        }
                    };
                    for socket in sockets {
                        if tx.send(socket).await.is_err() {
                            return;
                        }
                    }
                }
            });
            Mutex::new(rx)
        }};
    }

    SocketQueue {
        tcp_v4: create_receiver!(IpV4),
        tcp_v6: ipv6_enabled.then(|| create_receiver!(IpV6)),
        udp_v4: create_receiver!(IpV4),
        udp_v6: ipv6_enabled.then(|| create_receiver!(IpV6)),
    }
}

async fn create_tcp_stream(
    socket_queue: &Option<Arc<SocketQueue>>,
    peer: SocketAddr,
    bind: Option<&DirectBind>,
) -> std::io::Result<TcpStream> {
    // Process-bypass direct relays must egress through the physical interface so
    // they are not re-captured by the TUN. This only applies on the normal
    // (non-socket-transfer) path.
    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
    if let Some(iface) = bind {
        if socket_queue.is_none() {
            return direct::connect_tcp_bound(peer, iface).await;
        }
        log::warn!("process-bypass direct relay is incompatible with socket transfer; using default routing");
    }
    let _ = &bind;
    match &socket_queue {
        None => TcpStream::connect(peer).await,
        Some(queue) => queue.recv_tcp(peer.ip().into()).await?.connect(peer).await,
    }
}

/// A connected UDP socket must use send/recv. udp-stream's send_to on a
/// connected socket returns EISCONN on macOS. Keeping the socket here also
/// gives session cancellation ownership of the receiver, without a detached
/// background task or a second packet queue.
struct ConnectedUdpStream(UdpSocket);

impl AsyncRead for ConnectedUdpStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.0.poll_recv(cx, buf)
    }
}

impl AsyncWrite for ConnectedUdpStream {
    fn poll_write(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        self.0.poll_send(cx, buf)
    }
    fn poll_flush(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

async fn create_udp_stream(
    socket_queue: &Option<Arc<SocketQueue>>,
    peer: SocketAddr,
    bind: Option<&DirectBind>,
) -> std::io::Result<ConnectedUdpStream> {
    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
    if let Some(iface) = bind {
        if socket_queue.is_none() {
            let socket = direct::bind_udp_bound(peer, iface)?;
            return Ok(ConnectedUdpStream(socket));
        }
        log::warn!("process-bypass direct relay is incompatible with socket transfer; using default routing");
    }
    let _ = &bind;
    match &socket_queue {
        None => {
            let bind_addr = match peer {
                // NetworkExtension's socket policy can accept connect() on a
                // wildcard-bound loopback UDP socket, then reject its first
                // send with EADDRNOTAVAIL. Bind the source to loopback before
                // connecting to the local SOCKS relay.
                SocketAddr::V4(addr) if addr.ip().is_loopback() => SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
                SocketAddr::V6(addr) if addr.ip().is_loopback() => SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0)),
                SocketAddr::V4(_) => SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0)),
                SocketAddr::V6(_) => SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)),
            };
            let socket = UdpSocket::bind(bind_addr).await?;
            socket.connect(peer).await?;
            Ok(ConnectedUdpStream(socket))
        }
        Some(queue) => {
            let socket = queue.recv_udp(peer.ip().into()).await?;
            socket.connect(peer).await?;
            Ok(ConnectedUdpStream(socket))
        }
    }
}

/// Replace a stale virtual-DNS destination with a real address before opening a
/// physical-interface-bound process bypass relay.
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
async fn restore_bypass_destination(
    info: &mut SessionInfo,
    virtual_dns: Option<&Arc<Mutex<VirtualDns>>>,
    dns_addr: IpAddr,
    bind: Option<&DirectBind>,
) -> std::io::Result<()> {
    let domain = resolve_virtual_domain(virtual_dns, info.dst.ip()).await?;
    let Some(domain) = domain else {
        return Ok(());
    };
    let bind = bind.ok_or_else(|| std::io::Error::other("process-bypass physical interface is unavailable"))?;
    let fake_destination = info.dst;
    let destination = direct::resolve_domain_bound(&domain, info.dst.port(), dns_addr, info.dst.is_ipv6(), bind).await?;
    info.dst = destination;
    log::info!("restored process-bypass destination `{domain}` from virtual address {fake_destination} to {destination}");
    Ok(())
}

/// Resolve a fake-IP destination and reject stale fake addresses explicitly.
/// Forwarding an unmapped 198.18.0.0/15 address to the upstream proxy only
/// turns a recoverable application DNS-cache miss into a long timeout.
async fn resolve_virtual_domain(virtual_dns: Option<&Arc<Mutex<VirtualDns>>>, destination: IpAddr) -> std::io::Result<Option<Arc<str>>> {
    let Some(virtual_dns) = virtual_dns else {
        return Ok(None);
    };
    let mut virtual_dns = virtual_dns.lock().await;
    virtual_dns.touch_ip(&destination);
    if let Some(domain) = virtual_dns.resolve_ip(&destination) {
        return Ok(Some(domain));
    }
    if virtual_dns.contains_address(destination) {
        return Err(std::io::Error::new(
            ErrorKind::NotFound,
            format!("stale virtual DNS address {destination}; reconnect after refreshing DNS"),
        ));
    }
    Ok(None)
}

/// Resolve a virtual-DNS name before a direct UDP relay. Resolution itself uses
/// DNS-over-TCP through the configured proxy, so an Android resolver call
/// cannot re-enter the VPN DNS portal and return another fake IP.
async fn restore_direct_udp_destination(
    info: &mut SessionInfo,
    domain: Option<&str>,
    dns_servers: &[IpAddr],
    mgr: &Arc<dyn ProxyHandlerManager>,
    socket_queue: &Option<Arc<SocketQueue>>,
    bind: Option<&DirectBind>,
) -> std::io::Result<()> {
    let Some(domain) = domain else {
        return Ok(());
    };

    let virtual_destination = info.dst;
    let mut last_error = None;
    for &dns_addr in dns_servers {
        match resolve_domain_over_proxy(domain, info.dst.port(), dns_addr, info.dst.is_ipv6(), mgr, socket_queue, bind).await {
            Ok(destination) => {
                info.dst = destination;
                log::debug!(
                    "restored direct UDP destination `{domain}` from virtual address {virtual_destination} to {destination} via proxied DNS {dns_addr}"
                );
                return Ok(());
            }
            Err(error) => {
                log::debug!("proxied UDP destination lookup via {dns_addr} failed ({error}); trying next fallback if available");
                last_error = Some(error);
            }
        }
    }
    Err(last_error.unwrap_or_else(|| std::io::Error::other("no proxied DNS resolver configured")))
}

async fn resolve_domain_over_proxy(
    domain: &str,
    port: u16,
    dns_server: IpAddr,
    want_ipv6: bool,
    mgr: &Arc<dyn ProxyHandlerManager>,
    socket_queue: &Option<Arc<SocketQueue>>,
    bind: Option<&DirectBind>,
) -> std::io::Result<SocketAddr> {
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query, ResponseCode},
        rr::{Name, RecordType},
    };
    use std::{str::FromStr, sync::atomic::Ordering};

    static NEXT_QUERY_ID: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(1);
    const DNS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

    let resolver = SocketAddr::new(dns_server, DNS_PORT);
    let resolver_source = match resolver {
        SocketAddr::V4(_) => SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)),
    };
    let query_type = if want_ipv6 { RecordType::AAAA } else { RecordType::A };
    let mut current = domain.to_string();

    for _ in 0..dns::MAX_CNAME_DEPTH {
        let name = Name::from_str(&current).map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
        let query = Query::query(name, query_type);
        let request_id = NEXT_QUERY_ID.fetch_add(1, Ordering::Relaxed);
        let mut request = Message::new(request_id, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(query.clone());
        let request = request.to_vec().map_err(std::io::Error::other)?;

        let response = tokio::time::timeout(DNS_TIMEOUT, async {
            let info = SessionInfo::new(resolver_source, resolver, IpProtocol::Tcp);
            let proxy_handler = mgr.new_proxy_handler(info, None, false).await?;
            let proxy_addr = proxy_handler.lock().await.get_server_addr();
            let mut stream = create_tcp_stream(socket_queue, proxy_addr, bind).await?;
            handle_proxy_session(&mut stream, proxy_handler)
                .await
                .map_err(|error| std::io::Error::other(error.to_string()))?;

            let length = u16::try_from(request.len()).map_err(std::io::Error::other)?;
            stream.write_all(&length.to_be_bytes()).await?;
            stream.write_all(&request).await?;

            let mut length = [0_u8; 2];
            stream.read_exact(&mut length).await?;
            let mut response = vec![0_u8; u16::from_be_bytes(length) as usize];
            stream.read_exact(&mut response).await?;
            std::io::Result::Ok(response)
        })
        .await
        .map_err(|_| std::io::Error::new(ErrorKind::TimedOut, format!("proxied DNS query for `{current}` timed out")))??;

        let response = Message::from_vec(&response).map_err(std::io::Error::other)?;
        dns::validate_dns_response(&response, request_id, &query).map_err(|error| std::io::Error::new(ErrorKind::InvalidData, error))?;
        if response.response_code != ResponseCode::NoError {
            return Err(std::io::Error::other(format!(
                "proxied DNS query for `{current}` failed with {:?}",
                response.response_code
            )));
        }
        match dns::extract_address_or_cname(&response, &query).map_err(|error| std::io::Error::new(ErrorKind::NotFound, error))? {
            dns::AddressLookup::Address(ip) => return Ok(SocketAddr::new(ip, port)),
            dns::AddressLookup::Cname(name) => current = name,
        }
    }

    Err(std::io::Error::new(
        ErrorKind::InvalidData,
        format!("proxied DNS resolution for `{domain}` exceeded the CNAME limit"),
    ))
}

/// Destination policy supplied by an embedding application. DNS and explicit
/// process bypass are handled before this policy; it governs ordinary UDP.
#[derive(Clone, Debug)]
pub enum UdpRoute {
    Direct(SocketAddr),
    Proxy,
    Reject,
}

pub trait UdpRouter: std::fmt::Debug + Send + Sync {
    fn route<'a>(
        &'a self,
        destination: SocketAddr,
        domain: Option<&'a str>,
        proxy_enabled: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = UdpRoute> + Send + 'a>>;
}

/// Run the proxy server
/// # Arguments
/// * `device` - The network device to use
/// * `mtu` - The MTU of the network device
/// * `args` - The arguments to use
/// * `shutdown_token` - The token to exit the server
/// # Returns
/// * The number of sessions while exiting
pub async fn run<D>(device: D, mtu: u16, args: Args, shutdown_token: CancellationToken) -> crate::Result<usize>
where
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let process_bypass = ProcessBypass::new(args.bypass_process.clone());
    run_with_process_bypass(device, mtu, args, shutdown_token, process_bypass).await
}

/// Run the proxy server with a process list that may be replaced at runtime.
pub async fn run_with_process_bypass<D>(
    device: D,
    mtu: u16,
    args: Args,
    shutdown_token: CancellationToken,
    process_bypass: ProcessBypass,
) -> crate::Result<usize>
where
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    run_with_process_bypass_and_virtual_dns(device, mtu, args, shutdown_token, process_bypass, None).await
}

/// Run with an optional fake-IP state owned by an embedding application.
///
/// The regular CLI leaves this as `None` and receives an isolated resolver.
/// Long-running embedders can reuse one state across route restarts so cached
/// fake IPs do not become unreachable during an upstream hot switch.
pub async fn run_with_process_bypass_and_virtual_dns<D>(
    device: D,
    mtu: u16,
    args: Args,
    shutdown_token: CancellationToken,
    process_bypass: ProcessBypass,
    virtual_dns_state: Option<VirtualDnsState>,
) -> crate::Result<usize>
where
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    run_with_preselected_egress(
        device,
        mtu,
        args,
        shutdown_token,
        process_bypass,
        virtual_dns_state,
        NetworkEnvironment::Physical(None),
    )
    .await
}

/// The platform provider owns routes, DNS and exemption of its own sockets.
/// This entry point never creates a device, discovers an egress interface or
/// enumerates other processes. Only use it inside a system-managed VPN provider.
pub async fn run_with_system_managed_network<D>(
    device: D,
    mtu: u16,
    args: Args,
    shutdown_token: CancellationToken,
    virtual_dns_state: Option<VirtualDnsState>,
) -> crate::Result<usize>
where
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if args.setup || !args.bypass_process.is_empty() || args.bind_interface.is_some() || args.dns == ArgDns::Physical {
        return Err("system-managed packet tunnels cannot configure routes, bind an interface or match processes".into());
    }
    run_with_preselected_egress(
        device,
        mtu,
        args,
        shutdown_token,
        ProcessBypass::new(Vec::new()),
        virtual_dns_state,
        NetworkEnvironment::Provider,
    )
    .await
}

enum NetworkEnvironment {
    Physical(Option<DirectBind>),
    Provider,
}

async fn run_with_preselected_egress<D>(
    device: D,
    mtu: u16,
    args: Args,
    shutdown_token: CancellationToken,
    process_bypass: ProcessBypass,
    virtual_dns_state: Option<VirtualDnsState>,
    network_environment: NetworkEnvironment,
) -> crate::Result<usize>
where
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    log::info!("{} {} starting...", env!("CARGO_PKG_NAME"), version_info!());
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    if args.dns == ArgDns::Physical {
        return Err("physical DNS requires a desktop physical interface".into());
    }

    let server_addr = if let Some(addr) = args.proxy.addr.as_ref() {
        addr.resolve_using_tokio().await?.next()
    } else {
        None
    };

    if let Some(addr) = server_addr {
        log::info!("Proxy {} server: {addr}", args.proxy.proxy_type);
    }

    let key = args.proxy.credentials.clone();
    let dns_addr = args.dns_addr;
    let proxied_dns = args.proxied_dns.clone().unwrap_or_else(|| TunDnsResolver::single(dns_addr));
    let direct_dns_fallback = args.direct_dns_fallback.unwrap_or_else(|| proxied_dns.primary());
    let ipv6_enabled = args.ipv6_enabled;
    let udp_strategy = args.udp_strategy;
    let virtual_dns_portals = Arc::new(args.virtual_dns_portals.clone());
    // Keep every task created by this forwarding instance under one owner.
    // Dropping a bare tokio JoinHandle detaches its task, which previously let
    // old TCP/UDP sessions survive a TUN stop or hot switch. JoinSet aborts all
    // remaining children on drop and also lets normal shutdown await their
    // cancellation before route and DNS teardown begins.
    let mut managed_tasks = tokio::task::JoinSet::new();
    // Keep reverse mappings when Fake-IP is disabled: applications can retain
    // previous DNS answers across an upgrade or a change of DNS mode. Only the
    // Virtual branches below allocate new fake addresses.
    let virtual_dns = virtual_dns_state
        .map(|state| state.resolver())
        .or_else(|| (args.dns == ArgDns::Virtual).then(|| Arc::new(Mutex::new(VirtualDns::new(args.virtual_dns_pool)))));

    use socks5_impl::protocol::Version::{V4, V5};
    let mgr: Arc<dyn ProxyHandlerManager> = match (args.proxy.proxy_type, server_addr) {
        (ProxyType::None, _) => Arc::new(NoProxyManager::new()),
        (ProxyType::Socks5, Some(addr)) => Arc::new(SocksProxyManager::new(addr, V5, key)),
        (ProxyType::Socks4, Some(addr)) => Arc::new(SocksProxyManager::new(addr, V4, key)),
        (ProxyType::Http, Some(addr)) => Arc::new(HttpManager::new(addr, key)),
        (ProxyType::Mixed, _) => return Err("a mixed proxy type describes a listener, not an upstream proxy".into()),
        (proxy_type, None) => return Err(format!("the {proxy_type} proxy address resolved to nothing").into()),
    };

    // Process-based bypass: sessions whose originating local process matches
    // `--bypass-process` are relayed directly to their destination through the
    // physical interface instead of being forwarded to the proxy.
    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
    let process_matcher = match &network_environment {
        NetworkEnvironment::Physical(_) => process::ProcessMatcher::new(process_bypass.clone()).map(Arc::new),
        NetworkEnvironment::Provider => None,
    };
    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
    // Local multicast cannot be meaningfully forwarded through an Internet
    // proxy. Keep a physical egress available even when no process bypass or
    // global UDP-direct policy was configured, so discovery traffic never
    // recurses through the TUN.
    let direct_bind = match network_environment {
        NetworkEnvironment::Provider => None,
        NetworkEnvironment::Physical(preselected_egress) => {
            // Keep the whole pre-setup snapshot. Looking up the same name again
            // after setup reads our virtual resolver as the physical DNS server.
            let iface = match preselected_egress {
                Some(iface) => iface,
                None => Arc::new(direct::detect(args.bind_interface.as_deref(), args.tun.as_deref())?),
            };
            log::info!("Direct relays and local multicast egress via {iface}");
            Some(iface)
        }
    };
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    let direct_bind: Option<DirectBind> = match network_environment {
        NetworkEnvironment::Physical(egress) => egress,
        NetworkEnvironment::Provider => None,
    };
    // Desktop networks can replace interface indices, local IP addresses, and
    // DHCP DNS settings on Wi-Fi roam or Ethernet switch. Refresh off the
    // forwarding executor; existing streams retain their bind.
    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
    let egress_updates = direct_bind.as_ref().map(|initial| {
        let (updates, current) = tokio::sync::watch::channel(Arc::clone(initial));
        let manual = args.bind_interface.clone();
        let tun = args.tun.clone();
        #[cfg(windows)]
        let upstream_bypass = args.upstream_bypass.clone();
        managed_tasks.spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let manual = manual.clone();
                let tun = tun.clone();
                match tokio::task::spawn_blocking(move || direct::detect(manual.as_deref(), tun.as_deref())).await {
                    Ok(Ok(next)) => {
                        if **updates.borrow() != next {
                            log::info!("Physical egress changed; new direct sessions will use {next}");
                            #[cfg(windows)]
                            if let Some(controller) = &upstream_bypass {
                                controller.publish_egress(&next);
                            }
                            updates.send_replace(Arc::new(next));
                        }
                    }
                    Ok(Err(error)) => log::debug!("Physical egress unavailable; retaining last known interface: {error}"),
                    Err(error) => log::warn!("Physical egress lookup failed: {error}"),
                }
            }
        });
        current
    });
    #[cfg(windows)]
    let dns_origins = if direct_bind.is_some() {
        Some(dns_routing::QueryOrigins::start_recovering(&mut managed_tasks).await)
    } else {
        None
    };
    let no_proxy_mgr: Arc<dyn ProxyHandlerManager> = Arc::new(NoProxyManager::new());
    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
    if process_bypass.is_configured() {
        log::info!("Process bypass enabled for {:?}", process_bypass.names());
    }
    if udp_strategy == ArgUdpStrategy::Direct {
        log::warn!("Non-DNS UDP direct fallback enabled; UDP traffic will bypass the proxy");
    } else if udp_strategy == ArgUdpStrategy::Block {
        log::warn!("Non-DNS UDP is blocked by policy");
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    if process_bypass.is_configured() {
        log::warn!("--bypass-process is not supported on this platform; ignoring it");
    }

    let mut ipstack_config = ipstack::IpStackConfig::default();
    ipstack_config.mtu(mtu)?;
    let mut tcp_cfg = ipstack::TcpConfig::default();
    tcp_cfg.timeout = std::time::Duration::from_secs(args.tcp_timeout);
    if args.tcp_read_buffer_size > 0 {
        tcp_cfg.read_buffer_size = args.tcp_read_buffer_size;
    }
    if let Some(mss) = args.tcp_mss {
        tcp_cfg.options = Some(vec![ipstack::TcpOptions::MaximumSegmentSize(mss)]);
    }
    ipstack_config.with_tcp_config(tcp_cfg);
    ipstack_config.udp_timeout(std::time::Duration::from_secs(args.udp_timeout));

    let mut ip_stack = ipstack::IpStack::new(ipstack_config, device);
    let mut echo_flows = icmp::EchoFlows::new(&args, mtu)?;

    // Delay spawning socket-transfer producers until all fallible forwarding
    // initialization above has succeeded. From this point onward every return
    // path goes through the common JoinSet drain below.
    #[cfg(all(target_os = "linux", feature = "unshare"))]
    let socket_queue = match args.socket_transfer_fd {
        None => None,
        Some(fd) => {
            use crate::socket_transfer::{reconstruct_socket, reconstruct_transfer_socket};

            let fd = reconstruct_socket(fd)?;
            let socket = reconstruct_transfer_socket(fd)?;
            let socket = Arc::new(Mutex::new(socket));
            Some(Arc::new(create_socket_queue(socket, ipv6_enabled, &mut managed_tasks)))
        }
    };

    #[cfg(not(all(target_os = "linux", feature = "unshare")))]
    let socket_queue = None;

    #[cfg(feature = "udpgw")]
    let udpgw_client = args.udpgw_server.map(|addr| {
        log::info!("UDP Gateway enabled, server: {addr}");
        use std::time::Duration;
        let client = Arc::new(UdpGwClient::new(
            mtu,
            args.udpgw_connections.unwrap_or(UDPGW_MAX_CONNECTIONS),
            args.udpgw_keepalive.map(Duration::from_secs).unwrap_or(UDPGW_KEEPALIVE_TIME),
            args.udp_timeout,
            addr,
        ));
        let client_keepalive = client.clone();
        let shutdown_clone = shutdown_token.clone();
        managed_tasks.spawn(async move {
            if let Err(err) = client_keepalive.heartbeat_task(shutdown_clone).await {
                log::error!("UDP Gateway heartbeat task error: {err}");
            }
        });
        client
    });

    let session_counts = Arc::new(SessionCounts::default());

    #[cfg(windows)]
    let udp_bypass = Arc::new(udp_bypass::Pool::new(args.max_sessions, egress_updates.clone()));
    #[cfg(windows)]
    managed_tasks.spawn({
        let pool = udp_bypass.clone();
        let shutdown = shutdown_token.clone();
        async move {
            let mut tick = tokio::time::interval(Duration::from_secs(2));
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = tick.tick() => {
                        if pool.is_empty() { continue; }
                        pool.maintain().await;
                    }
                }
            }
        }
    });

    // Concurrent sessions are the term that multiplies every per-session buffer,
    // and `tcp_timeout` keeps idle ones alive for minutes. Without a periodic
    // reading there is no way to tell a busy device from a memory problem, since
    // the existing counters only surface at trace level or when the cap is hit.
    managed_tasks.spawn({
        let session_counts = Arc::clone(&session_counts);
        let shutdown_token = shutdown_token.clone();
        let max_sessions = args.max_sessions;
        async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(60));
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = shutdown_token.cancelled() => break,
                    _ = ticker.tick() => {
                        let snapshot = session_counts.snapshot();
                        log::info!(
                            "TUN sessions: total={}/{}, TCP={}, UDP={}, non-DNS UDP rejected for reserve={}",
                            snapshot.total,
                            max_sessions,
                            snapshot.tcp,
                            snapshot.udp,
                            session_counts.rejected_udp.swap(0, Relaxed)
                        );
                    }
                }
            }
        }
    });

    let forwarding_result: crate::Result<()> = loop {
        // JoinSet keeps completed task outputs until they are observed. Reap
        // them continuously so a long-lived TUN with many short connections
        // does not accumulate completed task records.
        while let Some(result) = managed_tasks.try_join_next() {
            if let Err(error) = result
                && !error.is_cancelled()
            {
                log::error!("Managed TUN child task failed: {error}");
            }
        }

        let session_counts = session_counts.clone();
        let virtual_dns = virtual_dns.clone();
        let ip_stack_stream = tokio::select! {
            _ = shutdown_token.cancelled() => {
                log::info!("Shutdown received");
                break Ok(());
            }
            ip_stack_stream = ip_stack.accept() => {
                match ip_stack_stream {
                    Ok(stream) => stream,
                    Err(error) => break Err(error.into()),
                }
            }
        };
        let max_sessions = args.max_sessions;
        match ip_stack_stream {
            IpStackStream::Tcp(mut tcp) => {
                let Some(session_permit) = session_counts.try_acquire(IpProtocol::Tcp, max_sessions) else {
                    let _ = tcp.abort();
                    if args.exit_on_fatal_error {
                        log::info!("Too many sessions that over {max_sessions}, exiting...");
                        break Ok(());
                    }
                    log_session_limit(IpProtocol::Tcp, max_sessions, &session_counts);
                    continue;
                };
                let info = SessionInfo::new(tcp.local_addr(), tcp.peer_addr(), IpProtocol::Tcp);
                let mgr = mgr.clone();
                let socket_queue = socket_queue.clone();
                let dns = args.dns;
                let tcp_setup_timeout = Duration::from_secs(args.tcp_timeout);
                let virtual_dns_portals = virtual_dns_portals.clone();
                let proxied_dns = proxied_dns.clone();
                #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                let process_matcher = process_matcher.clone();
                #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                let direct_bind = egress_updates.as_ref().map(|updates| Arc::clone(&updates.borrow()));
                #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                let dns_override = dns_routing::ProcessDns {
                    #[cfg(windows)]
                    processes: process_bypass.clone(),
                    #[cfg(windows)]
                    origins: dns_origins.clone(),
                    interface: direct_bind.clone(),
                    configured_dns: direct_dns_fallback,
                    ipv6: ipv6_enabled,
                };
                #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
                let dns_override = dns_routing::NoDnsOverride;
                #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                let no_proxy_mgr = no_proxy_mgr.clone();
                // The source-process lookup may briefly touch the OS, so the
                // bypass decision and handler creation run inside the per-session
                // task rather than on the accept loop.
                managed_tasks.spawn(async move {
                    let _session_permit = session_permit;
                    let mut tcp = tcp;
                    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                    let policy = match &process_matcher {
                        Some(matcher) => Some(matcher.match_session(IpProtocol::Tcp, info.src, info.dst).await),
                        None => None,
                    };
                    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                    let bypass = policy.as_ref().is_some_and(process::SessionPolicy::bypass);
                    #[cfg(windows)]
                    let dns_override = dns_routing::ProcessDns {
                        origins: dns_override
                            .origins
                            .filter(|_| policy.as_ref().is_none_or(process::SessionPolicy::may_delegate_dns)),
                        ..dns_override
                    };
                    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
                    let bypass = false;

                    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                    if info.dst.port() == DNS_PORT && (dns == ArgDns::Physical || bypass) {
                        let result = run_until_process_policy_change(
                            async {
                                match direct_bind.as_deref() {
                                    Some(iface) => physical_dns::tcp(&mut tcp, direct_dns_fallback, iface, ipv6_enabled).await,
                                    None => Err(std::io::Error::other("physical DNS interface unavailable")),
                                }
                            },
                            policy,
                        )
                        .await;
                        if let Some(Err(error)) = result {
                            let _ = tcp.abort();
                            log::warn!("{info} physical DNS TCP failed: {error}");
                        } else if result.is_none() {
                            reset_tcp_after_policy_change(&mut tcp, info);
                        }
                        return;
                    }

                    // Windows and platform VPNs advertise a private DNS portal.
                    // TCP fallback must use the same upstream resolver policy as
                    // UDP DNS; connecting the portal through SOCKS would loop/fail.
                    let mut info = info;
                    let portal_dns_tcp = !bypass && dns == ArgDns::OverTcp && info.dst.port() == DNS_PORT && is_private_ip(info.dst.ip());

                    if !bypass && dns == ArgDns::Virtual && info.dst.port() == DNS_PORT {
                        let relay = async {
                            match virtual_dns.clone() {
                                Some(virtual_dns) => handle_virtual_dns_tcp_session(&mut tcp, virtual_dns, dns_override.clone()).await,
                                None => Err("virtual DNS manager is unavailable".into()),
                            }
                        };
                        #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                        let result = run_until_process_policy_change(relay, policy).await;
                        #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
                        let result = Some(relay.await);
                        if result.is_none() {
                            reset_tcp_after_policy_change(&mut tcp, info);
                        }
                        if let Some(Err(error)) = result {
                            log::debug!("{info} virtual DNS TCP session ended: {error}");
                        }
                        return;
                    }

                    // Ordinary DNS TCP to a single resolver keeps its streaming
                    // path. Shared Windows resolvers and multi-resolver portal
                    // fallbacks route per question through `dns_routing::tcp`.
                    if !bypass
                        && dns == ArgDns::OverTcp
                        && info.dst.port() == DNS_PORT
                        && (dns_override.active() || (portal_dns_tcp && proxied_dns.servers().len() > 1))
                    {
                        let relay = async {
                            let target = if portal_dns_tcp {
                                dns_routing::UpstreamTarget::Dynamic {
                                    mgr: mgr.clone(),
                                    base_info: info,
                                    resolvers: proxied_dns.subscribe(),
                                }
                            } else {
                                dns_routing::UpstreamTarget::Fixed(mgr.new_proxy_handler(info, None, false).await?)
                            };
                            dns_routing::tcp(&mut tcp, target, socket_queue, ipv6_enabled, dns_override).await
                        };
                        #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                        let result = run_until_process_policy_change(relay, policy).await;
                        #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
                        let result = Some(relay.await);
                        if result.is_none() {
                            reset_tcp_after_policy_change(&mut tcp, info);
                        }
                        if let Some(Err(error)) = result {
                            let _ = tcp.abort();
                            log::warn!("{info} routed DNS TCP failed: {error}");
                        }
                        return;
                    }

                    if portal_dns_tcp {
                        info.dst.set_ip(proxied_dns.primary());
                    }

                    if !bypass && is_virtual_dns_tls_probe(dns, &virtual_dns_portals, info.dst) {
                        log::debug!("Rejecting opportunistic DNS-over-TLS probe to virtual DNS portal {}", info.dst);
                        let mut tcp = tcp;
                        if let Err(error) = tcp.shutdown().await {
                            log::debug!("{info} failed to close virtual DNS TLS probe: {error}");
                        }
                        return;
                    }

                    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                    let (handler_result, bind): (HandlerResult, Option<DirectBind>) = {
                        let mut info = info;
                        let bypass_destination = if bypass {
                            restore_bypass_destination(&mut info, virtual_dns.as_ref(), direct_dns_fallback, direct_bind.as_ref()).await
                        } else {
                            Ok(())
                        };
                        let domain_name = resolve_virtual_domain(virtual_dns.as_ref(), info.dst.ip()).await;
                        match (bypass_destination, domain_name, bypass) {
                            (Err(error), _, _) | (_, Err(error), _) => (Err(error), direct_bind.clone()),
                            (Ok(()), Ok(domain_name), true) => {
                                (no_proxy_mgr.new_proxy_handler(info, domain_name, false).await, direct_bind.clone())
                            }
                            (Ok(()), Ok(domain_name), false) => (mgr.new_proxy_handler(info, domain_name, false).await, None),
                        }
                    };
                    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
                    let (handler_result, bind): (HandlerResult, Option<DirectBind>) = {
                        let handler_result = match resolve_virtual_domain(virtual_dns.as_ref(), info.dst.ip()).await {
                            Ok(domain_name) => mgr.new_proxy_handler(info, domain_name, false).await,
                            Err(error) => Err(error),
                        };
                        (handler_result, None)
                    };

                    let filter_dns_ipv6 = !bypass && dns == ArgDns::OverTcp && info.dst.port() == DNS_PORT && !ipv6_enabled;
                    match handler_result {
                        Ok(proxy_handler) => {
                            #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                            let result = run_until_process_policy_change(
                                handle_tcp_session(&mut tcp, proxy_handler, socket_queue, bind, filter_dns_ipv6, tcp_setup_timeout),
                                policy,
                            )
                            .await;
                            #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
                            let result = Some(
                                handle_tcp_session(&mut tcp, proxy_handler, socket_queue, bind, filter_dns_ipv6, tcp_setup_timeout).await,
                            );

                            if result.is_none() {
                                reset_tcp_after_policy_change(&mut tcp, info);
                            }

                            if let Some(Err(err)) = result {
                                let _ = tcp.abort();
                                log::error!("{info} error \"{err}\"");
                            }
                        }
                        Err(err) => {
                            let _ = tcp.abort();
                            log::error!("{info} failed to create proxy handler: {err}");
                        }
                    }
                });
            }
            IpStackStream::Udp(udp) => {
                if !args.exit_on_fatal_error && session_counts.reserve_for_tcp_and_dns(udp.peer_addr().port(), max_sessions) {
                    continue;
                }
                #[cfg(windows)]
                let udp_bypass = udp_bypass.clone();
                let Some(session_permit) = session_counts.try_acquire(IpProtocol::Udp, max_sessions) else {
                    if args.exit_on_fatal_error {
                        log::info!("Too many sessions that over {max_sessions}, exiting...");
                        break Ok(());
                    }
                    log_session_limit(IpProtocol::Udp, max_sessions, &session_counts);
                    continue;
                };
                let mgr = mgr.clone();
                let socket_queue = socket_queue.clone();
                let proxy_type = args.proxy.proxy_type;
                let dns = args.dns;
                let udp_strategy = args.udp_strategy;
                let udp_router = args.udp_router.clone();
                let proxied_dns = proxied_dns.clone();
                #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                let process_matcher = process_matcher.clone();
                #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                let direct_bind = egress_updates.as_ref().map(|updates| Arc::clone(&updates.borrow()));
                #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                let dns_override = dns_routing::ProcessDns {
                    #[cfg(windows)]
                    processes: process_bypass.clone(),
                    #[cfg(windows)]
                    origins: dns_origins.clone(),
                    interface: direct_bind.clone(),
                    configured_dns: direct_dns_fallback,
                    ipv6: ipv6_enabled,
                };
                #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
                let dns_override = dns_routing::NoDnsOverride;
                let no_proxy_mgr = no_proxy_mgr.clone();
                #[cfg(feature = "udpgw")]
                let udpgw_client = udpgw_client.clone();
                let udp_setup_timeout = Duration::from_secs(args.udp_timeout.max(1));
                managed_tasks.spawn(async move {
                    let _session_permit = session_permit;
                    let mut info = SessionInfo::new(udp.local_addr(), udp.peer_addr(), IpProtocol::Udp);
                    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                    let local_multicast = is_local_multicast_destination(info.dst.ip());
                    // Decide process bypass before DNS or UdpGW handling. A
                    // bypassed process must see real DNS answers and raw UDP;
                    // otherwise its own traffic can recurse through the local
                    // proxy or attempt to connect to a virtual-DNS fake IP.
                    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                    let policy = if local_multicast {
                        None
                    } else {
                        match &process_matcher {
                            Some(matcher) => Some(matcher.match_session(IpProtocol::Udp, info.src, info.dst).await),
                            None => None,
                        }
                    };
                    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                    let bypass = local_multicast || policy.as_ref().is_some_and(process::SessionPolicy::bypass);
                    #[cfg(windows)]
                    let udp_policy = policy.as_ref().filter(|policy| policy.udp_owner.is_some()).cloned();
                    #[cfg(windows)]
                    let dns_override = dns_routing::ProcessDns {
                        origins: dns_override
                            .origins
                            .filter(|_| policy.as_ref().is_none_or(process::SessionPolicy::may_delegate_dns)),
                        ..dns_override
                    };
                    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                    if local_multicast {
                        log::debug!(
                            "Relaying local multicast UDP {} -> {} through the physical interface",
                            info.src,
                            info.dst
                        );
                    }

                    let relay = async {
                        #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                        if info.dst.port() == DNS_PORT && (dns == ArgDns::Physical || bypass) {
                            let iface = direct_bind.ok_or_else(|| std::io::Error::other("physical DNS interface unavailable"))?;
                            return physical_dns::udp(udp, direct_dns_fallback, iface, ipv6_enabled)
                                .await
                                .map_err(Into::into);
                        }
                        #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                        if bypass {
                            restore_bypass_destination(&mut info, virtual_dns.as_ref(), direct_dns_fallback, direct_bind.as_ref()).await?;
                            #[cfg(windows)]
                            if !local_multicast && let Some(policy) = udp_policy {
                                let flow = tokio::time::timeout(udp_setup_timeout, udp_bypass.open(info.src, info.dst, policy))
                                    .await
                                    .map_err(|_| std::io::Error::new(ErrorKind::TimedOut, "UDP bypass setup timed out"))??;
                                if let Some(flow) = flow {
                                    return flow.relay(udp).await;
                                }
                                log::debug!("Using isolated UDP bypass for {info}: shared mapping unavailable");
                            }
                            #[cfg(windows)]
                            let direct_bind = udp_bypass.interface().or(direct_bind);
                            let proxy_handler = no_proxy_mgr.new_proxy_handler(info, None, true).await?;
                            return handle_udp_associate_session(
                                udp,
                                ProxyType::None,
                                proxy_handler,
                                socket_queue,
                                ipv6_enabled,
                                direct_bind,
                                udp_setup_timeout,
                            )
                            .await;
                        }

                        if info.dst.port() == DNS_PORT {
                            let private_portal = is_private_ip(info.dst.ip());
                            if dns == ArgDns::OverTcp {
                                let target = if private_portal {
                                    dns_routing::UpstreamTarget::Dynamic {
                                        mgr,
                                        base_info: info,
                                        resolvers: proxied_dns.subscribe(),
                                    }
                                } else {
                                    info.protocol = IpProtocol::Tcp;
                                    dns_routing::UpstreamTarget::Fixed(mgr.new_proxy_handler(info, None, false).await?)
                                };
                                return handle_dns_over_tcp_session(udp, target, socket_queue, ipv6_enabled, dns_override).await;
                            }
                            if private_portal {
                                info.dst.set_ip(proxied_dns.primary());
                            }
                            if dns == ArgDns::Virtual {
                                let virtual_dns = virtual_dns.ok_or("virtual DNS manager is unavailable")?;
                                return handle_virtual_dns_session(udp, virtual_dns, dns_override).await;
                            }
                            assert_eq!(dns, ArgDns::Direct);
                        }

                        if udp_router.is_none() && udp_strategy == ArgUdpStrategy::Block {
                            return udp.reject().map_err(Into::into);
                        }

                        let domain_name = match resolve_virtual_domain(virtual_dns.as_ref(), info.dst.ip()).await {
                            Ok(domain) => domain,
                            Err(error) => {
                                log::debug!("{info}: rejecting UDP destination: {error}");
                                return udp.reject().map_err(Into::into);
                            }
                        };
                        let route = match udp_router {
                            Some(router) => Some(
                                router
                                    .route(info.dst, domain_name.as_deref(), udp_strategy == ArgUdpStrategy::Proxy)
                                    .await,
                            ),
                            None => None,
                        };
                        if matches!(route, Some(UdpRoute::Reject)) {
                            log::debug!("{info}: UDP rejected by destination policy");
                            return udp.reject().map_err(Into::into);
                        }
                        if let Some(UdpRoute::Direct(destination)) = route {
                            info.dst = destination;
                            let handler = no_proxy_mgr.new_proxy_handler(info, None, true).await?;
                            return handle_udp_associate_session(
                                udp,
                                ProxyType::None,
                                handler,
                                socket_queue,
                                ipv6_enabled,
                                direct_bind,
                                udp_setup_timeout,
                            )
                            .await;
                        }

                        if udp_strategy == ArgUdpStrategy::Direct {
                            let dns_bind = if proxy_type == ProxyType::None {
                                direct_bind.as_ref()
                            } else {
                                None
                            };
                            let fallback_slice = [direct_dns_fallback];
                            let proxied_servers = proxied_dns.servers();
                            let resolvers: &[IpAddr] = if proxy_type == ProxyType::None {
                                &fallback_slice
                            } else {
                                &proxied_servers
                            };
                            restore_direct_udp_destination(&mut info, domain_name.as_deref(), resolvers, &mgr, &socket_queue, dns_bind)
                                .await?;
                            let proxy_handler = no_proxy_mgr.new_proxy_handler(info, None, true).await?;
                            return handle_udp_associate_session(
                                udp,
                                ProxyType::None,
                                proxy_handler,
                                socket_queue,
                                ipv6_enabled,
                                direct_bind,
                                udp_setup_timeout,
                            )
                            .await;
                        }

                        #[cfg(feature = "udpgw")]
                        if let Some(udpgw) = udpgw_client {
                            let tcp_src = match info.dst {
                                SocketAddr::V4(_) => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
                                SocketAddr::V6(_) => SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
                            };
                            let tcpinfo = SessionInfo::new(tcp_src, udpgw.get_udpgw_server_addr(), IpProtocol::Tcp);
                            let proxy_handler = mgr.new_proxy_handler(tcpinfo, None, false).await?;
                            let dst_addr = match domain_name {
                                Some(ref domain) => socks5_impl::Address::from((domain.to_string(), info.dst.port())),
                                None => info.dst.into(),
                            };
                            return handle_udp_gateway_session(udp, udpgw, &dst_addr, proxy_handler, socket_queue, ipv6_enabled).await;
                        }

                        let proxy_handler = mgr.new_proxy_handler(info, domain_name, true).await?;
                        handle_udp_associate_session(udp, proxy_type, proxy_handler, socket_queue, ipv6_enabled, None, udp_setup_timeout)
                            .await
                    };

                    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                    let result = run_until_process_policy_change(relay, policy).await;
                    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
                    let result = Some(relay.await);

                    if let Some(Err(err)) = result {
                        if matches!(&err, Error::Io(error) if error.kind() == std::io::ErrorKind::TimedOut) {
                            log::debug!("Ending idle {info}: {err}");
                        } else {
                            log::warn!("Ending {info} with \"{err}\"");
                        }
                    }
                });
            }
            IpStackStream::UnknownTransport(u) => {
                if let Some(flows) = echo_flows.as_mut()
                    && flows.is_echo(&u)
                {
                    let destination = resolve_virtual_domain(virtual_dns.as_ref(), u.dst_addr()).await;
                    match destination {
                        Ok(domain) => flows.dispatch(u, domain, &mut managed_tasks),
                        Err(error) => log::debug!("Cannot resolve ICMP Echo destination: {error}"),
                    }
                    continue;
                }
                log_unknown_transport(&u);
                continue;
            }
            IpStackStream::UnknownNetwork(pkt) => {
                log::info!("#0 unknown transport - {} bytes", pkt.len());
                continue;
            }
        }
    };
    let active_sessions = session_counts.snapshot().total;
    if !managed_tasks.is_empty() {
        let shutdown_started = std::time::Instant::now();
        log::info!(
            "Stopping {} managed TUN child task(s), active sessions: {active_sessions}; network teardown follows",
            managed_tasks.len()
        );
        managed_tasks.abort_all();
        while let Some(result) = managed_tasks.join_next().await {
            if let Err(error) = result
                && !error.is_cancelled()
            {
                log::error!("Managed TUN child task failed during shutdown: {error}");
            }
        }
        log::info!(
            "Managed TUN child tasks stopped in {:?}; restoring network state",
            shutdown_started.elapsed()
        );
    }
    #[cfg(windows)]
    udp_bypass.shutdown().await;
    forwarding_result?;
    Ok(active_sessions)
}

#[cfg(all(test, any(target_os = "windows", target_os = "linux", target_os = "macos")))]
#[tokio::test]
async fn forwarding_keeps_pre_setup_egress_instead_of_rereading_system_dns() {
    let (_, device) = tokio::io::duplex(4096);
    let token = CancellationToken::new();
    token.cancel();
    // Re-querying this intentionally nonexistent device would fail. The
    // complete pre-setup snapshot must reach the forwarding loop unchanged.
    let name = "test-physical-dns-snapshot".to_owned();
    let egress = Arc::new(direct::BindInterface {
        name: name.clone(),
        ipv4_index: 1,
        ipv6_index: 1,
        ipv4_addr: Some("192.0.2.2".parse().unwrap()),
        dns_servers: vec!["192.0.2.1".parse().unwrap()],
    });
    let args = Args {
        bind_interface: Some(name),
        dns: ArgDns::Virtual,
        ..Args::default()
    };
    let result = run_with_preselected_egress(
        device,
        DEFAULT_MTU,
        args,
        token,
        ProcessBypass::new(Vec::new()),
        None,
        NetworkEnvironment::Physical(Some(egress)),
    )
    .await;
    assert_eq!(result.unwrap(), 0);
}

#[cfg(test)]
#[tokio::test]
async fn system_managed_provider_rejects_os_setup_and_process_matching() {
    for args in [
        Args {
            setup: true,
            ..Args::default()
        },
        Args {
            setup: false,
            bypass_process: vec!["example".into()],
            ..Args::default()
        },
        Args {
            setup: false,
            bind_interface: Some("invalid-interface".into()),
            ..Args::default()
        },
    ] {
        let (_, device) = tokio::io::duplex(4096);
        let error = run_with_system_managed_network(device, DEFAULT_MTU, args, CancellationToken::new(), None)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("system-managed packet tunnels cannot"));
    }
    let (_host, device) = tokio::io::duplex(4096);
    let token = CancellationToken::new();
    token.cancel();
    assert_eq!(
        run_with_system_managed_network(
            device,
            DEFAULT_MTU,
            Args {
                setup: false,
                ..Args::default()
            },
            token,
            None
        )
        .await
        .unwrap(),
        0
    );
}

#[cfg(all(test, target_os = "linux", feature = "unshare"))]
mod socket_queue_tests {
    use super::create_socket_queue;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    #[tokio::test]
    async fn ipv4_only_mode_does_not_start_ipv6_queues() {
        let (local, _peer) = tokio::net::UnixDatagram::pair().unwrap();
        let mut tasks = tokio::task::JoinSet::new();
        let queue = create_socket_queue(Arc::new(Mutex::new(local)), false, &mut tasks);

        assert!(queue.tcp_v6.is_none());
        assert!(queue.udp_v6.is_none());
        assert_eq!(tasks.len(), 2);
    }
}

async fn handle_virtual_dns_session(
    mut udp: IpStackUdpStream,
    dns: Arc<Mutex<VirtualDns>>,
    dns_override: impl DnsOverride,
) -> crate::Result<()> {
    let mut buf = [0_u8; 4096];
    loop {
        let len = match udp.read(&mut buf).await {
            Err(e) => {
                // indicate UDP read fails not an error.
                log::debug!("Virtual DNS session error: {e}");
                break;
            }
            Ok(len) => len,
        };
        if len == 0 {
            break;
        }
        if dns_override.matches(&buf[..len]).await? {
            let response = dns_override.answer(buf[..len].to_vec(), true).await?;
            udp.send(&response)?;
            continue;
        }
        let (msg, qname, ip) = dns.lock().await.generate_query(&buf[..len])?;
        udp.write_all(&msg).await?;
        log::debug!("Virtual DNS query: {qname} -> {ip:?}");
    }
    Ok(())
}

fn is_virtual_dns_tls_probe(dns: ArgDns, portals: &[IpAddr], destination: SocketAddr) -> bool {
    dns != ArgDns::Direct && destination.port() == DNS_OVER_TLS_PORT && portals.contains(&destination.ip())
}

async fn handle_virtual_dns_tcp_session<S>(mut tcp: S, dns: Arc<Mutex<VirtualDns>>, dns_override: impl DnsOverride) -> crate::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let query_len = match tcp.read_u16().await {
            Ok(query_len) => usize::from(query_len),
            Err(error) if error.kind() == ErrorKind::UnexpectedEof => break,
            Err(error) => return Err(error.into()),
        };
        if query_len == 0 {
            return Err("empty DNS-over-TCP query".into());
        }

        let mut query = vec![0_u8; query_len];
        tcp.read_exact(&mut query).await?;
        if dns_override.matches(&query).await? {
            let response = dns_override.answer(query, false).await?;
            tcp.write_u16(u16::try_from(response.len())?).await?;
            tcp.write_all(&response).await?;
            continue;
        }
        let (response, qname, ip) = dns.lock().await.generate_query(&query)?;
        let response_len = u16::try_from(response.len()).map_err(|_| "virtual DNS response exceeds TCP framing limit")?;
        tcp.write_u16(response_len).await?;
        tcp.write_all(&response).await?;
        log::debug!("Virtual DNS TCP query: {qname} -> {ip:?}");
    }
    Ok(())
}

async fn copy_and_record_traffic<R, W>(reader: &mut R, writer: &mut W, is_tx: bool) -> tokio::io::Result<u64>
where
    R: tokio::io::AsyncRead + Unpin + ?Sized,
    W: tokio::io::AsyncWrite + Unpin + ?Sized,
{
    let mut buf = vec![0; 8192];
    let mut total = 0;
    loop {
        match reader.read(&mut buf).await? {
            0 => break, // EOF
            n => {
                total += n as u64;
                let (tx, rx) = if is_tx { (n, 0) } else { (0, n) };
                if let Err(e) = crate::traffic_status::traffic_status_update(tx, rx) {
                    log::debug!("Record traffic status error: {e}");
                }
                writer.write_all(&buf[..n]).await?;
            }
        }
    }
    Ok(total)
}

fn reset_tcp_after_policy_change(tcp: &mut IpStackTcpStream, info: SessionInfo) {
    log::info!("{info} process bypass decision changed; resetting the connection for reconnection");
    if let Err(error) = tcp.abort() {
        log::warn!("{info} could not send the policy-change TCP reset: {error}");
    }
}

async fn handle_tcp_session(
    tcp_stack: &mut (impl AsyncRead + AsyncWrite + Unpin),
    proxy_handler: Arc<Mutex<dyn ProxyHandler>>,
    socket_queue: Option<Arc<SocketQueue>>,
    bind: Option<DirectBind>,
    filter_dns_ipv6: bool,
    setup_timeout: Duration,
) -> crate::Result<()> {
    let (session_info, server_addr) = {
        let handler = proxy_handler.lock().await;

        (handler.get_session_info(), handler.get_server_addr())
    };

    // For a process-bypass session `server_addr` is the original destination and
    // `bind` pins the egress to the physical interface; otherwise it is the proxy
    // and `bind` is `None` (normal routing).
    // The local SOCKS reply waits for the upstream TCP connection. Its OS SYN
    // retries must not be cut short by a second, hidden TUN setup deadline.
    // Reuse the configured TCP timeout so a silent proxy still releases its
    // session slot; do not invent a shorter, separate connection policy.
    let (server, prefetched) = tokio::time::timeout(setup_timeout, async {
        let mut server = create_tcp_stream(&socket_queue, server_addr, bind.as_ref()).await?;
        handle_proxy_session(&mut server, proxy_handler.clone()).await?;
        // The last handshake read can also contain server-first application
        // data. Preserve it before switching from the parser to raw TCP reads.
        let mut handler = proxy_handler.lock().await;
        let prefetched = handler.peek_data(OutgoingDirection::ToClient).buffer.to_vec();
        handler.consume_data(OutgoingDirection::ToClient, prefetched.len());
        Ok::<_, Error>((server, prefetched))
    })
    .await
    .map_err(|_| {
        std::io::Error::new(
            ErrorKind::TimedOut,
            format!("TUN TCP setup exceeded configured TCP timeout {setup_timeout:?}"),
        )
    })??;

    log::debug!("Beginning {session_info}");

    let (mut t_rx, mut t_tx) = tokio::io::split(tcp_stack);
    let (mut s_rx, mut s_tx) = tokio::io::split(server);

    // EOF still half-closes the opposite writer. An error must cancel the
    // other pump instead of retaining a dead session until the idle timeout.
    let res = tokio::try_join!(
        async move {
            let copied = copy_and_record_traffic(&mut t_rx, &mut s_tx, true).await?;
            if let Err(err) = s_tx.shutdown().await {
                log::trace!("{session_info} s_tx shutdown error {err}");
            }
            Ok::<_, std::io::Error>(copied)
        },
        async move {
            // These bytes were already counted by the handshake reader.
            let copied = if filter_dns_ipv6 {
                copy_ipv4_dns_responses(&mut s_rx, &mut t_tx, prefetched).await?
            } else {
                t_tx.write_all(&prefetched).await?;
                copy_and_record_traffic(&mut s_rx, &mut t_tx, false).await?
            };
            if let Err(err) = t_tx.shutdown().await {
                log::trace!("{session_info} t_tx shutdown error {err}");
            }
            Ok::<_, std::io::Error>(copied)
        },
    );
    log::debug!("Ending {session_info} with {res:?}");

    res?;
    Ok(())
}

// DNS over TCP can fragment or pipeline frames, including data prefetched by
// the proxy handshake. Never emit a partial unfiltered reply to an IPv4 TUN.
async fn copy_ipv4_dns_responses(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    mut pending: Vec<u8>,
) -> std::io::Result<u64> {
    let mut total = 0;
    let mut buffer = [0; 4096];
    loop {
        for mut message in dns::drain_tcp_messages(&mut pending).map_err(std::io::Error::other)? {
            dns::remove_ipv6_entries(&mut message);
            let packet = message.to_vec().map_err(std::io::Error::other)?;
            let length = u16::try_from(packet.len()).map_err(std::io::Error::other)?;
            writer.write_u16(length).await?;
            writer.write_all(&packet).await?;
        }
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            return if pending.is_empty() {
                Ok(total)
            } else {
                Err(std::io::Error::new(ErrorKind::UnexpectedEof, "incomplete DNS-over-TCP response"))
            };
        }
        total += count as u64;
        let _ = crate::traffic_status::traffic_status_update(0, count);
        pending.extend_from_slice(&buffer[..count]);
    }
}

#[cfg(feature = "udpgw")]
async fn handle_udp_gateway_session(
    mut udp_stack: IpStackUdpStream,
    udpgw_client: Arc<UdpGwClient>,
    udp_dst: &socks5_impl::Address,
    proxy_handler: Arc<Mutex<dyn ProxyHandler>>,
    socket_queue: Option<Arc<SocketQueue>>,
    ipv6_enabled: bool,
) -> crate::Result<()> {
    let proxy_server_addr = { proxy_handler.lock().await.get_server_addr() };
    let udp_mtu = udpgw_client.get_udp_mtu();
    let udp_timeout = udpgw_client.get_udp_timeout();

    let mut stream = loop {
        match udpgw_client.pop_server_connection_from_queue().await {
            Some(mut stream) => {
                if stream.is_closed() {
                    continue;
                } else {
                    stream.rotate_serial_number();
                    break stream;
                }
            }
            None => {
                let mut tcp_server_stream = create_tcp_stream(&socket_queue, proxy_server_addr, None).await?;
                if let Err(e) = handle_proxy_session(&mut tcp_server_stream, proxy_handler).await {
                    return Err(format!("udpgw connection error: {e}").into());
                }
                break UdpGwClientStream::new(tcp_server_stream);
            }
        }
    };

    let tcp_local_addr = stream.local_addr();
    let sn = stream.serial_number();

    log::debug!("[UdpGw] Beginning stream {} {} -> {}", sn, tcp_local_addr, udp_dst);

    let Some(mut reader) = stream.get_reader() else {
        return Err("get reader failed".into());
    };

    let Some(mut writer) = stream.get_writer() else {
        return Err("get writer failed".into());
    };

    let mut tmp_buf = vec![0; udp_mtu.into()];
    // Partial inbound frame kept outside any future: makes the recv branch
    // cancellation-safe under tokio::select! (see recv_udpgw_packet_csafe).
    let mut recv_acc: Vec<u8> = Vec::with_capacity(4096);
    // The connection may only go back to the pool when the flow ends without
    // leaving a partially read frame behind (see recv_udpgw_packet_csafe).
    let mut reusable = false;

    loop {
        tokio::select! {
            len = udp_stack.read(&mut tmp_buf) => {
                let read_len = match len {
                    Ok(0) => {
                        log::debug!("[UdpGw] Ending stream {} {} <> {}", sn, tcp_local_addr, udp_dst);
                        reusable = true;
                        break;
                    }
                    Ok(n) => n,
                    Err(e) => {
                        log::debug!("[UdpGw] Ending stream {} {} <> {} with udp stack \"{}\"", sn, tcp_local_addr, udp_dst, e);
                        reusable = true;
                        break;
                    }
                };
                crate::traffic_status::traffic_status_update(read_len, 0)?;
                let sn = stream.serial_number();
                if let Err(e) = UdpGwClient::send_udpgw_packet(ipv6_enabled, &tmp_buf[0..read_len], udp_dst, sn, &mut writer).await {
                    log::debug!("[UdpGw] Ending stream {} {} <> {} with send_udpgw_packet {}", sn, tcp_local_addr, udp_dst, e);
                    break;
                }
                log::debug!("[UdpGw] stream {} {} -> {} send len {}", sn, tcp_local_addr, udp_dst, read_len);
                stream.update_activity();
            }
            // Cancellation-safe reader (plain read() + caller-owned buffer):
            // a select! cancellation mid-frame must never lose socket bytes.
            // The per-read timeout is refreshed on every loop iteration, i.e.
            // whenever the application sends a datagram, so active flows keep
            // the stream alive while idle ones are still closed after udp_timeout.
            ret = UdpGwClient::recv_udpgw_packet_csafe(udp_mtu, udp_timeout, &mut reader, &mut recv_acc) => {
                if let Ok((len, _)) = ret {
                    crate::traffic_status::traffic_status_update(0, len)?;
                }
                match ret {
                    Err(e) => {
                        log::warn!("[UdpGw] Ending stream {} {} <> {} with recv_udpgw_packet {}", sn, tcp_local_addr, udp_dst, e);
                        stream.close();
                        break;
                    }
                    Ok((_, packet)) => match packet {
                        //should not received keepalive
                        UdpGwResponse::KeepAlive => {
                            log::error!("[UdpGw] Ending stream {} {} <> {} with recv keepalive", sn, tcp_local_addr, udp_dst);
                            stream.close();
                            break;
                        }
                        //server udp may be timeout,can continue to receive udp data?
                        UdpGwResponse::Error => {
                            log::debug!("[UdpGw] Ending stream {} {} <> {} with recv udp error", sn, tcp_local_addr, udp_dst);
                            stream.update_activity();
                            continue;
                        }
                        UdpGwResponse::TcpClose => {
                            log::error!("[UdpGw] Ending stream {} {} <> {} with tcp closed", sn, tcp_local_addr, udp_dst);
                            stream.close();
                            break;
                        }
                        UdpGwResponse::Data(data) => {
                            let conn_id = data.header.conn_id;
                            if conn_id != sn {
                                log::debug!("[UdpGw] stream {sn} {tcp_local_addr} <- {udp_dst} ignoring late packet for retired conn_id {conn_id}");
                                stream.update_activity();
                                continue;
                            }
                            use socks5_impl::StreamOperation;
                            let len = data.len();
                            let f = data.header.flags;
                            log::debug!("[UdpGw] stream {sn} {} <- {} receive {f} len {len}", tcp_local_addr, udp_dst);
                            if let Err(e) = udp_stack.write_all(&data.data).await {
                                log::error!("[UdpGw] Ending stream {} {} <> {} with send_udp_packet {}", sn, tcp_local_addr, udp_dst, e);
                                reusable = true;
                                break;
                            }
                        }
                    }
                }
                stream.update_activity();
            }
        }
    }

    // A connection may only return to the pool when no partial inbound frame is
    // buffered: `recv_acc` can still hold bytes read from the socket before the
    // recv branch was cancelled, and the next reader would start mid-stream.
    if reusable && recv_acc.is_empty() {
        match UdpGwClient::send_udpgw_close_packet(sn, &mut writer).await {
            Ok(len) => {
                crate::traffic_status::traffic_status_update(len, 0)?;
                stream.update_activity();
                udpgw_client.store_server_connection_full(stream, reader, writer).await;
            }
            Err(e) => {
                log::debug!("[UdpGw] stream {sn} {tcp_local_addr} -> {udp_dst} send close packet failed: {e}");
                stream.close();
            }
        }
    } else {
        stream.close();
    }
    Ok(())
}

async fn handle_udp_associate_session(
    mut udp_stack: IpStackUdpStream,
    proxy_type: ProxyType,
    proxy_handler: Arc<Mutex<dyn ProxyHandler>>,
    socket_queue: Option<Arc<SocketQueue>>,
    ipv6_enabled: bool,
    bind: Option<DirectBind>,
    setup_timeout: Duration,
) -> crate::Result<()> {
    use socks5_impl::{Address, StreamOperation, protocol::UdpHeader};

    let (session_info, server_addr, domain_name, udp_addr) = {
        let handler = proxy_handler.lock().await;
        (
            handler.get_session_info(),
            handler.get_server_addr(),
            handler.get_domain_name(),
            handler.get_udp_associate(),
        )
    };

    log::debug!("Beginning {session_info}");

    let setup = async {
        // `_server` is meaningful here, it must be alive all the time
        // to ensure that UDP transmission will not be interrupted accidentally.
        // The bypass path always reports a udp-associate address (its destination),
        // so the proxy-handshake branch below is only taken for real proxies, where
        // `bind` is `None`.
        let (server, udp_addr) = match udp_addr {
            Some(udp_addr) => (None, udp_addr),
            None => {
                let mut server = create_tcp_stream(&socket_queue, server_addr, None).await?;
                let udp_addr = handle_proxy_session(&mut server, proxy_handler).await?;
                (Some(server), udp_addr.ok_or("udp associate failed")?)
            }
        };
        let udp_server = create_udp_stream(&socket_queue, udp_addr, bind.as_ref()).await?;
        Ok::<_, Error>((server, udp_server))
    };
    let (_server, udp_server) = tokio::time::timeout(setup_timeout, setup)
        .await
        .map_err(|_| Error::from(format!("{session_info} UDP association setup timed out after {setup_timeout:?}")))??;

    log::info!(
        "UDP relay {session_info}: route={proxy_type}, local={:?}, peer={:?}, interface={:?}",
        udp_server.0.local_addr().ok(),
        udp_server.0.peer_addr().ok(),
        bind.as_ref()
    );
    let mut buf1 = vec![0_u8; u16::MAX as usize];
    let mut buf2 = vec![0_u8; u16::MAX as usize];
    let (mut sent, mut received) = (0u64, 0u64);
    let result: crate::Result<()> = async {
        loop {
            tokio::select! {
                len = udp_stack.recv(&mut buf1) => {
                    let Some(len) = len? else { break; };
                    let buf1 = &buf1[..len];

                    crate::traffic_status::traffic_status_update(len, 0)?;

                    if let ProxyType::Socks4 | ProxyType::Socks5 = proxy_type {
                        let s5addr = if let Some(domain_name) = &domain_name {
                            Address::DomainAddress(domain_name.to_string().into(), session_info.dst.port())
                        } else {
                            session_info.dst.into()
                        };

                        // Add SOCKS5 UDP header to the incoming data
                        let mut s5_udp_data = Vec::<u8>::new();
                        UdpHeader::new(0, s5addr).write_to_stream(&mut s5_udp_data)?;
                        s5_udp_data.extend_from_slice(buf1);

                        udp_server.0.send(&s5_udp_data).await?;
                    } else {
                        udp_server.0.send(buf1).await?;
                    }
                    sent += 1;
                }
                len = udp_server.0.recv(&mut buf2) => {
                    let len = len?;
                    let buf2 = &buf2[..len];

                    crate::traffic_status::traffic_status_update(0, len)?;

                    if let ProxyType::Socks4 | ProxyType::Socks5 = proxy_type {
                        // RFC 1928 fragmentation is unsupported; a rejected packet
                        // must not tear down an otherwise valid association.
                        if buf2.len() < 4 || buf2[..3] != [0, 0, 0] {
                            log::debug!("{session_info}: dropped malformed or fragmented SOCKS5 UDP response");
                            continue;
                        }
                        // Remove SOCKS5 UDP header from the server data
                        let header = match UdpHeader::retrieve_from_stream(&mut &buf2[..]) {
                            Ok(header) => header,
                            Err(error) => {
                                log::debug!("{session_info}: dropped malformed SOCKS5 UDP response: {error}");
                                continue;
                            }
                        };
                        let data = &buf2[header.len()..];

                        let buf = if session_info.dst.port() == DNS_PORT {
                            let mut message = dns::parse_data_to_dns_message(data, false)?;
                            if !ipv6_enabled {
                                dns::remove_ipv6_entries(&mut message);
                            }
                            message.to_vec()?
                        } else {
                            data.to_vec()
                        };

                        udp_stack.send(&buf)?;
                    } else {
                        udp_stack.send(buf2)?;
                    }
                    received += 1;
                }
            }
        }
        Ok(())
    }
    .await;
    log::info!("Ending UDP relay {session_info}: sent_datagrams={sent}, received_datagrams={received}, result={result:?}");
    result
}

async fn handle_dns_over_tcp_session(
    mut udp_stack: impl AsyncRead + AsyncWrite + Unpin,
    target: impl Into<dns_routing::UpstreamTarget>,
    socket_queue: Option<Arc<SocketQueue>>,
    ipv6_enabled: bool,
    dns_override: impl DnsOverride,
) -> crate::Result<()> {
    let target = target.into();
    let session_info = match &target {
        dns_routing::UpstreamTarget::Fixed(handler) => handler.lock().await.get_session_info(),
        other => other.session_info().expect("dynamic target has session info"),
    };
    let server = dns_routing::Upstream::new(target, socket_queue);
    let (requests, pending_requests) = tokio::sync::mpsc::channel(MAX_OUTSTANDING_DNS_QUERIES);
    let (responses, mut pending_responses) = tokio::sync::mpsc::channel(MAX_OUTSTANDING_DNS_QUERIES);
    let upstream = server.forward(pending_requests, responses);
    tokio::pin!(upstream);
    log::debug!("Beginning {session_info}");

    let mut buf1 = [0_u8; 4096];
    let mut transactions = dns_transactions::Transactions::default();
    let mut direct_queries = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            len = udp_stack.read(&mut buf1) => {
                let len = len?;
                if len == 0 {
                    log::debug!("{session_info}: DNS datagram input ended");
                    break;
                }
                let buf1 = &buf1[..len];

                let Some(request) = transactions.prepare(buf1)? else {
                    log::debug!("{session_info}: coalesced retransmitted DNS query");
                    continue;
                };

                if dns_override.matches(&request).await? {
                    let resolver = dns_override.clone();
                    // Transactions bounds and coalesces both routing paths.
                    direct_queries.spawn(async move { resolver.answer(request, true).await });
                } else {
                    // The transaction limit also bounds this queue. Never wait
                    // for proxy negotiation before accepting the next datagram.
                    requests.try_send(request).map_err(std::io::Error::other)?;
                }
            }
            response = direct_queries.join_next(), if !direct_queries.is_empty() => {
                let response = response.expect("nonempty DNS task set").map_err(std::io::Error::other)??;
                let mut message = dns::parse_data_to_dns_message(&response, false)?;
                transactions.complete(&mut message)?;
                udp_stack.write_all(&message.to_vec()?).await?;
            }
            response = pending_responses.recv() => {
                if let Some(response) = response {
                    let mut message = dns::parse_data_to_dns_message(&response, false)?;
                    transactions.complete(&mut message)?;

                    let name = dns::extract_domain_from_dns_message(&message)?;
                    let ip = dns::extract_ipaddr_from_dns_message(&message);
                    log::trace!("DNS over TCP query result: {name} -> {ip:?}");

                    if !ipv6_enabled {
                        dns::remove_ipv6_entries(&mut message);
                    }

                    let packet = message.to_vec()?;
                    udp_stack.write_all(&packet).await?;
                }
            }
            result = &mut upstream => {
                // Flush answers already produced before EOF, along with any
                // physical queries that were in flight when upstream ended.
                while let Ok(response) = pending_responses.try_recv() {
                    let mut message = dns::parse_data_to_dns_message(&response, false)?;
                    transactions.complete(&mut message)?;
                    if !ipv6_enabled {
                        dns::remove_ipv6_entries(&mut message);
                    }
                    udp_stack.write_all(&message.to_vec()?).await?;
                }
                while let Some(response) = direct_queries.join_next().await {
                    let response = response.map_err(std::io::Error::other)??;
                    let mut message = dns::parse_data_to_dns_message(&response, false)?;
                    transactions.complete(&mut message)?;
                    udp_stack.write_all(&message.to_vec()?).await?;
                }
                result?;
                break;
            }
        }
    }

    log::debug!("Ending {session_info}");

    Ok(())
}

/// This function is used to handle the business logic of tun2proxy and SOCKS5 server.
/// When handling UDP proxy, the return value UDP associate IP address is the result of this business logic.
/// However, when handling TCP business logic, the return value Ok(None) is meaningless, just indicating that the operation was successful.
async fn handle_proxy_session(server: &mut TcpStream, proxy_handler: Arc<Mutex<dyn ProxyHandler>>) -> crate::Result<Option<SocketAddr>> {
    let mut launched = false;
    let mut proxy_handler = proxy_handler.lock().await;
    let dir = OutgoingDirection::ToServer;
    let (mut tx, mut rx) = (0, 0);

    loop {
        if proxy_handler.connection_established() {
            break;
        }

        if !launched {
            let data = proxy_handler.peek_data(dir).buffer;
            let len = data.len();
            if len == 0 {
                return Err("proxy_handler launched went wrong".into());
            }
            server.write_all(data).await?;
            proxy_handler.consume_data(dir, len);
            tx += len;

            launched = true;
        }

        let mut buf = [0_u8; 4096];
        let len = server.read(&mut buf).await?;
        if len == 0 {
            return Err("server closed accidentially".into());
        }
        rx += len;
        let event = IncomingDataEvent {
            direction: IncomingDirection::FromServer,
            buffer: &buf[..len],
        };
        proxy_handler.push_data(event).await?;

        let data = proxy_handler.peek_data(dir).buffer;
        let len = data.len();
        if len > 0 {
            server.write_all(data).await?;
            proxy_handler.consume_data(dir, len);
            tx += len;
        }
    }
    crate::traffic_status::traffic_status_update(tx, rx)?;
    Ok(proxy_handler.get_udp_associate())
}

#[cfg(test)]
mod udp_datagram_tests {
    use super::*;

    #[tokio::test]
    async fn direct_udp_preserves_empty_and_large_replies() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for payload in [Vec::new(), vec![42; 4096]] {
                let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let destination = server.local_addr().unwrap();
                let source = "127.0.0.1:12345".parse().unwrap();
                let (sender, mut packets) = tokio::sync::mpsc::unbounded_channel();
                let udp = IpStackUdpStream::new(source, destination, payload.clone(), sender, 1500, Duration::from_secs(30), None);
                let handler = NoProxyManager::new()
                    .new_proxy_handler(SessionInfo::new(source, destination, IpProtocol::Udp), None, true)
                    .await
                    .unwrap();
                let relay = handle_udp_associate_session(udp, ProxyType::None, handler, None, false, None, Duration::from_secs(5));
                let peer = async {
                    let mut buffer = [0; 65535];
                    let (length, client) = server.recv_from(&mut buffer).await.unwrap();
                    assert_eq!(&buffer[..length], payload);
                    server.send_to(&buffer[..length], client).await.unwrap();
                    let mut datagram = Vec::new();
                    while datagram.len() < payload.len() + 8 {
                        let wire = packets.recv().await.unwrap().to_bytes().unwrap();
                        assert!(wire.len() <= 1500);
                        let offset = u16::from_be_bytes([wire[6], wire[7]]) & 0x1fff;
                        assert_eq!(usize::from(offset) * 8, datagram.len());
                        datagram.extend_from_slice(&wire[20..]);
                    }
                    assert_eq!(&datagram[8..], payload);
                };
                tokio::select! {
                    result = relay => panic!("UDP relay closed before its reply: {result:?}"),
                    _ = peer => {}
                }
                // Dropping the relay future closes its sockets and stack stream.
            }
        })
        .await
        .unwrap();
    }
}

#[cfg(test)]
mod tcp_handshake_tests {
    use super::*;

    #[tokio::test]
    async fn tcp_setup_uses_the_configured_timeout_instead_of_ten_seconds() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let manager = HttpManager::new(listener.local_addr().unwrap(), None);
        let info = SessionInfo::new("127.0.0.1:12345".parse().unwrap(), "127.0.0.1:80".parse().unwrap(), IpProtocol::Tcp);
        let handler = manager.new_proxy_handler(info, None, false).await.unwrap();
        let (_client, mut stack) = tokio::io::duplex(1024);
        let relay = tokio::spawn(async move { handle_tcp_session(&mut stack, handler, None, None, false, Duration::from_secs(60)).await });
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(socket.read_u8().await.unwrap());
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(20)).await;
        tokio::task::yield_now().await;
        assert!(!relay.is_finished());
        tokio::time::advance(Duration::from_secs(40)).await;
        assert!(relay.await.unwrap().unwrap_err().to_string().contains("configured TCP timeout"));
        tokio::time::resume();
    }

    #[tokio::test]
    async fn server_first_data_survives_coalesced_proxy_reply() {
        for protocol in [ProxyType::Socks4, ProxyType::Socks5, ProxyType::Http] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let manager: Arc<dyn ProxyHandlerManager> = match protocol {
                ProxyType::Socks4 => Arc::new(SocksProxyManager::new(address, socks5_impl::protocol::Version::V4, None)),
                ProxyType::Socks5 => Arc::new(SocksProxyManager::new(address, socks5_impl::protocol::Version::V5, None)),
                ProxyType::Http => Arc::new(HttpManager::new(address, None)),
                _ => unreachable!(),
            };
            let info = SessionInfo::new("127.0.0.1:12345".parse().unwrap(), "127.0.0.1:22".parse().unwrap(), IpProtocol::Tcp);
            let handler = manager.new_proxy_handler(info, None, false).await.unwrap();
            let peer = async {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut reply = match protocol {
                    ProxyType::Socks4 => {
                        let mut request = [0; 9];
                        socket.read_exact(&mut request).await.unwrap();
                        assert_eq!(&request[..2], &[4, 1]);
                        vec![0, 0x5a, 0, 0, 0, 0, 0, 0]
                    }
                    ProxyType::Socks5 => {
                        let mut hello = [0; 2];
                        socket.read_exact(&mut hello).await.unwrap();
                        assert_eq!(hello[0], 5);
                        socket.read_exact(&mut vec![0; hello[1] as usize]).await.unwrap();
                        socket.write_all(&[5, 0]).await.unwrap();
                        let mut request = [0; 10];
                        socket.read_exact(&mut request).await.unwrap();
                        assert_eq!(&request[..4], &[5, 1, 0, 1]);
                        vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0]
                    }
                    ProxyType::Http => {
                        let mut request = Vec::new();
                        while !request.ends_with(b"\r\n\r\n") {
                            request.push(socket.read_u8().await.unwrap());
                        }
                        b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec()
                    }
                    _ => unreachable!(),
                };
                // SSH/SMTP send a greeting before the client writes anything.
                // A proxy may coalesce it with its successful CONNECT response.
                reply.extend_from_slice(b"SSH-2.0-test\r\n");
                socket.write_all(&reply).await.unwrap();
                let mut acknowledgement = [0; 2];
                socket.read_exact(&mut acknowledgement).await.unwrap();
                assert_eq!(&acknowledgement, b"ok");
            };
            let (mut client, mut stack) = tokio::io::duplex(1024);
            let relay = handle_tcp_session(&mut stack, handler, None, None, false, Duration::from_secs(600));
            let application = async {
                let mut greeting = [0; 14];
                client.read_exact(&mut greeting).await.unwrap();
                assert_eq!(&greeting, b"SSH-2.0-test\r\n");
                client.write_all(b"ok").await.unwrap();
                client.shutdown().await.unwrap();
                let mut tail = Vec::new();
                client.read_to_end(&mut tail).await.unwrap();
                assert!(tail.is_empty(), "greeting must be delivered exactly once");
            };
            // No detached tasks: a timeout drops both sides and their sockets.
            tokio::time::timeout(Duration::from_secs(2), async {
                let (result, (), ()) = tokio::join!(relay, peer, application);
                result.unwrap();
            })
            .await
            .unwrap_or_else(|_| panic!("{protocol:?} lost the server greeting"));
        }
    }
}

#[cfg(test)]
mod virtual_dns_transport_tests {
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query},
        rr::{Name, RecordType},
    };

    use super::*;

    #[tokio::test]
    async fn ipv4_tcp_dns_filters_prefetched_and_fragmented_pipelined_answers() {
        let mut query = Message::new(7, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(Name::from_ascii("example.test").unwrap(), RecordType::AAAA));
        let mut answer = dns::build_dns_response(query, Some("2001:db8::7".parse().unwrap()), 30).unwrap();
        answer.metadata.authentic_data = true;
        let bytes = answer.to_vec().unwrap();
        let mut frame = (bytes.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(&bytes);
        let frames = [frame.as_slice(), frame.as_slice()].concat();
        let (mut input, mut reader) = tokio::io::duplex(16);
        let (mut writer, mut output) = tokio::io::duplex(1024);
        let prefetched = frames[..3].to_vec();
        let source = async {
            for chunk in frames[3..].chunks(3) {
                input.write_all(chunk).await.unwrap();
            }
            input.shutdown().await.unwrap();
        };
        let relay = async {
            copy_ipv4_dns_responses(&mut reader, &mut writer, prefetched).await.unwrap();
            writer.shutdown().await.unwrap();
        };
        let sink = async {
            let mut filtered = Vec::new();
            output.read_to_end(&mut filtered).await.unwrap();
            let messages = dns::drain_tcp_messages(&mut filtered).unwrap();
            assert_eq!(messages.len(), 2);
            assert!(filtered.is_empty());
            for message in messages {
                assert_eq!(message.id, 7);
                assert!(message.answers.is_empty());
                assert!(!message.authentic_data);
                assert_eq!(message.queries[0].query_type(), RecordType::AAAA);
            }
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(source, relay, sink);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn ipv4_tcp_dns_rejects_truncated_frames_without_forwarding_bytes() {
        let mut reader = std::io::Cursor::new(vec![0, 12, 1]);
        let mut output = Vec::new();
        let error = copy_ipv4_dns_responses(&mut reader, &mut output, Vec::new()).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
        assert!(output.is_empty());
    }

    #[test]
    fn session_permits_enforce_limit_and_release_on_drop() {
        let counts = Arc::new(SessionCounts::default());
        let tcp = counts.try_acquire(IpProtocol::Tcp, 2).unwrap();
        let udp = counts.try_acquire(IpProtocol::Udp, 2).unwrap();

        assert!(counts.try_acquire(IpProtocol::Tcp, 2).is_none());
        assert_eq!(counts.snapshot(), SessionCountSnapshot { total: 2, tcp: 1, udp: 1 });

        drop(udp);
        let replacement = counts.try_acquire(IpProtocol::Tcp, 2).unwrap();
        assert_eq!(counts.snapshot(), SessionCountSnapshot { total: 2, tcp: 2, udp: 0 });

        drop((tcp, replacement));
        assert_eq!(counts.snapshot(), SessionCountSnapshot { total: 0, tcp: 0, udp: 0 });
    }

    #[test]
    fn udp_burst_leaves_room_for_dns_and_tcp_until_permits_expire() {
        let counts = Arc::new(SessionCounts::default());
        let mut burst = Vec::new();
        for _ in 0..14 {
            assert!(!counts.reserve_for_tcp_and_dns(443, 16));
            burst.push(counts.try_acquire(IpProtocol::Udp, 16).unwrap());
        }
        assert!(counts.reserve_for_tcp_and_dns(443, 16));
        assert!(!counts.reserve_for_tcp_and_dns(DNS_PORT, 16));
        let dns = counts.try_acquire(IpProtocol::Udp, 16).unwrap();
        let _tcp = counts.try_acquire(IpProtocol::Tcp, 16).unwrap();
        assert!(counts.try_acquire(IpProtocol::Tcp, 16).is_none());
        drop(dns);
        burst.pop();
        assert!(!counts.reserve_for_tcp_and_dns(443, 16));
    }

    #[test]
    fn dns_tls_probe_only_matches_configured_virtual_portal() {
        assert!(is_virtual_dns_tls_probe(
            ArgDns::OverTcp,
            &["172.19.0.2".parse().unwrap()],
            "172.19.0.2:853".parse().unwrap()
        ));
        let portals = ["172.19.0.2".parse().unwrap()];

        assert!(is_virtual_dns_tls_probe(
            ArgDns::Virtual,
            &portals,
            "172.19.0.2:853".parse().unwrap()
        ));
        assert!(!is_virtual_dns_tls_probe(
            ArgDns::Virtual,
            &portals,
            "172.19.0.3:853".parse().unwrap()
        ));
        assert!(!is_virtual_dns_tls_probe(
            ArgDns::Virtual,
            &portals,
            "172.19.0.2:443".parse().unwrap()
        ));
        assert!(!is_virtual_dns_tls_probe(
            ArgDns::Direct,
            &portals,
            "172.19.0.2:853".parse().unwrap()
        ));
    }

    #[test]
    fn classifies_icmp_type_and_code() {
        assert_eq!(icmp_type_code(ICMP_V4_PROTOCOL, &[3, 3]), Some((3, 3)));
        assert_eq!(icmp_type_code(ICMP_V6_PROTOCOL, &[2, 0]), Some((2, 0)));
        assert_eq!(icmp_type_code(6, &[3, 3]), None);
        assert_eq!(icmp_type_code(ICMP_V4_PROTOCOL, &[3]), None);
    }

    #[test]
    fn local_multicast_destinations_bypass_internet_proxies() {
        assert!(is_local_multicast_destination("239.255.255.250".parse().unwrap()));
        assert!(is_local_multicast_destination("ff02::c".parse().unwrap()));
        assert!(!is_local_multicast_destination("198.18.0.1".parse().unwrap()));
        assert!(!is_local_multicast_destination("1.1.1.1".parse().unwrap()));
    }

    #[tokio::test]
    async fn stale_virtual_dns_addresses_are_rejected_without_proxying() {
        let state = VirtualDnsState::default();
        let resolver = state.resolver();
        let stale = "198.18.0.1".parse().unwrap();

        let error = resolve_virtual_domain(Some(&resolver), stale).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotFound);
        assert!(error.to_string().contains("stale virtual DNS address"));
        assert_eq!(
            resolve_virtual_domain(Some(&resolver), "8.8.8.8".parse().unwrap()).await.unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn virtual_dns_answers_length_prefixed_tcp_queries() {
        let (mut client, server) = tokio::io::duplex(4096);
        let resolver = VirtualDnsState::default().resolver();
        let server_task = tokio::spawn(handle_virtual_dns_tcp_session(server, resolver, dns_routing::NoDnsOverride));

        let mut query = Message::new(7, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(Name::from_ascii("example.com").unwrap(), RecordType::A));
        let query = query.to_vec().unwrap();
        client.write_u16(query.len() as u16).await.unwrap();
        client.write_all(&query).await.unwrap();

        let response_len = client.read_u16().await.unwrap();
        let mut response = vec![0_u8; usize::from(response_len)];
        client.read_exact(&mut response).await.unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.message_type, MessageType::Response);
        assert_eq!(response.answers.len(), 1);

        drop(client);
        server_task.await.unwrap().unwrap();
    }
}
