//! Per-question DNS routing: a shared OS resolver can mix games and browsers
//! on the same socket, so socket ownership cannot select one route for it.

use crate::{
    SocketQueue, dns,
    proxy_handler::{ProxyHandler, ProxyHandlerManager},
    session_info::{IpProtocol, SessionInfo},
};
use hickory_proto::op::ResponseCode;
use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{Mutex, Notify, watch},
};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::QueryOrigins;

const FALLBACK_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(2500);

/// Live-updatable ordered list of upstream DNS resolvers reached through the proxy.
///
/// Clones share the same underlying state. Calling [`Self::set_servers`] updates
/// new DNS sessions immediately and rotates idle/active `Upstream::forward`
/// portal sessions on their next question without restarting TUN capture.
#[derive(Clone, Debug)]
pub struct TunDnsResolver {
    updates: Arc<watch::Sender<Arc<[IpAddr]>>>,
}

impl TunDnsResolver {
    pub fn new(servers: impl IntoIterator<Item = IpAddr>) -> std::io::Result<Self> {
        let normalized = normalize_servers(servers)?;
        let (tx, _) = watch::channel(normalized);
        Ok(Self { updates: Arc::new(tx) })
    }

    pub fn single(server: IpAddr) -> Self {
        let list: Arc<[IpAddr]> = Arc::from([server]);
        let (tx, _) = watch::channel(list);
        Self { updates: Arc::new(tx) }
    }

    pub fn set_servers(&self, servers: impl IntoIterator<Item = IpAddr>) -> std::io::Result<()> {
        let next = normalize_servers(servers)?;
        self.updates.send_if_modified(|current| {
            if **current == *next {
                false
            } else {
                *current = Arc::clone(&next);
                true
            }
        });
        Ok(())
    }

    pub fn servers(&self) -> Arc<[IpAddr]> {
        Arc::clone(&self.updates.borrow())
    }

    pub fn primary(&self) -> IpAddr {
        self.updates.borrow()[0]
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<Arc<[IpAddr]>> {
        self.updates.subscribe()
    }
}

fn normalize_servers(servers: impl IntoIterator<Item = IpAddr>) -> std::io::Result<Arc<[IpAddr]>> {
    let mut out = Vec::new();
    for ip in servers {
        if !ip.is_unspecified() && !out.contains(&ip) {
            out.push(ip);
        }
    }
    if out.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "at least one valid TUN DNS resolver IP is required",
        ));
    }
    Ok(out.into())
}

pub(crate) trait DnsOverride: Clone + Send + Sync + 'static {
    fn active(&self) -> bool {
        true
    }
    fn matches(&self, request: &[u8]) -> impl Future<Output = crate::Result<bool>> + Send;
    fn answer(&self, request: Vec<u8>, udp: bool) -> impl Future<Output = crate::Result<Vec<u8>>> + Send;
}

#[cfg(any(test, not(any(target_os = "windows", target_os = "linux", target_os = "macos"))))]
#[derive(Clone)]
pub(crate) struct NoDnsOverride;

#[cfg(any(test, not(any(target_os = "windows", target_os = "linux", target_os = "macos"))))]
impl DnsOverride for NoDnsOverride {
    fn active(&self) -> bool {
        false
    }
    async fn matches(&self, _: &[u8]) -> crate::Result<bool> {
        Ok(false)
    }
    async fn answer(&self, _: Vec<u8>, _: bool) -> crate::Result<Vec<u8>> {
        Err("DNS override is unavailable".into())
    }
}

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
#[derive(Clone)]
pub(crate) struct ProcessDns {
    #[cfg(windows)]
    pub processes: crate::ProcessBypass,
    #[cfg(windows)]
    pub origins: Option<QueryOrigins>,
    pub interface: Option<Arc<crate::direct::BindInterface>>,
    pub configured_dns: std::net::IpAddr,
    pub ipv6: bool,
}

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
impl DnsOverride for ProcessDns {
    fn active(&self) -> bool {
        #[cfg(windows)]
        {
            self.interface.is_some() && self.origins.is_some()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
    async fn matches(&self, _request: &[u8]) -> crate::Result<bool> {
        #[cfg(windows)]
        if self.interface.is_some()
            && let Some(origins) = &self.origins
        {
            return origins.bypass(_request, &self.processes).await;
        }
        Ok(false)
    }

    async fn answer(&self, request: Vec<u8>, udp: bool) -> crate::Result<Vec<u8>> {
        let interface = self.interface.as_deref().ok_or("physical DNS interface unavailable")?;
        let started = std::time::Instant::now();
        let response = crate::physical_dns::answer(&request, self.configured_dns, interface, self.ipv6, udp).await?;
        let message = dns::parse_data_to_dns_message(&response, false)?;
        log::info!(
            "Application DNS bypass: name={}, interface={}, elapsed_ms={}, response={:?}, address={:?}",
            dns::extract_domain_from_dns_message(&message)?,
            interface,
            started.elapsed().as_millis(),
            message.response_code,
            dns::extract_ipaddr_from_dns_message(&message).ok()
        );
        Ok(response)
    }
}

pub(crate) enum UpstreamTarget {
    Fixed(Arc<Mutex<dyn ProxyHandler>>),
    Dynamic {
        mgr: Arc<dyn ProxyHandlerManager>,
        base_info: SessionInfo,
        resolvers: watch::Receiver<Arc<[IpAddr]>>,
    },
}

impl UpstreamTarget {
    pub fn session_info(&self) -> Option<SessionInfo> {
        match self {
            Self::Fixed(_) => None,
            Self::Dynamic { base_info, resolvers, .. } => {
                let mut info = *base_info;
                if let Some(&primary) = resolvers.borrow().first() {
                    info.dst.set_ip(primary);
                }
                info.protocol = IpProtocol::Tcp;
                Some(info)
            }
        }
    }
}

impl From<Arc<Mutex<dyn ProxyHandler>>> for UpstreamTarget {
    fn from(handler: Arc<Mutex<dyn ProxyHandler>>) -> Self {
        Self::Fixed(handler)
    }
}

/// Open the proxy lazily: physical DNS must work even when no proxy connection
/// has been established. One connection carries ordinary questions until EOF or
/// a live resolver change rotates it.
pub(crate) struct Upstream {
    target: UpstreamTarget,
    socket_queue: Option<Arc<SocketQueue>>,
    stream: Option<TcpStream>,
}

async fn write_request(stream: &mut (impl tokio::io::AsyncWrite + Unpin), request: &[u8]) -> crate::Result<()> {
    // Keep the length and body in one write, preserving the existing framing
    // path without adding a small prefix write that can trigger delayed ACKs.
    let mut frame = Vec::with_capacity(request.len() + 2);
    frame.extend_from_slice(&u16::try_from(request.len())?.to_be_bytes());
    frame.extend_from_slice(request);
    stream.write_all(&frame).await?;
    crate::traffic_status::traffic_status_update(request.len() + 2, 0)?;
    Ok(())
}

async fn read_response(reader: &mut (impl tokio::io::AsyncRead + Unpin)) -> crate::Result<Option<Vec<u8>>> {
    let mut prefix = [0; 2];
    if reader.read(&mut prefix[..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut prefix[1..]).await?;
    let mut response = vec![0; usize::from(u16::from_be_bytes(prefix))];
    reader.read_exact(&mut response).await?;
    crate::traffic_status::traffic_status_update(0, response.len() + 2)?;
    Ok(Some(response))
}

fn should_fallback_response(response: &[u8]) -> bool {
    match dns::parse_data_to_dns_message(response, false) {
        Ok(msg) => matches!(msg.response_code, ResponseCode::ServFail | ResponseCode::Refused),
        Err(_) => true,
    }
}

async fn open_handler_stream(handler: Arc<Mutex<dyn ProxyHandler>>, socket_queue: &Option<Arc<SocketQueue>>) -> crate::Result<TcpStream> {
    let address = handler.lock().await.get_server_addr();
    let mut stream = crate::create_tcp_stream(socket_queue, address, None).await?;
    crate::handle_proxy_session(&mut stream, handler).await?;
    Ok(stream)
}

async fn open_dynamic_candidate(
    mgr: &Arc<dyn ProxyHandlerManager>,
    base_info: SessionInfo,
    resolver_ip: IpAddr,
    socket_queue: &Option<Arc<SocketQueue>>,
) -> crate::Result<TcpStream> {
    let mut info = base_info;
    info.dst = SocketAddr::new(resolver_ip, crate::DNS_PORT);
    info.protocol = IpProtocol::Tcp;
    let handler = mgr.new_proxy_handler(info, None, false).await?;
    open_handler_stream(handler, socket_queue).await
}

enum OpenedUpstream {
    /// Stream was opened and `first_request` was written; its response is still in flight.
    PendingFirst(TcpStream),
    /// Multi-resolver fallback already read and validated `first_response` on `stream`.
    AnsweredFirst(TcpStream, Vec<u8>),
}

enum StreamLoopOutcome {
    Finished,
    Rotate(Vec<u8>),
}

impl Upstream {
    pub fn new(target: impl Into<UpstreamTarget>, socket_queue: Option<Arc<SocketQueue>>) -> Self {
        Self {
            target: target.into(),
            socket_queue,
            stream: None,
        }
    }

    async fn connect_for_first(&mut self, first_request: &[u8]) -> crate::Result<OpenedUpstream> {
        match &mut self.target {
            UpstreamTarget::Fixed(handler) => {
                let mut stream = open_handler_stream(Arc::clone(handler), &self.socket_queue).await?;
                write_request(&mut stream, first_request).await?;
                Ok(OpenedUpstream::PendingFirst(stream))
            }
            UpstreamTarget::Dynamic { mgr, base_info, resolvers } => {
                let candidates = Arc::clone(&resolvers.borrow_and_update());
                if candidates.len() <= 1 {
                    let ip = candidates[0];
                    let mut stream = open_dynamic_candidate(mgr, *base_info, ip, &self.socket_queue).await?;
                    write_request(&mut stream, first_request).await?;
                    return Ok(OpenedUpstream::PendingFirst(stream));
                }

                let mut last_error: Option<crate::Error> = None;
                for (index, &ip) in candidates.iter().enumerate() {
                    let has_fallback = index + 1 < candidates.len();
                    let attempt = async {
                        let mut stream = open_dynamic_candidate(mgr, *base_info, ip, &self.socket_queue).await?;
                        write_request(&mut stream, first_request).await?;
                        match read_response(&mut stream).await? {
                            Some(response) => Ok::<_, crate::Error>((stream, response)),
                            None => Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                format!("proxied TUN DNS resolver {ip} closed stream without answering"),
                            )
                            .into()),
                        }
                    };

                    let outcome = if has_fallback {
                        match tokio::time::timeout(FALLBACK_ATTEMPT_TIMEOUT, attempt).await {
                            Ok(result) => result,
                            Err(_) => Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                format!("proxied TUN DNS resolver {ip} timed out"),
                            )
                            .into()),
                        }
                    } else {
                        attempt.await
                    };

                    match outcome {
                        Ok((stream, response)) => {
                            if has_fallback && should_fallback_response(&response) {
                                log::debug!("Proxied TUN DNS resolver {ip} returned error response; falling back to next resolver");
                                last_error = Some(format!("proxied TUN DNS resolver {ip} refused or failed query").into());
                                continue;
                            }
                            if index > 0 {
                                log::info!("Proxied TUN DNS fell back to resolver {ip} (attempt #{})", index + 1);
                            }
                            return Ok(OpenedUpstream::AnsweredFirst(stream, response));
                        }
                        Err(error) => {
                            if has_fallback {
                                log::debug!("Proxied TUN DNS resolver {ip} failed ({error}); falling back to next resolver");
                            }
                            last_error = Some(error);
                        }
                    }
                }

                Err(last_error.unwrap_or_else(|| "no proxied TUN DNS resolver available".into()))
            }
        }
    }

    fn has_resolver_update(&self) -> bool {
        match &self.target {
            UpstreamTarget::Fixed(_) => false,
            UpstreamTarget::Dynamic { resolvers, .. } => resolvers.has_changed().unwrap_or(false),
        }
    }

    /// Independently poll upstream negotiation and writes while the shared UDP
    /// socket continues accepting questions for the physical resolver.
    pub async fn forward(
        mut self,
        mut requests: tokio::sync::mpsc::Receiver<Vec<u8>>,
        responses: tokio::sync::mpsc::Sender<Vec<u8>>,
    ) -> crate::Result<()> {
        let Some(mut next_first) = requests.recv().await else {
            return Ok(());
        };

        loop {
            let opened = self.connect_for_first(&next_first).await?;
            let (mut stream, initial_inflight) = match opened {
                OpenedUpstream::PendingFirst(stream) => (stream, 1_usize),
                OpenedUpstream::AnsweredFirst(stream, first_response) => {
                    if responses.send(first_response).await.is_err() {
                        return Ok(());
                    }
                    (stream, 0_usize)
                }
            };

            let inflight = AtomicUsize::new(initial_inflight);
            let idle_notify = Notify::new();
            let (mut reader, mut writer) = stream.split();

            let outcome = {
                let target_ref = &self.target;
                let inflight_ref = &inflight;
                let idle_ref = &idle_notify;
                let requests_ref = &mut requests;
                let responses_ref = &responses;

                let send = async move {
                    while let Some(request) = requests_ref.recv().await {
                        let changed = match target_ref {
                            UpstreamTarget::Fixed(_) => false,
                            UpstreamTarget::Dynamic { resolvers, .. } => resolvers.has_changed().unwrap_or(false),
                        };
                        if changed {
                            loop {
                                let notified = idle_ref.notified();
                                if inflight_ref.load(Ordering::Acquire) == 0 {
                                    break;
                                }
                                notified.await;
                            }
                            return Ok::<_, crate::Error>(StreamLoopOutcome::Rotate(request));
                        }
                        inflight_ref.fetch_add(1, Ordering::AcqRel);
                        if let Err(error) = write_request(&mut writer, &request).await {
                            inflight_ref.fetch_sub(1, Ordering::AcqRel);
                            return Err(error);
                        }
                    }
                    loop {
                        let notified = idle_ref.notified();
                        if inflight_ref.load(Ordering::Acquire) == 0 {
                            break;
                        }
                        notified.await;
                    }
                    Ok(StreamLoopOutcome::Finished)
                };

                let receive = async move {
                    while let Some(response) = read_response(&mut reader).await? {
                        let prev = inflight_ref.fetch_sub(1, Ordering::AcqRel);
                        if prev <= 1 {
                            idle_ref.notify_waiters();
                        }
                        if responses_ref.send(response).await.is_err() {
                            return Ok::<_, crate::Error>(StreamLoopOutcome::Finished);
                        }
                    }
                    idle_ref.notify_waiters();
                    Ok(StreamLoopOutcome::Finished)
                };

                // Dropping this owned future cancels both halves, including a stalled
                // negotiation. No detached relay or extra task survives session cleanup.
                tokio::select! {
                    result = send => result?,
                    result = receive => result?,
                }
            };

            match outcome {
                StreamLoopOutcome::Finished => return Ok(()),
                StreamLoopOutcome::Rotate(pending_request) => {
                    next_first = pending_request;
                }
            }
        }
    }

    pub async fn exchange(&mut self, request: &[u8]) -> crate::Result<Vec<u8>> {
        let query = dns::parse_data_to_dns_message(request, false)?;
        let question = dns::validate_dns_query(&query)?;

        if self.has_resolver_update() {
            self.stream = None;
        }

        let response = if let Some(stream) = self.stream.as_mut() {
            write_request(stream, request).await?;
            match read_response(stream).await? {
                Some(response) => response,
                None => {
                    self.stream = None;
                    return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
                }
            }
        } else {
            match self.connect_for_first(request).await? {
                OpenedUpstream::PendingFirst(mut stream) => {
                    let response = read_response(&mut stream)
                        .await?
                        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
                    self.stream = Some(stream);
                    response
                }
                OpenedUpstream::AnsweredFirst(stream, response) => {
                    self.stream = Some(stream);
                    response
                }
            }
        };

        let message = dns::parse_data_to_dns_message(&response, false)?;
        dns::validate_dns_response(&message, query.id, question)?;
        Ok(response)
    }
}

pub(crate) async fn tcp<S>(
    stream: &mut S,
    target: impl Into<UpstreamTarget>,
    socket_queue: Option<Arc<SocketQueue>>,
    ipv6: bool,
    resolver: impl DnsOverride,
) -> crate::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut upstream = Upstream::new(target, socket_queue);
    loop {
        let mut prefix = [0; 2];
        if stream.read(&mut prefix[..1]).await? == 0 {
            return Ok(());
        }
        stream.read_exact(&mut prefix[1..]).await?;
        let mut request = vec![0; usize::from(u16::from_be_bytes(prefix))];
        stream.read_exact(&mut request).await?;
        let response = if resolver.matches(&request).await? {
            resolver.answer(request, false).await?
        } else {
            upstream.exchange(&request).await?
        };
        let mut message = dns::parse_data_to_dns_message(&response, false)?;
        if !ipv6 {
            dns::remove_ipv6_entries(&mut message);
        }
        let response = message.to_vec()?;
        stream.write_u16(u16::try_from(response.len())?).await?;
        stream.write_all(&response).await?;
    }
}

#[cfg(all(test, any(target_os = "windows", target_os = "linux", target_os = "macos")))]
mod tests;
