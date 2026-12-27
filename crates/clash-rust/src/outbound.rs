use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use clash_rust_core::{Config, Host, ProxyConfig, RouteTarget, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const MAX_UPSTREAM_HEADER_BYTES: usize = 16 * 1024;

#[derive(Debug)]
pub enum OutboundError {
    Rejected,
    ConnectionRefused,
    Timeout,
    Dns(String),
    Unsupported(String),
    UpstreamRejected(u16),
    UpstreamProtocol(String),
    Io(io::Error),
}

impl std::fmt::Display for OutboundError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OutboundError::Rejected => f.write_str("connection rejected by rule"),
            OutboundError::ConnectionRefused => f.write_str("connection refused"),
            OutboundError::Timeout => f.write_str("connection timed out"),
            OutboundError::Dns(reason) => write!(f, "DNS resolution failed: {reason}"),
            OutboundError::Unsupported(reason) => write!(f, "unsupported outbound: {reason}"),
            OutboundError::UpstreamRejected(status) => {
                write!(f, "upstream proxy returned HTTP status {status}")
            }
            OutboundError::UpstreamProtocol(reason) => {
                write!(f, "invalid upstream proxy response: {reason}")
            }
            OutboundError::Io(error) => write!(f, "I/O error: {error}"),
        }
    }
}

impl std::error::Error for OutboundError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            OutboundError::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for OutboundError {
    fn from(error: io::Error) -> Self {
        OutboundError::Io(error)
    }
}

impl OutboundError {
    pub fn socks5_reply(&self) -> u8 {
        match self {
            OutboundError::Rejected => 0x02,
            OutboundError::ConnectionRefused => 0x05,
            OutboundError::Timeout | OutboundError::Dns(_) => 0x04,
            OutboundError::Unsupported(_)
            | OutboundError::UpstreamRejected(_)
            | OutboundError::UpstreamProtocol(_)
            | OutboundError::Io(_) => 0x01,
        }
    }

    pub fn http_status(&self) -> u16 {
        match self {
            OutboundError::Rejected => 403,
            OutboundError::Timeout => 504,
            OutboundError::ConnectionRefused
            | OutboundError::Dns(_)
            | OutboundError::Unsupported(_)
            | OutboundError::UpstreamRejected(_)
            | OutboundError::UpstreamProtocol(_)
            | OutboundError::Io(_) => 502,
        }
    }

    pub fn category(&self) -> &'static str {
        match self {
            OutboundError::Rejected => "rule_reject",
            OutboundError::ConnectionRefused => "connection_refused",
            OutboundError::Timeout => "timeout",
            OutboundError::Dns(_) => "dns_failure",
            OutboundError::Unsupported(_) => "unsupported",
            OutboundError::UpstreamRejected(_) => "upstream_rejected",
            OutboundError::UpstreamProtocol(_) => "upstream_protocol_error",
            OutboundError::Io(_) => "io_error",
        }
    }
}

fn classify_connect_error(error: io::Error) -> OutboundError {
    if error.kind() == io::ErrorKind::ConnectionRefused {
        OutboundError::ConnectionRefused
    } else {
        OutboundError::Io(error)
    }
}

/// Opens a connection through the selected Phase 1 outbound.
///
/// `resolved_ips` is the list already obtained during rule evaluation, if
/// any. An upstream HTTP outbound never receives this list as its destination:
/// it always sends the original target authority in CONNECT.
pub async fn connect(
    target: &Target,
    route: &RouteTarget,
    resolved_ips: Option<&[IpAddr]>,
    config: &Config,
) -> Result<TcpStream, OutboundError> {
    match route {
        RouteTarget::Reject => Err(OutboundError::Rejected),
        RouteTarget::Direct => {
            match timeout(
                config.dial_timeout(),
                connect_direct_inner(target, resolved_ips),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => Err(OutboundError::Timeout),
            }
        }
        RouteTarget::Proxy(name) => {
            let proxy = config
                .proxies
                .iter()
                .find(|proxy| proxy.name == *name)
                .ok_or_else(|| {
                    OutboundError::Unsupported(format!("proxy \"{name}\" is not configured"))
                })?;
            match timeout(config.dial_timeout(), connect_upstream_inner(proxy, target)).await {
                Ok(result) => result,
                Err(_) => Err(OutboundError::Timeout),
            }
        }
    }
}

async fn connect_direct_inner(
    target: &Target,
    resolved_ips: Option<&[IpAddr]>,
) -> Result<TcpStream, OutboundError> {
    let addresses: Vec<SocketAddr> = match &target.host {
        Host::Ip(ip) => vec![SocketAddr::new(*ip, target.port)],
        Host::Domain(domain) => match resolved_ips {
            Some(ips) => ips
                .iter()
                .copied()
                .map(|ip| SocketAddr::new(ip, target.port))
                .collect(),
            None => resolve_domain_inner(domain, target.port).await?,
        },
    };

    if addresses.is_empty() {
        return Err(OutboundError::Dns(
            "resolver returned no addresses".to_owned(),
        ));
    }

    let mut last_error = None;
    for address in addresses {
        match TcpStream::connect(address).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(classify_connect_error(error)),
        }
    }

    Err(last_error
        .unwrap_or_else(|| OutboundError::Dns("resolver returned no addresses".to_owned())))
}

async fn resolve_domain_inner(domain: &str, port: u16) -> Result<Vec<SocketAddr>, OutboundError> {
    let query = domain.strip_suffix('.').unwrap_or(domain);
    let resolved = tokio::net::lookup_host((query, port))
        .await
        .map_err(|error| OutboundError::Dns(error.to_string()))?;
    let mut addresses = Vec::new();
    for address in resolved {
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    if addresses.is_empty() {
        return Err(OutboundError::Dns(
            "resolver returned no addresses".to_owned(),
        ));
    }
    Ok(addresses)
}

/// Resolves a request domain once and returns its unique IP addresses.
pub async fn resolve_domain_ips(
    domain: &str,
    port: u16,
    limit: Duration,
) -> Result<Vec<IpAddr>, OutboundError> {
    match timeout(limit, resolve_domain_inner(domain, port)).await {
        Ok(Ok(addresses)) => Ok(addresses.into_iter().map(|address| address.ip()).collect()),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(OutboundError::Timeout),
    }
}

fn upstream_connect_request(target: &Target) -> String {
    let authority = target.authority();
    format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n\r\n"
    )
}

async fn connect_upstream_inner(
    proxy: &ProxyConfig,
    target: &Target,
) -> Result<TcpStream, OutboundError> {
    let server = proxy.server.strip_suffix('.').unwrap_or(&proxy.server);
    let mut stream = TcpStream::connect((server, proxy.port))
        .await
        .map_err(classify_connect_error)?;

    let request = upstream_connect_request(target);
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(OutboundError::Io)?;
    stream.flush().await.map_err(OutboundError::Io)?;

    let mut response = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let read = stream.read(&mut byte).await.map_err(OutboundError::Io)?;
        if read == 0 {
            return Err(OutboundError::UpstreamProtocol(
                "connection closed before response headers completed".to_owned(),
            ));
        }
        response.push(byte[0]);
        if response.ends_with(b"\r\n\r\n") {
            break;
        }
        if response.len() >= MAX_UPSTREAM_HEADER_BYTES {
            return Err(OutboundError::UpstreamProtocol(
                "response headers exceed 16 KiB".to_owned(),
            ));
        }
    }

    let status_line = response
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    let status_line = status_line.strip_suffix(b"\r").unwrap_or(status_line);
    let status_line = std::str::from_utf8(status_line).map_err(|_| {
        OutboundError::UpstreamProtocol("response status line is not valid ASCII/UTF-8".to_owned())
    })?;
    let mut parts = status_line.split(' ');
    let version = parts.next();
    let code = parts.next();
    if !matches!(version, Some("HTTP/1.1") | Some("HTTP/1.0"))
        || code
            .is_none_or(|code| code.len() != 3 || !code.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err(OutboundError::UpstreamProtocol(
            "malformed response status line".to_owned(),
        ));
    }
    let status = code
        .and_then(|code| code.parse::<u16>().ok())
        .filter(|status| (100..=599).contains(status))
        .ok_or_else(|| {
            OutboundError::UpstreamProtocol("response status code is out of range".to_owned())
        })?;

    if status != 200 {
        return Err(OutboundError::UpstreamRejected(status));
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clash_rust_core::{Host, Target};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;
    use tokio::time::{sleep, Instant};

    fn config(dial_timeout_ms: u64, proxies: Vec<ProxyConfig>) -> Config {
        Config {
            mode: clash_rust_core::Mode::Rule,
            log_level: clash_rust_core::LogLevel::Info,
            bind_address: "127.0.0.1".to_owned(),
            socks_port: 30001,
            port: 30002,
            dial_timeout_ms,
            handshake_timeout_ms: 1000,
            max_connections: 8,
            proxies,
            rules: Vec::new(),
        }
    }

    fn proxy(port: u16) -> ProxyConfig {
        ProxyConfig {
            name: "upstream-http".to_owned(),
            proxy_type: "http".to_owned(),
            server: "127.0.0.1".to_owned(),
            port,
        }
    }

    async fn echo_once(mut stream: TcpStream) {
        let mut buffer = [0u8; 1024];
        loop {
            let read = stream.read(&mut buffer).await.unwrap();
            if read == 0 {
                break;
            }
            stream.write_all(&buffer[..read]).await.unwrap();
        }
    }

    async fn read_head(stream: &mut TcpStream) -> Vec<u8> {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let read = stream.read(&mut byte).await.unwrap();
            assert_eq!(read, 1);
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        head
    }

    #[tokio::test]
    async fn direct_connects_to_loopback_and_echoes_bidirectionally() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            echo_once(stream).await;
        });

        let target = Target::new(Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), address.port());
        let mut stream = connect(
            &target,
            &RouteTarget::Direct,
            None,
            &config(1000, Vec::new()),
        )
        .await
        .unwrap();
        stream.write_all(b"loopback").await.unwrap();
        let mut buffer = [0u8; 8];
        stream.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"loopback");
        drop(stream);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn direct_tries_next_resolved_address_after_refusal() {
        let mut pair = None;
        for _ in 0..20 {
            let ipv4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let port = ipv4.local_addr().unwrap().port();
            if let Ok(ipv6) = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).await {
                pair = Some((ipv4, ipv6, port));
                break;
            }
        }
        let (ipv4, ipv6, port) = pair.expect("a dual-loopback test port");
        let address = ipv6.local_addr().unwrap();
        drop(ipv4);
        let server = tokio::spawn(async move {
            let (mut stream, _) = ipv6.accept().await.unwrap();
            stream.write_all(b"v6").await.unwrap();
        });

        let target = Target::new(Host::Domain("fallback.example".to_owned()), port);
        let resolved = [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ];
        let mut stream = connect(
            &target,
            &RouteTarget::Direct,
            Some(&resolved),
            &config(5000, Vec::new()),
        )
        .await
        .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), address);
        let mut buffer = [0u8; 2];
        stream.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"v6");
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn direct_reuses_resolved_list_without_resolving_domain() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"ok").await.unwrap();
        });
        let target = Target::new(
            Host::Domain("unresolvable.invalid".to_owned()),
            address.port(),
        );
        let resolved = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let mut stream = connect(
            &target,
            &RouteTarget::Direct,
            Some(&resolved),
            &config(5000, Vec::new()),
        )
        .await
        .unwrap();
        let mut buffer = [0u8; 2];
        stream.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"ok");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn reject_never_touches_target() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let target = Target::new(Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), port);
        let error = connect(
            &target,
            &RouteTarget::Reject,
            None,
            &config(1000, Vec::new()),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, OutboundError::Rejected));
        assert_eq!(error.socks5_reply(), 0x02);
        assert_eq!(error.http_status(), 403);
        let accepted = timeout(Duration::from_millis(150), listener.accept()).await;
        assert!(
            accepted.is_err(),
            "rejected target must not receive a connection"
        );
    }

    #[tokio::test]
    async fn refusal_is_classified() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let target = Target::new(Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), port);
        let error = connect(
            &target,
            &RouteTarget::Direct,
            None,
            &config(5000, Vec::new()),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, OutboundError::ConnectionRefused),
            "{error:?}"
        );
        assert_eq!(error.socks5_reply(), 0x05);
        assert_eq!(error.http_status(), 502);
    }

    #[tokio::test]
    async fn upstream_request_line_and_headers_are_exact() {
        assert_eq!(
            upstream_connect_request(&Target::new(
                Host::Domain("Example.com".to_owned()),
                443
            )),
            "CONNECT Example.com:443 HTTP/1.1\r\nHost: Example.com:443\r\nProxy-Connection: Keep-Alive\r\n\r\n"
        );
        assert_eq!(
            upstream_connect_request(&Target::new(
                Host::Ip(IpAddr::V6("2001:db8::1".parse().unwrap())),
                8443
            )),
            "CONNECT [2001:db8::1]:8443 HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\nProxy-Connection: Keep-Alive\r\n\r\n"
        );
        assert_eq!(
            upstream_connect_request(&Target::new(
                Host::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                80
            )),
            "CONNECT 192.0.2.1:80 HTTP/1.1\r\nHost: 192.0.2.1:80\r\nProxy-Connection: Keep-Alive\r\n\r\n"
        );

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (request_tx, request_rx) = oneshot::channel();
        let mock = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let head = read_head(&mut stream).await;
            request_tx.send(head).unwrap();
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            echo_once(stream).await;
        });

        let target = Target::new(Host::Domain("Example.com".to_owned()), 443);
        let cfg = config(5000, vec![proxy(port)]);
        let mut stream = connect(
            &target,
            &RouteTarget::Proxy("upstream-http".to_owned()),
            None,
            &cfg,
        )
        .await
        .unwrap();
        let head = request_rx.await.unwrap();
        assert_eq!(
            String::from_utf8(head).unwrap(),
            "CONNECT Example.com:443 HTTP/1.1\r\nHost: Example.com:443\r\nProxy-Connection: Keep-Alive\r\n\r\n"
        );
        stream.write_all(b"tunnel").await.unwrap();
        let mut buffer = [0u8; 6];
        stream.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"tunnel");
        drop(stream);
        tokio::time::timeout(Duration::from_secs(2), mock)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn upstream_bytes_immediately_after_headers_are_preserved() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mock = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _head = read_head(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nX-Test: yes\r\n\r\nEARLY-BYTES")
                .await
                .unwrap();
            echo_once(stream).await;
        });

        let target = Target::new(Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 443);
        let cfg = config(1000, vec![proxy(port)]);
        let mut stream = connect(
            &target,
            &RouteTarget::Proxy("upstream-http".to_owned()),
            None,
            &cfg,
        )
        .await
        .unwrap();
        let mut early = [0u8; 11];
        stream.read_exact(&mut early).await.unwrap();
        assert_eq!(&early, b"EARLY-BYTES");
        stream.write_all(b"tunnel").await.unwrap();
        let mut tunnel = [0u8; 6];
        stream.read_exact(&mut tunnel).await.unwrap();
        assert_eq!(&tunnel, b"tunnel");
        drop(stream);
        tokio::time::timeout(Duration::from_secs(2), mock)
            .await
            .unwrap()
            .unwrap();
    }

    async fn upstream_response(response: &[u8]) -> OutboundError {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let response = response.to_vec();
        let mock = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _head = read_head(&mut stream).await;
            let _ = stream.write_all(&response).await;
            sleep(Duration::from_millis(100)).await;
        });
        let target = Target::new(Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 443);
        let cfg = config(1000, vec![proxy(port)]);
        let result = connect(
            &target,
            &RouteTarget::Proxy("upstream-http".to_owned()),
            None,
            &cfg,
        )
        .await;
        mock.abort();
        result.expect_err("upstream response should fail")
    }

    #[tokio::test]
    async fn upstream_non_200_is_rejected() {
        for status in [407, 403] {
            let error = upstream_response(
                format!("HTTP/1.1 {status} Proxy Authentication Required\r\n\r\n").as_bytes(),
            )
            .await;
            assert!(matches!(error, OutboundError::UpstreamRejected(code) if code == status));
            assert_eq!(error.socks5_reply(), 0x01);
            assert_eq!(error.http_status(), 502);
        }
    }

    #[tokio::test]
    async fn upstream_malformed_responses_are_protocol_errors() {
        for response in [
            &b"NOTHTTP 200 OK\r\n\r\n"[..],
            &b"HTTP/1.1 2000 OK\r\n\r\n"[..],
            &b"HTTP/1.1 abc OK\r\n\r\n"[..],
            &b"HTTP/2 200 OK\r\n\r\n"[..],
        ] {
            let error = upstream_response(response).await;
            assert!(
                matches!(error, OutboundError::UpstreamProtocol(_)),
                "{error:?} for {response:?}"
            );
        }

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mock = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _head = read_head(&mut stream).await;
            drop(stream);
        });
        let error = connect(
            &Target::new(Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 443),
            &RouteTarget::Proxy("upstream-http".to_owned()),
            None,
            &config(1000, vec![proxy(port)]),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, OutboundError::UpstreamProtocol(_)),
            "{error:?}"
        );
        mock.await.unwrap();
    }

    #[tokio::test]
    async fn upstream_oversized_headers_are_a_protocol_error() {
        let mut response = b"HTTP/1.1 200 OK\r\n".to_vec();
        response.extend(std::iter::repeat_n(b'a', MAX_UPSTREAM_HEADER_BYTES + 1024));
        let error = upstream_response(&response).await;
        assert!(
            matches!(error, OutboundError::UpstreamProtocol(_)),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn upstream_stalled_response_times_out() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mock = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _head = read_head(&mut stream).await;
            sleep(Duration::from_secs(30)).await;
            drop(stream);
        });
        let target = Target::new(Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 443);
        let cfg = config(150, vec![proxy(port)]);
        let started = Instant::now();
        let error = connect(
            &target,
            &RouteTarget::Proxy("upstream-http".to_owned()),
            None,
            &cfg,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, OutboundError::Timeout), "{error:?}");
        assert_eq!(error.socks5_reply(), 0x04);
        assert_eq!(error.http_status(), 504);
        assert!(started.elapsed() < Duration::from_secs(2));
        mock.abort();
    }

    #[tokio::test]
    async fn upstream_refusal_is_classified() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let target = Target::new(Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 443);
        let cfg = config(5000, vec![proxy(port)]);
        let error = connect(
            &target,
            &RouteTarget::Proxy("upstream-http".to_owned()),
            None,
            &cfg,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, OutboundError::ConnectionRefused),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn unknown_proxy_is_unsupported() {
        let target = Target::new(Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 443);
        let error = connect(
            &target,
            &RouteTarget::Proxy("missing".to_owned()),
            None,
            &config(1000, Vec::new()),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, OutboundError::Unsupported(_)));
    }
}
