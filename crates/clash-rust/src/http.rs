use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use clash_rust_core::{normalize_request_domain, Host, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::relay::{relay_bidirectional, write_error_and_close};
use crate::runtime::{log_connection, ConnectFailure, Shared};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const CONNECT_RESPONSE: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

#[derive(Debug)]
enum HttpError {
    Io,
    Malformed,
    MethodNotAllowed,
    TooLarge,
}

impl From<io::Error> for HttpError {
    fn from(_error: io::Error) -> Self {
        HttpError::Io
    }
}

fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn parse_port(value: &str) -> Result<u16, HttpError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(HttpError::Malformed);
    }
    let port = value.parse::<u16>().map_err(|_| HttpError::Malformed)?;
    if port == 0 {
        return Err(HttpError::Malformed);
    }
    Ok(port)
}

fn parse_authority(authority: &str) -> Result<Target, HttpError> {
    if authority.is_empty()
        || authority
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
    {
        return Err(HttpError::Malformed);
    }

    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or(HttpError::Malformed)?;
        let port = after
            .strip_prefix(':')
            .ok_or(HttpError::Malformed)
            .and_then(parse_port)?;
        let ip = host.parse::<Ipv6Addr>().map_err(|_| HttpError::Malformed)?;
        return Ok(Target::new(Host::Ip(IpAddr::V6(ip)), port));
    }

    if authority.contains('[') || authority.contains(']') {
        return Err(HttpError::Malformed);
    }
    let (host, port) = authority.rsplit_once(':').ok_or(HttpError::Malformed)?;
    if host.is_empty() || host.contains(':') {
        return Err(HttpError::Malformed);
    }
    let port = parse_port(port)?;

    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(Target::new(Host::Ip(IpAddr::V4(ip)), port));
    }
    normalize_request_domain(host).map_err(|_| HttpError::Malformed)?;
    // Keep the client's original spelling for upstream CONNECT authorities.
    Ok(Target::new(Host::Domain(host.to_owned()), port))
}

fn parse_request_head(head: &[u8]) -> Result<Target, HttpError> {
    let line_end = head
        .windows(2)
        .position(|window| window == b"\r\n")
        .ok_or(HttpError::Malformed)?;
    if line_end == 0 {
        return Err(HttpError::Malformed);
    }
    let line = std::str::from_utf8(&head[..line_end]).map_err(|_| HttpError::Malformed)?;
    if line.contains('\r') || line.contains('\n') {
        return Err(HttpError::Malformed);
    }

    let parts: Vec<&str> = line.split(' ').collect();
    if parts.len() != 3 || parts.iter().any(|part| part.is_empty()) {
        return Err(HttpError::Malformed);
    }
    let (method, authority, version) = (parts[0], parts[1], parts[2]);
    if !is_token(method) {
        return Err(HttpError::Malformed);
    }
    if method != "CONNECT" {
        return Err(HttpError::MethodNotAllowed);
    }
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(HttpError::Malformed);
    }
    parse_authority(authority)
}

async fn read_request(stream: &mut TcpStream) -> Result<Target, HttpError> {
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let read = stream.read(&mut byte).await?;
        if read == 0 {
            return Err(HttpError::Malformed);
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() >= MAX_HEADER_BYTES {
            return Err(HttpError::TooLarge);
        }
    }
    parse_request_head(&head)
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        502 => "Bad Gateway",
        504 => "Gateway Timeout",
        _ => "Error",
    }
}

async fn send_error(stream: &mut TcpStream, status: u16) {
    let response = format!(
        "HTTP/1.1 {status} {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        reason_phrase(status)
    );
    write_error_and_close(stream, response.as_bytes()).await;
}

pub(crate) async fn serve_http_connect(mut stream: TcpStream, shared: Arc<Shared>, id: u64) {
    let parsed = timeout(shared.config.handshake_timeout(), read_request(&mut stream)).await;
    let target = match parsed {
        Ok(Ok(target)) => target,
        Ok(Err(error)) => {
            match error {
                HttpError::TooLarge => {
                    send_error(&mut stream, 400).await;
                    log_connection("http-connect", id, None, None, "header_too_large");
                }
                HttpError::Malformed => {
                    send_error(&mut stream, 400).await;
                    log_connection("http-connect", id, None, None, "malformed_request");
                }
                HttpError::MethodNotAllowed => {
                    send_error(&mut stream, 405).await;
                    log_connection("http-connect", id, None, None, "method_not_allowed");
                }
                HttpError::Io => {
                    log_connection("http-connect", id, None, None, "request_io_error");
                }
            }
            return;
        }
        Err(_) => {
            log_connection("http-connect", id, None, None, "handshake_timeout");
            return;
        }
    };

    let connected = match shared.route_and_connect(&target).await {
        Ok(connected) => connected,
        Err(failure) => {
            let status = failure.http_status();
            let route = match &failure {
                ConnectFailure::Outbound { route, .. } => route.clone(),
                ConnectFailure::InvalidTarget => None,
            };
            send_error(&mut stream, status).await;
            log_connection(
                "http-connect",
                id,
                Some(&target),
                route.as_ref(),
                failure.category(),
            );
            return;
        }
    };

    let mut outbound = connected.stream;
    if stream.write_all(CONNECT_RESPONSE).await.is_err() {
        log_connection(
            "http-connect",
            id,
            Some(&target),
            Some(&connected.route),
            "reply_write_error",
        );
        return;
    }

    let result = relay_bidirectional(&mut stream, &mut outbound).await;
    log_connection(
        "http-connect",
        id,
        Some(&target),
        Some(&connected.route),
        if result.is_ok() { "ok" } else { "relay_error" },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use clash_rust_core::{Config, LogLevel, Mode, ProxyConfig};
    use std::net::SocketAddr;
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio::time::{sleep, Instant};

    fn config(
        rules: &[&str],
        proxies: Vec<ProxyConfig>,
        dial_timeout_ms: u64,
        handshake_timeout_ms: u64,
    ) -> Config {
        Config {
            mode: Mode::Rule,
            log_level: LogLevel::Info,
            bind_address: "127.0.0.1".to_owned(),
            socks_port: 30021,
            port: 30022,
            dial_timeout_ms,
            handshake_timeout_ms,
            max_connections: 64,
            proxies,
            rules: rules.iter().map(|rule| (*rule).to_owned()).collect(),
        }
    }

    async fn spawn_server(config: Config) -> SocketAddr {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let shared = Shared::from_config(config).unwrap();
        tokio::spawn(async move {
            let mut id = 1u64;
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(_) => break,
                };
                let shared = Arc::clone(&shared);
                let connection_id = id;
                id += 1;
                tokio::spawn(async move {
                    serve_http_connect(stream, shared, connection_id).await;
                });
            }
        });
        address
    }

    async fn spawn_echo_ipv4() -> SocketAddr {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(_) => break,
                };
                tokio::spawn(async move {
                    let mut buffer = [0u8; 4096];
                    loop {
                        match stream.read(&mut buffer).await {
                            Ok(0) | Err(_) => break,
                            Ok(read) => {
                                if stream.write_all(&buffer[..read]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        address
    }

    async fn read_response_head(stream: &mut TcpStream) -> String {
        let head = timeout(Duration::from_secs(7), async {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                let read = stream.read(&mut byte).await.unwrap();
                assert_eq!(
                    read, 1,
                    "connection closed before response headers completed"
                );
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            head
        })
        .await
        .expect("response head in time");
        String::from_utf8(head).unwrap()
    }

    async fn assert_status(response_head: &str, expected: u16) {
        let status_line = response_head.lines().next().unwrap();
        let code: u16 = status_line.split(' ').nth(1).unwrap().parse().unwrap();
        assert_eq!(code, expected, "{response_head}");
        assert!(
            response_head.contains("Content-Length: 0\r\n"),
            "{response_head}"
        );
        assert!(
            response_head.contains("Connection: close\r\n"),
            "{response_head}"
        );
    }

    async fn send_and_get_response(server: SocketAddr, request: &str) -> String {
        let mut client = TcpStream::connect(server).await.unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        read_response_head(&mut client).await
    }

    async fn response_for_status(server: SocketAddr, request: &str) -> String {
        let response = send_and_get_response(server, request).await;
        response
    }

    #[tokio::test]
    async fn valid_connect_gets_200_and_echoes() {
        let echo = spawn_echo_ipv4().await;
        let server = spawn_server(config(&["MATCH,DIRECT"], Vec::new(), 5000, 1000)).await;
        let mut client = TcpStream::connect(server).await.unwrap();
        let request = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: ignored\r\nProxy-Authorization: Basic c2VjcmV0\r\n\r\n",
            echo.port()
        );
        client.write_all(request.as_bytes()).await.unwrap();
        assert_eq!(
            read_response_head(&mut client).await,
            "HTTP/1.1 200 Connection Established\r\n\r\n"
        );
        client.write_all(b"http tunnel").await.unwrap();
        let mut buffer = [0u8; 11];
        client.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"http tunnel");
    }

    #[tokio::test]
    async fn http_1_0_connect_is_accepted() {
        let echo = spawn_echo_ipv4().await;
        let server = spawn_server(config(&["MATCH,DIRECT"], Vec::new(), 1000, 1000)).await;
        let request = format!("CONNECT 127.0.0.1:{} HTTP/1.0\r\n\r\n", echo.port());
        let mut client = TcpStream::connect(server).await.unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        assert_eq!(
            read_response_head(&mut client).await,
            "HTTP/1.1 200 Connection Established\r\n\r\n"
        );
        client.write_all(b"v10").await.unwrap();
        let mut buffer = [0u8; 3];
        client.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"v10");
    }

    #[tokio::test]
    async fn ordinary_methods_get_405() {
        let server = spawn_server(config(&["MATCH,DIRECT"], Vec::new(), 1000, 1000)).await;
        for request in [
            "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n",
            "POST http://example.test/ HTTP/1.1\r\n\r\n",
            "OPTIONS * HTTP/1.0\r\n\r\n",
        ] {
            let response = response_for_status(server, request).await;
            assert_status(&response, 405).await;
        }
    }

    #[tokio::test]
    async fn malformed_requests_and_authorities_get_400() {
        let server = spawn_server(config(&["MATCH,DIRECT"], Vec::new(), 1000, 1000)).await;
        for request in [
            "BROKEN\r\n\r\n",
            "G@T / HTTP/1.1\r\n\r\n",
            "CONNECT example.com HTTP/1.1\r\n\r\n",
            "CONNECT http://example.com:443 HTTP/1.1\r\n\r\n",
            "CONNECT example.com:443/path HTTP/1.1\r\n\r\n",
            "CONNECT user@example.com:443 HTTP/1.1\r\n\r\n",
            "CONNECT example.com:0 HTTP/1.1\r\n\r\n",
            "CONNECT example.com:65536 HTTP/1.1\r\n\r\n",
            "CONNECT example.com:abc HTTP/1.1\r\n\r\n",
            "CONNECT example.com:443 HTTP/2.0\r\n\r\n",
            "CONNECT example.com:443 HTTP/1.1 extra\r\n\r\n",
            "CONNECT  example.com:443 HTTP/1.1\r\n\r\n",
            "CONNECT [::1 HTTP/1.1\r\n\r\n",
            "CONNECT [::1]:0 HTTP/1.1\r\n\r\n",
            "CONNECT 127.0.0.1:80:90 HTTP/1.1\r\n\r\n",
        ] {
            let response = response_for_status(server, request).await;
            assert_status(&response, 400).await;
        }
    }

    #[tokio::test]
    async fn oversized_header_gets_400() {
        let server = spawn_server(config(&["MATCH,DIRECT"], Vec::new(), 1000, 1000)).await;
        let mut client = TcpStream::connect(server).await.unwrap();
        let mut request = b"GET / HTTP/1.1\r\nX-Large: ".to_vec();
        request.extend(std::iter::repeat_n(b'a', MAX_HEADER_BYTES + 1024));
        request.extend_from_slice(b"\r\n\r\n");
        let _ = timeout(Duration::from_secs(2), client.write_all(&request)).await;
        let response = read_response_head(&mut client).await;
        assert_status(&response, 400).await;
    }

    #[tokio::test]
    async fn rule_reject_gets_403_and_target_never_accepts() {
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let target_address = target.local_addr().unwrap();
        let server = spawn_server(config(&["MATCH,REJECT"], Vec::new(), 1000, 1000)).await;
        let request = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\n\r\n",
            target_address.port()
        );
        let response = response_for_status(server, &request).await;
        assert_status(&response, 403).await;
        let accepted = timeout(Duration::from_millis(150), target.accept()).await;
        assert!(accepted.is_err());
    }

    #[tokio::test]
    async fn refused_target_gets_502() {
        let reserved = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = reserved.local_addr().unwrap().port();
        drop(reserved);
        let server = spawn_server(config(&["MATCH,DIRECT"], Vec::new(), 5000, 1000)).await;
        let request = format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n");
        let response = response_for_status(server, &request).await;
        assert_status(&response, 502).await;
    }

    #[tokio::test]
    async fn stalled_upstream_gets_504_within_dial_timeout() {
        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let mock = tokio::spawn(async move {
            let (mut stream, _) = upstream.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                head.push(byte[0]);
            }
            sleep(Duration::from_secs(5)).await;
        });
        let proxy = ProxyConfig {
            name: "upstream-http".to_owned(),
            proxy_type: "http".to_owned(),
            server: "127.0.0.1".to_owned(),
            port: upstream_port,
        };
        let server = spawn_server(config(&["MATCH,upstream-http"], vec![proxy], 180, 1000)).await;
        let started = Instant::now();
        let response = response_for_status(
            server,
            "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n",
        )
        .await;
        mock.abort();
        assert_status(&response, 504).await;
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn prefetched_tunnel_bytes_are_preserved() {
        let echo = spawn_echo_ipv4().await;
        let server = spawn_server(config(&["MATCH,DIRECT"], Vec::new(), 1000, 1000)).await;
        let mut client = TcpStream::connect(server).await.unwrap();
        let mut request = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: echo\r\n\r\n",
            echo.port()
        )
        .into_bytes();
        request.extend_from_slice(b"EARLY-BYTES");
        client.write_all(&request).await.unwrap();
        assert_eq!(
            read_response_head(&mut client).await,
            "HTTP/1.1 200 Connection Established\r\n\r\n"
        );
        let mut early = [0u8; 11];
        client.read_exact(&mut early).await.unwrap();
        assert_eq!(&early, b"EARLY-BYTES");
        client.write_all(b"later").await.unwrap();
        let mut later = [0u8; 5];
        client.read_exact(&mut later).await.unwrap();
        assert_eq!(&later, b"later");
    }

    #[tokio::test]
    async fn ipv6_authority_connect_works() {
        let listener = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
        let echo = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 7];
            stream.read_exact(&mut buffer).await.unwrap();
            stream.write_all(&buffer).await.unwrap();
        });
        let server = spawn_server(config(&["MATCH,DIRECT"], Vec::new(), 1000, 1000)).await;
        let mut client = TcpStream::connect(server).await.unwrap();
        let request = format!("CONNECT [::1]:{} HTTP/1.1\r\n\r\n", echo.port());
        client.write_all(request.as_bytes()).await.unwrap();
        assert_eq!(
            read_response_head(&mut client).await,
            "HTTP/1.1 200 Connection Established\r\n\r\n"
        );
        client.write_all(b"v6-http").await.unwrap();
        let mut buffer = [0u8; 7];
        client.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"v6-http");
    }

    #[tokio::test]
    async fn stalled_handshake_times_out_without_hanging() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let shared = Shared::from_config(config(&["MATCH,DIRECT"], Vec::new(), 1000, 120)).unwrap();
        let handler = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            serve_http_connect(stream, shared, 1).await;
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        let started = Instant::now();
        timeout(Duration::from_secs(2), handler)
            .await
            .expect("handler must finish within timeout + 2s")
            .unwrap();
        assert!(started.elapsed() < Duration::from_millis(1200));
    }
}
