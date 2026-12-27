mod support;

use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clash_rust_core::ProxyConfig;
use support::{
    config_with_ports, free_port, free_ports, http_connect, http_connect_status, http_request_head,
    parse_http_status, read_http_head, socks5_connect, socks5_request, EchoServer, RunningProxy,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;

#[derive(Clone, Copy, Debug)]
enum Protocol {
    Http,
    Socks5,
}

fn deterministic_payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|index| {
            ((index as u32)
                .wrapping_mul(37)
                .wrapping_add(u32::from(seed).wrapping_mul(11).wrapping_add(7))
                & 0xff) as u8
        })
        .collect()
}

async fn open_client(
    proxy: &RunningProxy,
    protocol: Protocol,
    host: &str,
    port: u16,
) -> io::Result<TcpStream> {
    match protocol {
        Protocol::Http => {
            let authority = if host.parse::<Ipv6Addr>().is_ok() {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            http_connect(proxy.http_port, &authority).await
        }
        Protocol::Socks5 => socks5_connect(proxy.socks_port, host, port).await,
    }
}

async fn assert_half_close_roundtrip(stream: TcpStream, data: &[u8]) {
    let (mut reader, mut writer) = stream.into_split();
    let write = async {
        writer.write_all(data).await.expect("write payload");
        writer
            .shutdown()
            .await
            .expect("half-close tunnel write side");
    };
    let read = async {
        let mut received = vec![0_u8; data.len()];
        timeout(Duration::from_secs(30), reader.read_exact(&mut received))
            .await
            .expect("echo payload timed out")
            .expect("read echoed payload");
        let mut trailing = [0_u8; 1];
        let count = timeout(Duration::from_secs(10), reader.read(&mut trailing))
            .await
            .expect("echo EOF timed out")
            .expect("read EOF after echo");
        assert_eq!(count, 0, "echo returned trailing bytes after the payload");
        received
    };
    let (_, received) = timeout(Duration::from_secs(30), async { tokio::join!(write, read) })
        .await
        .expect("half-close roundtrip timed out");
    assert_eq!(received, data, "echoed bytes differ from the payload");
}

async fn start_proxy(rules: &[&str]) -> RunningProxy {
    let (socks_port, http_port) = free_ports();
    let mut config = config_with_ports(socks_port, http_port);
    config.rules = rules.iter().map(|rule| (*rule).to_owned()).collect();
    RunningProxy::start(config).await
}

fn upstream_proxy(port: u16) -> ProxyConfig {
    ProxyConfig {
        name: "upstream-http".to_owned(),
        proxy_type: "http".to_owned(),
        server: "127.0.0.1".to_owned(),
        port,
    }
}

async fn start_upstream_proxy(
    upstream_port: u16,
    rules: &[&str],
    dial_timeout_ms: u64,
) -> RunningProxy {
    let (socks_port, http_port) = free_ports();
    let mut config = config_with_ports(socks_port, http_port);
    config.dial_timeout_ms = dial_timeout_ms;
    config.proxies = vec![upstream_proxy(upstream_port)];
    config.rules = rules.iter().map(|rule| (*rule).to_owned()).collect();
    RunningProxy::start(config).await
}

struct MockProxy {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for MockProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct RecordingProxy {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
    task: JoinHandle<()>,
}

impl RecordingProxy {
    async fn start(echo_addr: SocketAddr) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind recording upstream proxy");
        let addr = listener.local_addr().expect("recording upstream address");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            while let Ok((mut client, _peer)) = listener.accept().await {
                let Ok(head) = read_http_head(&mut client).await else {
                    continue;
                };
                let line = String::from_utf8_lossy(&head)
                    .split("\r\n")
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                recorded.lock().expect("recording mutex").push(line);
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    continue;
                }
                let Ok(mut echo) = TcpStream::connect(echo_addr).await else {
                    continue;
                };
                let _ = tokio::io::copy_bidirectional(&mut client, &mut echo).await;
            }
        });
        Self {
            addr,
            requests,
            task,
        }
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().expect("recording mutex").clone()
    }
}

impl Drop for RecordingProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_static_http_proxy(response: &'static [u8]) -> MockProxy {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind static upstream proxy");
    let addr = listener.local_addr().expect("static upstream address");
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _peer)) = listener.accept().await {
            if read_http_head(&mut stream).await.is_err() {
                continue;
            }
            if stream.write_all(response).await.is_err() {
                continue;
            }
            let _ = stream.shutdown().await;
            let mut sink = [0_u8; 1024];
            let _ = timeout(Duration::from_millis(100), async {
                loop {
                    match stream.read(&mut sink).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            })
            .await;
        }
    });
    MockProxy { addr, task }
}

async fn start_stalling_http_proxy() -> MockProxy {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind stalling upstream proxy");
    let addr = listener.local_addr().expect("stalling upstream address");
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _peer)) = listener.accept().await {
            if read_http_head(&mut stream).await.is_err() {
                continue;
            }
            let mut sink = [0_u8; 1024];
            let _ = timeout(Duration::from_secs(5), async {
                loop {
                    match stream.read(&mut sink).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            })
            .await;
        }
    });
    MockProxy { addr, task }
}

#[tokio::test]
async fn direct_echo_supports_ipv4_localhost_and_ipv6_for_both_protocols() {
    let echo = EchoServer::start().await;
    let echo6 = EchoServer::try_start_ipv6().await;
    let proxy = start_proxy(&["MATCH,DIRECT"]).await;

    for protocol in [Protocol::Http, Protocol::Socks5] {
        let tunnel = open_client(&proxy, protocol, "127.0.0.1", echo.addr.port())
            .await
            .unwrap_or_else(|error| panic!("{protocol:?} IPv4 CONNECT failed: {error}"));
        assert_half_close_roundtrip(tunnel, &deterministic_payload(4096, 1)).await;

        let tunnel = open_client(&proxy, protocol, "localhost", echo.addr.port())
            .await
            .unwrap_or_else(|error| panic!("{protocol:?} localhost CONNECT failed: {error}"));
        assert_half_close_roundtrip(tunnel, &deterministic_payload(4096, 2)).await;

        if let Some(echo6) = &echo6 {
            let tunnel = open_client(&proxy, protocol, "::1", echo6.addr.port())
                .await
                .unwrap_or_else(|error| panic!("{protocol:?} IPv6 CONNECT failed: {error}"));
            assert_half_close_roundtrip(tunnel, &deterministic_payload(4096, 3)).await;
        }
    }
    if echo6.is_none() {
        eprintln!("IPv6 loopback is unavailable; skipping IPv6 direct legs");
    }
    proxy.shutdown().await;
}

#[tokio::test]
async fn both_protocols_transfer_one_mib_with_half_close() {
    let echo = EchoServer::start().await;
    let proxy = start_proxy(&["MATCH,DIRECT"]).await;
    let payload = deterministic_payload(1024 * 1024, 9);

    for protocol in [Protocol::Http, Protocol::Socks5] {
        let tunnel = open_client(&proxy, protocol, "127.0.0.1", echo.addr.port())
            .await
            .unwrap_or_else(|error| panic!("{protocol:?} CONNECT failed: {error}"));
        assert_half_close_roundtrip(tunnel, &payload).await;
    }
    proxy.shutdown().await;
}

#[tokio::test]
async fn http_listener_through_http_upstream_preserves_original_domain() {
    let echo = EchoServer::start().await;
    let upstream = RecordingProxy::start(echo.addr).await;
    let proxy = start_upstream_proxy(
        upstream.addr.port(),
        &["DOMAIN,upstream.test,upstream-http", "MATCH,REJECT"],
        10_000,
    )
    .await;
    let authority = format!("upstream.test:{}", echo.addr.port());

    let tunnel = http_connect(proxy.http_port, &authority)
        .await
        .expect("CONNECT through HTTP upstream");
    assert_half_close_roundtrip(tunnel, &deterministic_payload(64 * 1024, 4)).await;

    assert_eq!(
        upstream.requests(),
        vec![format!("CONNECT {authority} HTTP/1.1")],
        "upstream must receive the original domain, not a resolved IP"
    );
    proxy.shutdown().await;
    drop(upstream);
}

#[tokio::test]
async fn reject_rules_return_403_and_socks_02_without_contacting_target() {
    let target = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind reject target");
    let target_addr = target.local_addr().expect("reject target address");
    let proxy = start_proxy(&["MATCH,REJECT"]).await;

    let status = http_connect_status(proxy.http_port, &target_addr.to_string())
        .await
        .expect("HTTP reject status");
    assert_eq!(status, 403);
    let (_stream, reply) = socks5_request(proxy.socks_port, "127.0.0.1", target_addr.port())
        .await
        .expect("SOCKS reject reply");
    assert_eq!(reply, 0x02);

    assert!(
        timeout(Duration::from_millis(300), target.accept())
            .await
            .is_err(),
        "a rejected tunnel opened a connection to the target"
    );
    proxy.shutdown().await;
}

#[tokio::test]
async fn first_matching_rule_wins() {
    let echo = EchoServer::start().await;
    let proxy = start_proxy(&[
        "DOMAIN,localhost,DIRECT",
        "DOMAIN,localhost,REJECT",
        "MATCH,REJECT",
    ])
    .await;
    let tunnel = open_client(&proxy, Protocol::Http, "localhost", echo.addr.port())
        .await
        .expect("first matching DIRECT rule should win");
    assert_half_close_roundtrip(tunnel, &deterministic_payload(2048, 5)).await;
    proxy.shutdown().await;
}

#[tokio::test]
async fn no_resolve_skips_ip_cidr_for_domains_then_a_later_rule_matches() {
    let echo = EchoServer::start().await;
    let proxy = start_proxy(&[
        "IP-CIDR,127.0.0.0/8,REJECT,no-resolve",
        "DOMAIN,localhost,DIRECT",
        "MATCH,REJECT",
    ])
    .await;
    let tunnel = open_client(&proxy, Protocol::Http, "localhost", echo.addr.port())
        .await
        .expect("no-resolve IP rule must be skipped for domains");
    assert_half_close_roundtrip(tunnel, &deterministic_payload(2048, 6)).await;
    proxy.shutdown().await;
}

#[tokio::test]
async fn ip_cidr_without_no_resolve_resolves_domains_before_deciding() {
    let echo = EchoServer::start().await;
    let proxy = start_proxy(&[
        "IP-CIDR,127.0.0.0/8,REJECT",
        "DOMAIN,localhost,DIRECT",
        "MATCH,REJECT",
    ])
    .await;
    let authority = format!("localhost:{}", echo.addr.port());

    let status = http_connect_status(proxy.http_port, &authority)
        .await
        .expect("HTTP resolved-IP rule status");
    assert_eq!(status, 403);
    let (_stream, reply) = socks5_request(proxy.socks_port, "localhost", echo.addr.port())
        .await
        .expect("SOCKS resolved-IP rule reply");
    assert_eq!(reply, 0x02);
    proxy.shutdown().await;
}

#[tokio::test]
async fn resolved_domain_that_misses_ip_cidr_continues_to_later_rules() {
    let echo = EchoServer::start().await;
    let proxy = start_proxy(&[
        "IP-CIDR,192.0.2.0/24,REJECT",
        "DOMAIN,localhost,DIRECT",
        "MATCH,REJECT",
    ])
    .await;
    let tunnel = open_client(&proxy, Protocol::Http, "localhost", echo.addr.port())
        .await
        .expect("resolved localhost misses the IP rule and matches DOMAIN,DIRECT");
    assert_half_close_roundtrip(tunnel, &deterministic_payload(2048, 7)).await;
    proxy.shutdown().await;
}

#[tokio::test]
async fn match_rule_is_the_fallback_for_unmatched_domains() {
    let echo = EchoServer::start().await;
    let proxy = start_proxy(&["DOMAIN,not-localhost.example,DIRECT", "MATCH,REJECT"]).await;
    let authority = format!("localhost:{}", echo.addr.port());
    let status = http_connect_status(proxy.http_port, &authority)
        .await
        .expect("MATCH fallback status");
    assert_eq!(status, 403);
    proxy.shutdown().await;
}

#[tokio::test]
async fn refused_target_maps_to_socks_05_and_http_502() {
    let proxy = start_proxy(&["MATCH,DIRECT"]).await;
    let closed_port = free_port();

    let status = http_connect_status(proxy.http_port, &format!("127.0.0.1:{closed_port}"))
        .await
        .expect("HTTP connection-refused status");
    assert_eq!(status, 502);
    let (_stream, reply) = socks5_request(proxy.socks_port, "127.0.0.1", closed_port)
        .await
        .expect("SOCKS connection-refused reply");
    assert_eq!(reply, 0x05);
    proxy.shutdown().await;
}

#[tokio::test]
async fn stalled_upstream_handshake_maps_to_socks_04_and_http_504_within_five_seconds() {
    let upstream = start_stalling_http_proxy().await;
    let proxy = start_upstream_proxy(upstream.addr.port(), &["MATCH,upstream-http"], 200).await;
    let started = std::time::Instant::now();

    let status = http_connect_status(proxy.http_port, "stall.test:443")
        .await
        .expect("HTTP upstream-timeout status");
    assert_eq!(status, 504);
    let (_stream, reply) = socks5_request(proxy.socks_port, "stall.test", 443)
        .await
        .expect("SOCKS upstream-timeout reply");
    assert_eq!(reply, 0x04);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "upstream handshake timeout took {:?}",
        started.elapsed()
    );
    proxy.shutdown().await;
    drop(upstream);
}

#[tokio::test]
async fn upstream_non_200_maps_to_socks_01_and_http_502() {
    let upstream =
        start_static_http_proxy(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n").await;
    let proxy = start_upstream_proxy(upstream.addr.port(), &["MATCH,upstream-http"], 10_000).await;

    let status = http_connect_status(proxy.http_port, "reject-by-upstream.test:443")
        .await
        .expect("HTTP upstream non-200 status");
    assert_eq!(status, 502);
    let (_stream, reply) = socks5_request(proxy.socks_port, "reject-by-upstream.test", 443)
        .await
        .expect("SOCKS upstream non-200 reply");
    assert_eq!(reply, 0x01);
    proxy.shutdown().await;
    drop(upstream);
}

#[tokio::test]
async fn malformed_requests_map_to_http_400_and_socks_01() {
    let proxy = start_proxy(&["MATCH,DIRECT"]).await;

    let head = http_request_head(proxy.http_port, b"BROKEN\r\n\r\n")
        .await
        .expect("HTTP malformed response head");
    assert_eq!(parse_http_status(&head).expect("malformed status"), 400);

    let head = http_request_head(
        proxy.http_port,
        b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await
    .expect("HTTP unsupported-method response head");
    assert_eq!(parse_http_status(&head).expect("method status"), 405);

    let mut stream = TcpStream::connect(("127.0.0.1", proxy.socks_port))
        .await
        .expect("connect malformed SOCKS client");
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("send SOCKS greeting");
    let mut method = [0_u8; 2];
    stream
        .read_exact(&mut method)
        .await
        .expect("read SOCKS method reply");
    assert_eq!(method, [0x05, 0x00]);
    stream
        .write_all(&[0x05, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00])
        .await
        .expect("send SOCKS CONNECT with zero-length domain");
    let mut reply = [0_u8; 10];
    timeout(Duration::from_secs(5), stream.read_exact(&mut reply))
        .await
        .expect("malformed SOCKS reply timeout")
        .expect("read malformed SOCKS reply");
    assert_eq!(reply, [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
    drop(stream);
    proxy.shutdown().await;
}

#[tokio::test]
async fn both_protocols_complete_32_concurrent_echo_tunnels_each() {
    let echo = EchoServer::start().await;
    let (socks_port, http_port) = free_ports();
    let mut config = config_with_ports(socks_port, http_port);
    config.max_connections = 128;
    let proxy = RunningProxy::start(config).await;

    let mut tasks = Vec::new();
    for index in 0..32_u32 {
        for protocol in [Protocol::Http, Protocol::Socks5] {
            let http_port = proxy.http_port;
            let socks_port = proxy.socks_port;
            let echo_addr = echo.addr;
            tasks.push(tokio::spawn(async move {
                let expected =
                    deterministic_payload(1024, (index as u8).wrapping_mul(3).wrapping_add(1));
                let authority = echo_addr.to_string();
                let exchange = async {
                    let mut stream = match protocol {
                        Protocol::Http => http_connect(http_port, &authority).await?,
                        Protocol::Socks5 => {
                            socks5_connect(socks_port, "127.0.0.1", echo_addr.port()).await?
                        }
                    };
                    stream.write_all(&expected).await?;
                    let mut echoed = vec![0_u8; expected.len()];
                    stream.read_exact(&mut echoed).await?;
                    if echoed != expected {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "echo mismatch"));
                    }
                    Ok::<(), io::Error>(())
                };
                match timeout(Duration::from_secs(20), exchange).await {
                    Ok(Ok(())) => Ok::<(), String>(()),
                    Ok(Err(error)) => Err(format!("{protocol:?} task {index} failed: {error}")),
                    Err(_) => Err(format!("{protocol:?} task {index} timed out")),
                }
            }));
        }
    }

    let mut failures = Vec::new();
    for task in tasks {
        match timeout(Duration::from_secs(30), task).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(message))) => failures.push(message),
            Ok(Err(join_error)) => failures.push(format!("echo task failed: {join_error}")),
            Err(_) => failures.push("echo task did not finish within 30 seconds".to_owned()),
        }
    }
    assert!(
        failures.is_empty(),
        "concurrent echo tunnels failed: {failures:#?}"
    );
    proxy.shutdown().await;
}
