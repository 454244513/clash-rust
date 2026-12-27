#![allow(dead_code)]

use std::collections::HashSet;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use clash_rust_core::{Config, LogLevel, Mode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};

pub const IO_TIMEOUT: Duration = Duration::from_secs(10);

pub fn config_with_ports(socks_port: u16, port: u16) -> Config {
    Config {
        mode: Mode::Rule,
        log_level: LogLevel::Info,
        bind_address: "127.0.0.1".to_owned(),
        socks_port,
        port,
        dial_timeout_ms: 10_000,
        handshake_timeout_ms: 10_000,
        max_connections: 1024,
        proxies: Vec::new(),
        rules: vec!["MATCH,DIRECT".to_owned()],
    }
}

fn reserved_test_ports() -> &'static Mutex<HashSet<u16>> {
    static RESERVED: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    RESERVED.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Returns ports the OS assigned to fresh, now-closed listeners.
///
/// The caller must bind these numbers itself later. Parallel tests in one
/// process therefore must never be handed the same ephemeral port twice.
fn allocate_free_ports(count: usize) -> Vec<u16> {
    let mut ports = Vec::with_capacity(count);
    while ports.len() < count {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
        let port = listener
            .local_addr()
            .expect("read ephemeral address")
            .port();
        drop(listener);
        let mut reserved = reserved_test_ports()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if reserved.insert(port) {
            ports.push(port);
        }
    }
    ports
}

pub fn free_port() -> u16 {
    allocate_free_ports(1)[0]
}

pub fn free_ports() -> (u16, u16) {
    let ports = allocate_free_ports(2);
    (ports[0], ports[1])
}

pub fn simple_config_yaml(
    socks_port: u16,
    port: u16,
    max_connections: u16,
    rules: &[&str],
) -> String {
    let mut text = format!(
        "mode: rule\n\
         log-level: info\n\
         bind-address: \"127.0.0.1\"\n\
         socks-port: {socks_port}\n\
         port: {port}\n\
         dial-timeout-ms: 10000\n\
         handshake-timeout-ms: 10000\n\
         max-connections: {max_connections}\n\
         proxies: []\n\
         rules:\n"
    );
    for rule in rules {
        text.push_str(&format!("  - \"{rule}\"\n"));
    }
    text
}

pub fn write_config(dir: &Path, name: &str, yaml: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, yaml).expect("write test config");
    path
}

pub fn temp_dir() -> tempfile::TempDir {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-tmp");
    std::fs::create_dir_all(&base).expect("create test temp root");
    tempfile::Builder::new()
        .prefix("clash-rust-")
        .tempdir_in(base)
        .expect("create test temp dir")
}

pub async fn read_http_head(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= 16 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "response head pushed past 16 KiB",
            ));
        }
        let mut byte = [0_u8; 1];
        stream.read_exact(&mut byte).await?;
        head.push(byte[0]);
    }
    Ok(head)
}

/// Waits until the HTTP listener accepts a deliberately malformed request.
pub async fn wait_http_ready(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let probe = timeout(Duration::from_millis(400), async {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
            stream.write_all(b"BROKEN\r\n\r\n").await?;
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await?;
            if response.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "empty readiness response",
                ));
            }
            Ok::<(), io::Error>(())
        })
        .await;
        if matches!(probe, Ok(Ok(()))) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "HTTP listener did not become ready on 127.0.0.1:{port}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

pub async fn http_connect(port: u16, authority: &str) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let head = timeout(IO_TIMEOUT, read_http_head(&mut stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "CONNECT response timed out"))??;
    if !head.starts_with(b"HTTP/1.1 200") {
        return Err(io::Error::other(format!(
            "CONNECT failed: {}",
            String::from_utf8_lossy(&head)
        )));
    }
    Ok(stream)
}

pub async fn http_request_head(port: u16, request: &[u8]) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    stream.write_all(request).await?;
    timeout(IO_TIMEOUT, read_http_head(&mut stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP response timed out"))?
}

pub async fn http_connect_status(port: u16, authority: &str) -> io::Result<u16> {
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    let head = http_request_head(port, request.as_bytes()).await?;
    parse_http_status(&head)
}

pub fn parse_http_status(head: &[u8]) -> io::Result<u16> {
    let line = head
        .split(|byte| *byte == b'\n')
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty HTTP response"))?;
    let line = std::str::from_utf8(line)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 status line"))?
        .trim_end_matches('\r');
    let mut parts = line.split_ascii_whitespace();
    let version = parts.next().unwrap_or_default();
    let code = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/") || code.len() != 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("malformed status line: {line:?}"),
        ));
    }
    code.parse::<u16>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("bad status code: {code:?}"),
        )
    })
}

fn socks_target(host: &str, port: u16) -> io::Result<Vec<u8>> {
    let mut request = vec![0x05, 0x01, 0x00];
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        request.push(0x01);
        request.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<Ipv6Addr>() {
        request.push(0x04);
        request.extend_from_slice(&ip.octets());
    } else {
        if host.is_empty() || host.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid SOCKS5 test domain length",
            ));
        }
        request.push(0x03);
        request.push(host.len() as u8);
        request.extend_from_slice(host.as_bytes());
    }
    request.extend_from_slice(&port.to_be_bytes());
    Ok(request)
}

async fn read_exact_timeout(stream: &mut TcpStream, buffer: &mut [u8]) -> io::Result<()> {
    timeout(IO_TIMEOUT, stream.read_exact(buffer))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 response timed out"))??;
    Ok(())
}

/// Performs SOCKS5 no-auth negotiation and a CONNECT, returning the reply code.
pub async fn socks5_request(
    port: u16,
    host: &str,
    target_port: u16,
) -> io::Result<(TcpStream, u8)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut method = [0_u8; 2];
    read_exact_timeout(&mut stream, &mut method).await?;
    if method != [0x05, 0x00] {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("SOCKS5 method selection failed: {method:02x?}"),
        ));
    }
    stream.write_all(&socks_target(host, target_port)?).await?;
    let mut header = [0_u8; 4];
    read_exact_timeout(&mut stream, &mut header).await?;
    if header[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("bad SOCKS5 reply version: {}", header[0]),
        ));
    }
    let address_len = match header[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut length = [0_u8; 1];
            read_exact_timeout(&mut stream, &mut length).await?;
            usize::from(length[0])
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bad SOCKS5 reply address type: {other}"),
            ));
        }
    };
    let mut tail = vec![0_u8; address_len + 2];
    read_exact_timeout(&mut stream, &mut tail).await?;
    Ok((stream, header[1]))
}

pub async fn socks5_connect(port: u16, host: &str, target_port: u16) -> io::Result<TcpStream> {
    let (stream, reply) = socks5_request(port, host, target_port).await?;
    if reply != 0x00 {
        return Err(io::Error::other(format!(
            "SOCKS5 CONNECT failed with reply 0x{reply:02x}"
        )));
    }
    Ok(stream)
}

pub struct RunningProxy {
    pub socks_port: u16,
    pub http_port: u16,
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<Result<(), clash_rust::RuntimeError>>>,
}

impl RunningProxy {
    pub async fn start(config: Config) -> Self {
        let socks_port = config.socks_port;
        let http_port = config.port;
        let (shutdown, shutdown_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(clash_rust::run_with_shutdown(config, async move {
            let _ = shutdown_rx.await;
        }));
        wait_http_ready(http_port).await;
        Self {
            socks_port,
            http_port,
            shutdown: Some(shutdown),
            task: Some(task),
        }
    }

    pub async fn shutdown(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(mut task) = self.task.take() {
            match timeout(Duration::from_secs(5), &mut task).await {
                Ok(joined) => {
                    let result = joined.expect("runtime task panicked");
                    assert!(result.is_ok(), "runtime returned an error: {result:?}");
                }
                Err(_) => {
                    task.abort();
                    let _ = timeout(Duration::from_secs(1), &mut task).await;
                    panic!("runtime did not shut down within 5 seconds");
                }
            }
        }
    }
}

impl Drop for RunningProxy {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub struct EchoServer {
    pub addr: SocketAddr,
    task: JoinHandle<()>,
}

impl EchoServer {
    pub async fn start() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind echo server");
        Self::from_listener(listener).await
    }

    pub async fn try_start_ipv6() -> Option<Self> {
        let listener = TcpListener::bind(("::1", 0)).await.ok()?;
        Some(Self::from_listener(listener).await)
    }

    async fn from_listener(listener: TcpListener) -> Self {
        let addr = listener.local_addr().expect("echo server address");
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let (mut reader, mut writer) = stream.into_split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                    let _ = writer.shutdown().await;
                });
            }
        });
        Self { addr, task }
    }
}

impl Drop for EchoServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn bind_and_hold(port: u16) -> TcpListener {
    TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind and hold port")
}
