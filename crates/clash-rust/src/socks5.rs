use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use clash_rust_core::{normalize_request_domain, Host, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::relay::{relay_bidirectional, write_error_and_close};
use crate::runtime::{log_connection, ConnectFailure, Shared};

const VERSION: u8 = 0x05;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_NONE_ACCEPTABLE: u8 = 0xFF;
const COMMAND_CONNECT: u8 = 0x01;
const REPLY_SUCCEEDED: u8 = 0x00;
const REPLY_GENERAL_FAILURE: u8 = 0x01;
const REPLY_COMMAND_NOT_SUPPORTED: u8 = 0x07;
const REPLY_ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;

#[derive(Debug)]
enum SocksError {
    Io,
    Malformed,
    InvalidDomain,
    UnsupportedMethod,
    UnsupportedCommand,
    UnsupportedAtyp,
}

impl From<io::Error> for SocksError {
    fn from(_error: io::Error) -> Self {
        SocksError::Io
    }
}

fn failure_reply(reply: u8) -> [u8; 10] {
    [
        VERSION, reply, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]
}

fn success_reply(local: SocketAddr) -> Vec<u8> {
    match local {
        SocketAddr::V4(address) => {
            let mut reply = Vec::with_capacity(10);
            reply.extend_from_slice(&[VERSION, REPLY_SUCCEEDED, 0x00, 0x01]);
            reply.extend_from_slice(&address.ip().octets());
            reply.extend_from_slice(&address.port().to_be_bytes());
            reply
        }
        SocketAddr::V6(address) => {
            let mut reply = Vec::with_capacity(22);
            reply.extend_from_slice(&[VERSION, REPLY_SUCCEEDED, 0x00, 0x04]);
            reply.extend_from_slice(&address.ip().octets());
            reply.extend_from_slice(&address.port().to_be_bytes());
            reply
        }
    }
}

async fn read_port(stream: &mut TcpStream) -> Result<u16, SocksError> {
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok(u16::from_be_bytes(port))
}

async fn negotiate(stream: &mut TcpStream) -> Result<Target, SocksError> {
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != VERSION {
        return Err(SocksError::Malformed);
    }

    let mut methods = vec![0u8; usize::from(greeting[1])];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&METHOD_NO_AUTH) {
        stream.write_all(&[VERSION, METHOD_NONE_ACCEPTABLE]).await?;
        return Err(SocksError::UnsupportedMethod);
    }
    stream.write_all(&[VERSION, METHOD_NO_AUTH]).await?;

    let mut request = [0u8; 4];
    stream.read_exact(&mut request).await?;
    if request[0] != VERSION || request[2] != 0x00 {
        return Err(SocksError::Malformed);
    }
    if request[1] != COMMAND_CONNECT {
        stream
            .write_all(&failure_reply(REPLY_COMMAND_NOT_SUPPORTED))
            .await?;
        return Err(SocksError::UnsupportedCommand);
    }

    let target = match request[3] {
        0x01 => {
            let mut address = [0u8; 4];
            stream.read_exact(&mut address).await?;
            let port = read_port(stream).await?;
            Target::new(Host::Ip(IpAddr::V4(Ipv4Addr::from(address))), port)
        }
        0x04 => {
            let mut address = [0u8; 16];
            stream.read_exact(&mut address).await?;
            let port = read_port(stream).await?;
            Target::new(Host::Ip(IpAddr::V6(Ipv6Addr::from(address))), port)
        }
        0x03 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            if length[0] == 0 {
                return Err(SocksError::Malformed);
            }
            let mut bytes = vec![0u8; usize::from(length[0])];
            stream.read_exact(&mut bytes).await?;
            let domain = String::from_utf8(bytes).map_err(|_| SocksError::InvalidDomain)?;
            normalize_request_domain(&domain).map_err(|_| SocksError::InvalidDomain)?;
            let port = read_port(stream).await?;
            Target::new(Host::Domain(domain), port)
        }
        _ => {
            stream
                .write_all(&failure_reply(REPLY_ADDRESS_TYPE_NOT_SUPPORTED))
                .await?;
            return Err(SocksError::UnsupportedAtyp);
        }
    };

    if target.port == 0 {
        return Err(SocksError::Malformed);
    }
    Ok(target)
}

pub(crate) async fn serve_socks5(mut stream: TcpStream, shared: Arc<Shared>, id: u64) {
    let handshake = timeout(shared.config.handshake_timeout(), negotiate(&mut stream)).await;

    let target = match handshake {
        Ok(Ok(target)) => target,
        Ok(Err(error)) => {
            let (result, send_failure) = match error {
                SocksError::Malformed => ("malformed_request", true),
                SocksError::InvalidDomain => ("invalid_domain", true),
                SocksError::UnsupportedMethod => ("unsupported_method", false),
                SocksError::UnsupportedCommand => ("unsupported_command", false),
                SocksError::UnsupportedAtyp => ("unsupported_atyp", false),
                SocksError::Io => ("handshake_io_error", false),
            };
            if send_failure {
                write_error_and_close(&mut stream, &failure_reply(REPLY_GENERAL_FAILURE)).await;
            } else {
                // Complete the close handshake instead of dropping a socket that
                // may still hold unread request bytes (which would reset the
                // connection on Windows and can discard the error reply).
                write_error_and_close(&mut stream, &[]).await;
            }
            log_connection("socks5", id, None, None, result);
            return;
        }
        Err(_) => {
            log_connection("socks5", id, None, None, "handshake_timeout");
            return;
        }
    };

    let connected = match shared.route_and_connect(&target).await {
        Ok(connected) => connected,
        Err(failure) => {
            let reply = failure.socks5_reply();
            let route = match &failure {
                ConnectFailure::Outbound { route, .. } => route.clone(),
                ConnectFailure::InvalidTarget => None,
            };
            write_error_and_close(&mut stream, &failure_reply(reply)).await;
            log_connection(
                "socks5",
                id,
                Some(&target),
                route.as_ref(),
                failure.category(),
            );
            return;
        }
    };

    let mut outbound = connected.stream;
    let local = match outbound.local_addr() {
        Ok(local) => local,
        Err(_) => {
            write_error_and_close(&mut stream, &failure_reply(REPLY_GENERAL_FAILURE)).await;
            log_connection(
                "socks5",
                id,
                Some(&target),
                Some(&connected.route),
                "local_addr_error",
            );
            return;
        }
    };
    if stream.write_all(&success_reply(local)).await.is_err() {
        log_connection(
            "socks5",
            id,
            Some(&target),
            Some(&connected.route),
            "reply_write_error",
        );
        return;
    }

    let result = relay_bidirectional(&mut stream, &mut outbound).await;
    log_connection(
        "socks5",
        id,
        Some(&target),
        Some(&connected.route),
        if result.is_ok() { "ok" } else { "relay_error" },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use clash_rust_core::{LogLevel, Mode};
    use std::net::SocketAddrV4;
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio::time::{sleep, Instant};

    fn config(rules: &[&str], handshake_timeout_ms: u64) -> clash_rust_core::Config {
        clash_rust_core::Config {
            mode: Mode::Rule,
            log_level: LogLevel::Info,
            bind_address: "127.0.0.1".to_owned(),
            socks_port: 30011,
            port: 30012,
            dial_timeout_ms: 5000,
            handshake_timeout_ms,
            max_connections: 64,
            proxies: Vec::new(),
            rules: rules.iter().map(|rule| (*rule).to_owned()).collect(),
        }
    }

    async fn spawn_handler(config: clash_rust_core::Config) -> SocketAddr {
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let shared = Shared::from_config(config).unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            serve_socks5(stream, shared, 1).await;
        });
        address
    }

    async fn spawn_echo() -> SocketAddr {
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 4096];
            loop {
                let read = stream.read(&mut buffer).await.unwrap();
                if read == 0 {
                    break;
                }
                stream.write_all(&buffer[..read]).await.unwrap();
            }
        });
        address
    }

    async fn greet(stream: &mut TcpStream) {
        stream
            .write_all(&[VERSION, 1, METHOD_NO_AUTH])
            .await
            .unwrap();
        let mut reply = [0u8; 2];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [VERSION, METHOD_NO_AUTH]);
    }

    fn ipv4_request(port: u16) -> [u8; 10] {
        let [high, low] = port.to_be_bytes();
        [
            VERSION,
            COMMAND_CONNECT,
            0x00,
            0x01,
            127,
            0,
            0,
            1,
            high,
            low,
        ]
    }

    async fn read_reply(stream: &mut TcpStream, length: usize) -> Vec<u8> {
        let mut reply = vec![0u8; length];
        stream.read_exact(&mut reply).await.unwrap();
        reply
    }

    async fn assert_closed(stream: &mut TcpStream) {
        let mut byte = [0u8; 1];
        match timeout(Duration::from_secs(1), stream.read(&mut byte)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            Ok(Ok(_)) => panic!("expected server to close"),
            Err(_) => panic!("server did not close"),
        }
    }

    #[tokio::test]
    async fn negotiation_success_ipv4_connect_and_echo() {
        let echo = spawn_echo().await;
        let socks = spawn_handler(config(&["MATCH,DIRECT"], 2000)).await;
        let mut client = TcpStream::connect(socks).await.unwrap();
        greet(&mut client).await;
        client.write_all(&ipv4_request(echo.port())).await.unwrap();
        let reply = read_reply(&mut client, 10).await;
        assert_eq!(&reply[..4], &[VERSION, REPLY_SUCCEEDED, 0x00, 0x01]);
        assert_eq!(reply[1], REPLY_SUCCEEDED);
        assert_eq!(&reply[2..4], &[0x00, 0x01]);
        let port = u16::from_be_bytes([reply[8], reply[9]]);
        assert_ne!(port, 0);
        client.write_all(b"hello over socks").await.unwrap();
        let mut buffer = [0u8; 16];
        client.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"hello over socks");
    }

    #[tokio::test]
    async fn unsupported_method_gets_ff_and_close() {
        let socks = spawn_handler(config(&["MATCH,DIRECT"], 1000)).await;
        let mut client = TcpStream::connect(socks).await.unwrap();
        client.write_all(&[VERSION, 2, 0x01, 0x02]).await.unwrap();
        let reply = read_reply(&mut client, 2).await;
        assert_eq!(reply, [VERSION, METHOD_NONE_ACCEPTABLE]);
        assert_closed(&mut client).await;
    }

    #[tokio::test]
    async fn domain_connect_targets_localhost() {
        let echo = spawn_echo().await;
        let socks = spawn_handler(config(&["MATCH,DIRECT"], 2000)).await;
        let mut client = TcpStream::connect(socks).await.unwrap();
        greet(&mut client).await;
        let mut request = vec![VERSION, COMMAND_CONNECT, 0x00, 0x03, 9];
        request.extend_from_slice(b"localhost");
        request.extend_from_slice(&echo.port().to_be_bytes());
        client.write_all(&request).await.unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..4], &[VERSION, REPLY_SUCCEEDED, 0x00, 0x01]);
        client.write_all(b"domain-echo").await.unwrap();
        let mut buffer = [0u8; 11];
        client.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"domain-echo");
    }

    #[tokio::test]
    async fn ipv6_connect_echo() {
        let listener = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
        let echo = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 7];
            stream.read_exact(&mut buffer).await.unwrap();
            stream.write_all(&buffer).await.unwrap();
        });
        let socks = spawn_handler(config(&["MATCH,DIRECT"], 2000)).await;
        let mut client = TcpStream::connect(socks).await.unwrap();
        greet(&mut client).await;
        let mut request = vec![VERSION, COMMAND_CONNECT, 0x00, 0x04];
        request.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        request.extend_from_slice(&echo.port().to_be_bytes());
        client.write_all(&request).await.unwrap();
        let reply = read_reply(&mut client, 22).await;
        assert_eq!(&reply[..4], &[VERSION, REPLY_SUCCEEDED, 0x00, 0x04]);
        let encoded_port = u16::from_be_bytes([reply[20], reply[21]]);
        assert_ne!(encoded_port, 0);
        client.write_all(b"ipv6-ok").await.unwrap();
        let mut buffer = [0u8; 7];
        client.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"ipv6-ok");
    }

    #[tokio::test]
    async fn unsupported_command_gets_07() {
        let socks = spawn_handler(config(&["MATCH,DIRECT"], 1000)).await;
        let mut client = TcpStream::connect(socks).await.unwrap();
        greet(&mut client).await;
        client
            .write_all(&[VERSION, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let reply = read_reply(&mut client, 10).await;
        assert_eq!(
            reply,
            [VERSION, REPLY_COMMAND_NOT_SUPPORTED, 0, 1, 0, 0, 0, 0, 0, 0]
        );
        assert_closed(&mut client).await;
    }

    #[tokio::test]
    async fn unknown_atyp_gets_08() {
        let socks = spawn_handler(config(&["MATCH,DIRECT"], 1000)).await;
        let mut client = TcpStream::connect(socks).await.unwrap();
        greet(&mut client).await;
        client
            .write_all(&[VERSION, COMMAND_CONNECT, 0x00, 0x09])
            .await
            .unwrap();
        let reply = read_reply(&mut client, 10).await;
        assert_eq!(
            reply,
            [
                VERSION,
                REPLY_ADDRESS_TYPE_NOT_SUPPORTED,
                0,
                1,
                0,
                0,
                0,
                0,
                0,
                0
            ]
        );
        assert_closed(&mut client).await;
    }

    #[tokio::test]
    async fn zero_length_domain_and_invalid_domain_get_general_failure() {
        for request in [vec![VERSION, COMMAND_CONNECT, 0x00, 0x03, 0x00], {
            let mut bad = vec![VERSION, COMMAND_CONNECT, 0x00, 0x03, 6];
            bad.extend_from_slice(b"bad_dm");
            bad.extend_from_slice(&[0, 80]);
            bad
        }] {
            let socks = spawn_handler(config(&["MATCH,DIRECT"], 1000)).await;
            let mut client = TcpStream::connect(socks).await.unwrap();
            greet(&mut client).await;
            client.write_all(&request).await.unwrap();
            let reply = read_reply(&mut client, 10).await;
            assert_eq!(
                reply,
                [VERSION, REPLY_GENERAL_FAILURE, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
            );
        }
    }

    #[tokio::test]
    async fn byte_fragmented_handshake_still_succeeds() {
        let echo = spawn_echo().await;
        let socks = spawn_handler(config(&["MATCH,DIRECT"], 2000)).await;
        let mut client = TcpStream::connect(socks).await.unwrap();
        for byte in [VERSION, 1, METHOD_NO_AUTH] {
            client.write_all(&[byte]).await.unwrap();
            sleep(Duration::from_millis(2)).await;
        }
        let mut method_reply = [0u8; 2];
        client.read_exact(&mut method_reply).await.unwrap();
        assert_eq!(method_reply, [VERSION, METHOD_NO_AUTH]);
        for byte in ipv4_request(echo.port()) {
            client.write_all(&[byte]).await.unwrap();
            sleep(Duration::from_millis(2)).await;
        }
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], REPLY_SUCCEEDED);
        client.write_all(b"fragmented").await.unwrap();
        let mut payload = [0u8; 10];
        client.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"fragmented");
    }

    #[tokio::test]
    async fn rule_reject_gets_02_and_target_never_accepts() {
        let target = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let target_address = target.local_addr().unwrap();
        let socks = spawn_handler(config(&["MATCH,REJECT"], 1000)).await;
        let mut client = TcpStream::connect(socks).await.unwrap();
        greet(&mut client).await;
        client
            .write_all(&ipv4_request(target_address.port()))
            .await
            .unwrap();
        let reply = read_reply(&mut client, 10).await;
        assert_eq!(reply, [VERSION, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        let accepted = timeout(Duration::from_millis(150), target.accept()).await;
        assert!(accepted.is_err());
    }

    #[tokio::test]
    async fn refused_target_gets_05() {
        let reserved = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let closed_port = reserved.local_addr().unwrap().port();
        drop(reserved);
        let socks = spawn_handler(config(&["MATCH,DIRECT"], 1000)).await;
        let mut client = TcpStream::connect(socks).await.unwrap();
        greet(&mut client).await;
        client.write_all(&ipv4_request(closed_port)).await.unwrap();
        let reply = read_reply(&mut client, 10).await;
        assert_eq!(reply, [VERSION, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
    }

    #[tokio::test]
    async fn incomplete_handshake_times_out_without_hanging() {
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let shared = Shared::from_config(config(&["MATCH,DIRECT"], 120)).unwrap();
        let handler = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            serve_socks5(stream, shared, 1).await;
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(&[VERSION, 1]).await.unwrap();
        let started = Instant::now();
        timeout(Duration::from_secs(2), handler)
            .await
            .expect("handler must finish within timeout + 2s")
            .unwrap();
        assert!(started.elapsed() < Duration::from_millis(1200));
        assert_closed(&mut client).await;
    }
}
