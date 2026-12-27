mod support;

use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use clash_rust::{run_with_shutdown, RuntimeError};
use support::{
    bind_and_hold, config_with_ports, free_port, free_ports, http_connect, simple_config_yaml,
    temp_dir, wait_http_ready, write_config, EchoServer,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::time::{timeout, Instant};

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_clash-rust")
}

#[tokio::test]
async fn shutdown_signal_exits_within_two_seconds_and_releases_both_ports() {
    let (socks_port, http_port) = free_ports();
    let config = config_with_ports(socks_port, http_port);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let runtime = tokio::spawn(run_with_shutdown(config, async move {
        let _ = shutdown_rx.await;
    }));
    wait_http_ready(http_port).await;

    let started = Instant::now();
    shutdown_tx.send(()).expect("signal runtime");
    let result = timeout(Duration::from_secs(2), runtime)
        .await
        .expect("runtime must exit within two seconds")
        .expect("runtime task must not panic");
    assert!(result.is_ok(), "graceful shutdown must succeed: {result:?}");
    assert!(started.elapsed() < Duration::from_secs(2));

    let socks_guard = bind_and_hold(socks_port).await;
    let http_guard = bind_and_hold(http_port).await;
    drop(socks_guard);
    drop(http_guard);
}

#[tokio::test]
async fn bind_failure_on_http_releases_socks_and_never_accepts() {
    let (socks_port, http_port) = free_ports();
    let occupied = bind_and_hold(http_port).await;
    let config = config_with_ports(socks_port, http_port);
    let (_shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let result = timeout(
        Duration::from_secs(3),
        run_with_shutdown(config, async move {
            let _ = shutdown_rx.await;
        }),
    )
    .await
    .expect("bind failure must return promptly");
    match result {
        Err(RuntimeError::Bind { protocol, .. }) => assert_eq!(protocol, "http-connect"),
        other => panic!("expected http-connect bind error, got {other:?}"),
    }

    let socks_guard = bind_and_hold(socks_port).await;
    drop(occupied);
    let http_guard = bind_and_hold(http_port).await;
    drop(socks_guard);
    drop(http_guard);
}

#[tokio::test]
async fn bind_failure_on_socks_never_binds_http() {
    let (socks_port, http_port) = free_ports();
    let occupied = bind_and_hold(socks_port).await;
    let config = config_with_ports(socks_port, http_port);
    let (_shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let result = timeout(
        Duration::from_secs(3),
        run_with_shutdown(config, async move {
            let _ = shutdown_rx.await;
        }),
    )
    .await
    .expect("bind failure must return promptly");
    match result {
        Err(RuntimeError::Bind { protocol, .. }) => assert_eq!(protocol, "socks5"),
        other => panic!("expected socks5 bind error, got {other:?}"),
    }

    let http_guard = bind_and_hold(http_port).await;
    drop(occupied);
    drop(http_guard);
}

#[tokio::test]
async fn max_connections_blocks_the_fifth_handshake_until_a_slot_is_released() {
    let (socks_port, http_port) = free_ports();
    let mut config = config_with_ports(socks_port, http_port);
    config.max_connections = 4;
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let runtime = tokio::spawn(run_with_shutdown(config, async move {
        let _ = shutdown_rx.await;
    }));
    wait_http_ready(http_port).await;
    let echo = EchoServer::start().await;
    let authority = echo.addr.to_string();

    let mut tunnels = Vec::new();
    for _ in 0..4 {
        let mut tunnel = http_connect(http_port, &authority)
            .await
            .expect("CONNECT tunnel");
        tunnel.write_all(b"x").await.expect("write through tunnel");
        let mut echoed = [0_u8; 1];
        timeout(Duration::from_secs(5), tunnel.read_exact(&mut echoed))
            .await
            .expect("echo read timeout")
            .expect("echo read");
        assert_eq!(&echoed, b"x");
        tunnels.push(tunnel);
    }

    let mut fifth = TcpStream::connect(("127.0.0.1", socks_port))
        .await
        .expect("connect fifth SOCKS client");
    fifth
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("send SOCKS greeting");
    let mut method_reply = [0_u8; 2];
    assert!(
        timeout(
            Duration::from_millis(400),
            fifth.read_exact(&mut method_reply)
        )
        .await
        .is_err(),
        "fifth handshake must wait while four tunnels hold every permit"
    );

    drop(tunnels.remove(0));
    timeout(Duration::from_secs(3), fifth.read_exact(&mut method_reply))
        .await
        .expect("fifth handshake must proceed after a tunnel closes")
        .expect("read method reply");
    assert_eq!(method_reply, [0x05, 0x00]);

    drop(fifth);
    tunnels.clear();
    drop(echo);
    shutdown_tx.send(()).expect("signal runtime");
    let outcome = timeout(Duration::from_secs(5), runtime)
        .await
        .expect("runtime shutdown timeout")
        .expect("runtime task");
    assert!(
        outcome.is_ok(),
        "runtime shutdown must succeed: {outcome:?}"
    );
}

#[test]
fn run_emits_two_ready_logs_with_protocols_and_actual_addresses() {
    let (socks_port, http_port) = free_ports();
    let dir = temp_dir();
    let path = write_config(
        dir.path(),
        "ready.yaml",
        &simple_config_yaml(socks_port, http_port, 1024, &["MATCH,DIRECT"]),
    );
    let mut child = Command::new(binary())
        .args(["run", "-f"])
        .arg(&path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn clash-rust run");
    let stderr = child.stderr.take().expect("capture stderr");
    let (line_tx, line_rx) = mpsc::channel::<String>();
    let reader = std::thread::spawn(move || {
        use std::io::BufRead;
        for line in std::io::BufReader::new(stderr).lines() {
            let Ok(line) = line else {
                break;
            };
            if line_tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut guard = ChildGuard(Some(child));
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut lines = Vec::<String>::new();
    loop {
        let ready = lines
            .iter()
            .filter(|line| line.contains("listener ready"))
            .count();
        if ready == 2 {
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "runtime did not emit two ready logs; got {lines:?}"
        );
        match line_rx.recv_timeout(remaining) {
            Ok(line) => lines.push(line),
            Err(error) => panic!("ready log wait failed: {error}; got {lines:?}"),
        }
    }
    guard.kill_and_wait();
    let _ = reader.join();

    let socks_address = format!("127.0.0.1:{socks_port}");
    let http_address = format!("127.0.0.1:{http_port}");
    assert!(
        lines.iter().any(|line| {
            line.contains("listener ready")
                && line.contains("socks5")
                && line.contains(&socks_address)
        }),
        "missing SOCKS ready log with actual address in {lines:?}"
    );
    assert!(
        lines.iter().any(|line| {
            line.contains("listener ready")
                && line.contains("http-connect")
                && line.contains(&http_address)
        }),
        "missing HTTP ready log with actual address in {lines:?}"
    );
}

#[test]
fn run_exits_one_when_one_port_is_occupied_and_releases_the_other() {
    let (socks_port, http_port) = free_ports();
    let occupied = std::net::TcpListener::bind(("127.0.0.1", http_port)).expect("occupy HTTP port");
    let dir = temp_dir();
    let path = write_config(
        dir.path(),
        "conflict.yaml",
        &simple_config_yaml(socks_port, http_port, 1024, &["MATCH,DIRECT"]),
    );
    let output = Command::new(binary())
        .args(["run", "-f"])
        .arg(&path)
        .output()
        .expect("run clash-rust with occupied port");
    assert_eq!(
        output.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("failed to bind http-connect"),
        "stderr: {stderr}"
    );

    let socks_guard = std::net::TcpListener::bind(("127.0.0.1", socks_port))
        .expect("socks port must have been released");
    drop(occupied);
    drop(socks_guard);
}

#[test]
fn run_with_invalid_config_exits_two_without_binding_ports() {
    let port = free_port();
    let dir = temp_dir();
    let path = write_config(
        dir.path(),
        "invalid.yaml",
        &simple_config_yaml(port, port, 1024, &["MATCH,DIRECT"]),
    );
    let output = Command::new(binary())
        .args(["run", "-f"])
        .arg(&path)
        .output()
        .expect("run clash-rust with invalid config");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.starts_with("error: "), "stderr: {stderr}");
    let guard = std::net::TcpListener::bind(("127.0.0.1", port))
        .expect("invalid config must not bind the configured port");
    drop(guard);
}
