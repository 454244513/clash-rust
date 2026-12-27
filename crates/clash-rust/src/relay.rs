use std::io;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const DRAIN_AFTER_ERROR: Duration = Duration::from_millis(75);

/// Relays both directions until both halves close, preserving write half-closes.
pub async fn relay_bidirectional(
    inbound: &mut TcpStream,
    outbound: &mut TcpStream,
) -> io::Result<(u64, u64)> {
    tokio::io::copy_bidirectional(inbound, outbound).await
}

/// Writes a terminal protocol error, half-closes, and briefly drains input.
///
/// Draining avoids a reset discarding the error response when the client
/// pipelined request bytes that the parser deliberately stopped reading.
pub(crate) async fn write_error_and_close(stream: &mut TcpStream, response: &[u8]) {
    if stream.write_all(response).await.is_err() {
        return;
    }
    if stream.shutdown().await.is_err() {
        return;
    }
    let _ = timeout(DRAIN_AFTER_ERROR, async {
        let mut sink = [0u8; 1024];
        loop {
            match stream.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
    .await;
}
