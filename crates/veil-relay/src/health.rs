//! Minimal HTTP-compatible health check endpoint.
//!
//! Responds `200 OK` to any connection without parsing the request —
//! deliberately minimal, since orchestration systems (Docker
//! `HEALTHCHECK`, Kubernetes liveness/readiness probes, load
//! balancers) only need "is this process alive and accepting
//! connections", not a real HTTP server. Pulling in a full HTTP
//! framework for this would be a heavier dependency than the problem
//! warrants.
//!
//! Runs on `listen_addr.port() + 2000` by convention, alongside the
//! main relay port (`+0`) and the mailbox pull listener (`+1000`).

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{info, warn};

const OK_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";

/// Runs forever, answering every connection on `listen_addr` with a
/// bare `200 OK`.
pub async fn serve(listen_addr: std::net::SocketAddr) -> std::io::Result<()> {
    let listener = TcpListener::bind(listen_addr).await?;
    info!(addr = %listen_addr, "health check endpoint ready");

    loop {
        let (stream, peer) = listener.accept().await?;
        tokio::spawn(async move {
            if let Err(e) = respond(stream).await {
                warn!(%peer, error = %e, "health check response failed");
            }
        });
    }
}

async fn respond(mut stream: tokio::net::TcpStream) -> std::io::Result<()> {
    // Best-effort drain of whatever the client sent, bounded by a
    // short timeout, so a well-behaved HTTP client doesn't see the
    // connection close before it finishes writing its request line.
    // We don't need the contents — every request gets the same reply.
    let mut buf = [0u8; 512];
    let _ = tokio::time::timeout(Duration::from_millis(200), stream.read(&mut buf)).await;

    stream.write_all(OK_RESPONSE).await
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use tokio::net::TcpStream;

    #[tokio::test]
    async fn responds_with_http_200_to_a_real_http_request() {
        let addr: std::net::SocketAddr = "127.0.0.1:27500".parse().unwrap();
        tokio::spawn(async move {
            let _ = serve(addr).await;
        });
        tokio::time::sleep(Duration::from_millis(150)).await;

        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();

        let mut response = Vec::new();
        let mut buf = [0u8; 256];
        let n = stream.read(&mut buf).await.unwrap();
        response.extend_from_slice(&buf[..n]);

        let response_text = String::from_utf8_lossy(&response);
        assert!(
            response_text.starts_with("HTTP/1.1 200 OK"),
            "got: {response_text:?}"
        );
    }

    #[tokio::test]
    async fn responds_even_if_the_client_sends_nothing() {
        let addr: std::net::SocketAddr = "127.0.0.1:27501".parse().unwrap();
        tokio::spawn(async move {
            let _ = serve(addr).await;
        });
        tokio::time::sleep(Duration::from_millis(150)).await;

        let mut stream = TcpStream::connect(addr).await.unwrap();
        // Deliberately don't write anything — the endpoint must still
        // respond after its drain timeout, not hang forever.
        let mut buf = [0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();

        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200 OK"));
    }
}
