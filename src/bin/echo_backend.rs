//! Minimal mTLS HTTP/1.1 echo backend for integration testing.
//!
//! Responds to every request with a JSON body containing the request method,
//! path, SNI presented by the proxy (read from the client cert subject), and
//! the backend hostname.
//!
//! Usage:
//!   cargo run --bin echo-backend -- \
//!       --addr 127.0.0.1:9443 \
//!       --cert certs/backend.crt \
//!       --key  certs/backend.key \
//!       --ca   certs/ca.crt

use std::io::Cursor;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pemfile::{certs, private_key};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[derive(Parser)]
#[command(name = "echo-backend")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:9443")]
    addr: SocketAddr,
    #[arg(long, default_value = "certs/backend.crt")]
    cert: PathBuf,
    #[arg(long, default_value = "certs/backend.key")]
    key: PathBuf,
    #[arg(long, default_value = "certs/ca.crt")]
    ca: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();

    let args = Args::parse();

    let tls_cfg = build_server_config(&args.cert, &args.key, &args.ca)?;
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let listener = TcpListener::bind(args.addr).await?;
    eprintln!("[echo-backend] listening on {}", args.addr);

    loop {
        let (stream, peer) = listener.accept().await?;
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            match acceptor.accept(stream).await {
                Ok(mut tls) => {
                    eprintln!("[echo-backend] connection from {peer}");
                    // Read HTTP request (simplistic — just look for double CRLF)
                    let mut buf = vec![0u8; 4096];
                    let n = tls.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("").to_owned();
                    eprintln!("[echo-backend] {first_line}");

                    let body = format!(
                        "{{\"backend\":\"echo-backend\",\"peer\":\"{peer}\",\"request\":\"{first_line}\"}}\n"
                    );
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = tls.write_all(response.as_bytes()).await;
                    let _ = tls.shutdown().await;
                }
                Err(e) => eprintln!("[echo-backend] TLS error from {peer}: {e}"),
            }
        });
    }
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let pem = std::fs::read(path)?;
    certs(&mut Cursor::new(pem))
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("parse certs: {}", path.display()))
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let pem = std::fs::read(path)?;
    private_key(&mut Cursor::new(pem))?
        .ok_or_else(|| anyhow::anyhow!("no key in {}", path.display()))
}

fn build_server_config(cert: &Path, key: &Path, ca: &Path) -> Result<ServerConfig> {
    let mut store = RootCertStore::empty();
    for c in load_certs(ca)? {
        store.add(c)?;
    }
    let verifier = WebPkiClientVerifier::builder(Arc::new(store))
        .build()
        .context("client verifier")?;
    let sc = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(load_certs(cert)?, load_key(key)?)
        .context("server cert")?;
    Ok(sc)
}
