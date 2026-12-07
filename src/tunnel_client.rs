//! Cross-platform Reverse Tunnel client & shared framing primitives.
//!
//! Runs on both Unix and Windows so Windows users can run the tunnel client
//! (`rust-web-gw.exe client --server <host:port> --token <token>`).

use openssl::{
    hash::MessageDigest,
    ssl::{SslConnector, SslMethod, SslVerifyMode},
};
use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    net::TcpStream,
    sync::mpsc,
};
use tokio_openssl::SslStream;

pub const MAX_CTRL_LINE_BYTES: usize = 4096;

pub enum TunnelStream {
    Plain(TcpStream),
    Tls(Box<SslStream<TcpStream>>),
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            TunnelStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            TunnelStream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            TunnelStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            TunnelStream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            TunnelStream::Plain(s) => Pin::new(s).poll_flush(cx),
            TunnelStream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            TunnelStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            TunnelStream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Read a single `\n`-terminated line up to `max_bytes`, preventing unbounded memory growth.
pub async fn read_line_limited<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    let mut out = Vec::new();
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return if out.is_empty() {
                Ok(None)
            } else {
                Ok(Some(String::from_utf8_lossy(&out).into_owned()))
            };
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len() + take > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "control line exceeds maximum length",
                ));
            }
            out.extend_from_slice(&buf[..take]);
            reader.consume(take);
            return Ok(Some(String::from_utf8_lossy(&out).into_owned()));
        }
        let len = buf.len();
        if out.len() + len > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "control line exceeds maximum length",
            ));
        }
        out.extend_from_slice(buf);
        reader.consume(len);
    }
}

#[derive(Clone, Default)]
struct ClientTls {
    enabled: bool,
    insecure: bool,
    ca_path: String,
    fingerprint: String,
}

fn normalize_fingerprint(s: &str) -> String {
    s.trim()
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn extract_host(server: &str) -> &str {
    if server.starts_with('[') {
        server.split(']').next().map(|s| &s[1..]).unwrap_or(server)
    } else {
        server.rsplit_once(':').map(|(h, _)| h).unwrap_or(server)
    }
}

async fn connect_tunnel(
    server: &str,
    tls: &ClientTls,
    timeout_secs: u64,
) -> anyhow::Result<TunnelStream> {
    let tcp = tokio::time::timeout(Duration::from_secs(timeout_secs), TcpStream::connect(server))
        .await??;
    let _ = tcp.set_nodelay(true);
    if !tls.enabled {
        return Ok(TunnelStream::Plain(tcp));
    }

    let mut builder = SslConnector::builder(SslMethod::tls_client())?;
    if !tls.fingerprint.is_empty() || tls.insecure {
        builder.set_verify(SslVerifyMode::NONE);
    } else if !tls.ca_path.is_empty() {
        builder.set_ca_file(&tls.ca_path)?;
    }
    let connector = builder.build();
    let host = extract_host(server);
    let mut cfg = connector.configure()?;
    if !tls.fingerprint.is_empty() || tls.insecure {
        cfg.set_verify_hostname(false);
    }
    let ssl = cfg.into_ssl(host)?;
    let mut ssl_stream = SslStream::new(ssl, tcp)?;
    tokio::time::timeout(
        Duration::from_secs(timeout_secs),
        Pin::new(&mut ssl_stream).connect(),
    )
    .await??;

    if !tls.fingerprint.is_empty() {
        let cert = ssl_stream
            .ssl()
            .peer_certificate()
            .ok_or_else(|| anyhow::anyhow!("server did not present a TLS certificate"))?;
        let actual = hex::encode(cert.digest(MessageDigest::sha256())?);
        let expected = &tls.fingerprint;
        if actual.len() != expected.len()
            || !bool::from(actual.as_bytes().ct_eq(expected.as_bytes()))
        {
            anyhow::bail!(
                "TLS certificate fingerprint mismatch: got {actual}, expected {expected}"
            );
        }
    }

    Ok(TunnelStream::Tls(Box::new(ssl_stream)))
}

pub fn print_client_usage() {
    println!("Usage: rust-web-gw client --server <HOST:PORT> --token <TOKEN> [TLS OPTIONS]");
    println!("Options:");
    println!("  -s, --server <HOST:PORT>        Gateway tunnel server address (e.g. 1.2.3.4:28083)");
    println!("  -t, --token <TOKEN>             Node authentication token from the admin UI");
    println!("  --tls                           Enable TLS encryption for the tunnel connection");
    println!("  --ca <CA_PEM_PATH>              Custom CA certificate to verify the server (implies --tls)");
    println!("  --tls-fingerprint <SHA256_HEX>  Pin server certificate SHA-256 fingerprint (implies --tls)");
    println!("  --tls-insecure                  Skip server certificate verification (implies --tls)");
}

pub fn run_client_cli(args: Vec<String>) -> anyhow::Result<()> {
    let mut server = std::env::var("GW_TUNNEL_SERVER").unwrap_or_default();
    let mut token = std::env::var("GW_TUNNEL_TOKEN").unwrap_or_default();
    let mut tls = ClientTls::default();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-s" | "--server" => {
                if i + 1 < args.len() {
                    server = args[i + 1].clone();
                    i += 1;
                }
            }
            "-t" | "--token" => {
                if i + 1 < args.len() {
                    token = args[i + 1].clone();
                    i += 1;
                }
            }
            "--tls" => {
                tls.enabled = true;
            }
            "--tls-insecure" => {
                tls.enabled = true;
                tls.insecure = true;
            }
            "--ca" => {
                if i + 1 < args.len() {
                    tls.enabled = true;
                    tls.ca_path = args[i + 1].clone();
                    i += 1;
                }
            }
            "--tls-fingerprint" => {
                if i + 1 < args.len() {
                    tls.enabled = true;
                    tls.fingerprint = normalize_fingerprint(&args[i + 1]);
                    i += 1;
                }
            }
            "-h" | "--help" => {
                print_client_usage();
                return Ok(());
            }
            _ => {}
        }
        i += 1;
    }

    if server.trim().is_empty() || token.trim().is_empty() {
        eprintln!("Error: --server <HOST:PORT> and --token <TOKEN> are required.");
        eprintln!("Run `rust-web-gw client --help` for usage.");
        std::process::exit(1);
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(client_supervisor_loop(
        server.trim().to_string(),
        token.trim().to_string(),
        tls,
    ))
}

async fn client_supervisor_loop(
    server: String,
    token: String,
    tls: ClientTls,
) -> anyhow::Result<()> {
    let mode = if tls.enabled { "tls" } else { "tcp" };
    if tls.insecure && tls.fingerprint.is_empty() {
        tracing::warn!(
            "tunnel TLS certificate verification is disabled (--tls-insecure); prefer --tls-fingerprint or --ca"
        );
    }
    tracing::info!("starting rust-web-gw tunnel client -> {mode}://{server}");
    loop {
        match run_client_session(&server, &token, &tls).await {
            Ok(()) => {
                tracing::warn!("tunnel control connection closed, reconnecting in 3s...");
            }
            Err(e) => {
                tracing::error!("tunnel connection error: {e}, reconnecting in 3s...");
            }
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

async fn run_client_session(server: &str, token: &str, tls: &ClientTls) -> anyhow::Result<()> {
    let stream = connect_tunnel(server, tls, 10).await?;
    let mut reader = BufReader::new(stream);
    reader
        .get_mut()
        .write_all(format!("CTRL {token}\n").as_bytes())
        .await?;

    let resp = tokio::time::timeout(
        Duration::from_secs(10),
        read_line_limited(&mut reader, MAX_CTRL_LINE_BYTES),
    )
    .await??
    .unwrap_or_default();
    let resp = resp.trim();
    if let Some(err) = resp.strip_prefix("ERR ") {
        anyhow::bail!("server rejected token: {err}");
    }
    let node_name = resp.strip_prefix("OK ").unwrap_or("node");
    tracing::info!("connected and authenticated as tunnel node '{node_name}'");

    let (read_half, mut write_half) = tokio::io::split(reader.into_inner());
    let (pong_tx, mut pong_rx) = mpsc::unbounded_channel::<&'static [u8]>();
    let writer = tokio::spawn(async move {
        while let Some(msg) = pong_rx.recv().await {
            if write_half.write_all(msg).await.is_err() {
                break;
            }
        }
    });

    let mut lines = BufReader::new(read_half);
    while let Some(line) = tokio::time::timeout(
        Duration::from_secs(45),
        read_line_limited(&mut lines, MAX_CTRL_LINE_BYTES),
    )
    .await??
    {
        let parts: Vec<&str> = line.trim().split_whitespace().collect();
        match parts.as_slice() {
            ["PING"] => {
                let _ = pong_tx.send(b"PONG\n");
            }
            ["OPEN", req_id, target_host, target_port] => {
                let Ok(port) = target_port.parse::<u16>() else {
                    continue;
                };
                let server_c = server.to_string();
                let token_c = token.to_string();
                let tls_c = tls.clone();
                let req_id_c = (*req_id).to_string();
                let host_c = (*target_host).to_string();
                tokio::spawn(async move {
                    handle_client_open(&server_c, &token_c, &tls_c, &req_id_c, &host_c, port).await;
                });
            }
            _ => {}
        }
    }
    writer.abort();
    Ok(())
}

async fn handle_client_open(
    server: &str,
    token: &str,
    tls: &ClientTls,
    req_id: &str,
    target_host: &str,
    target_port: u16,
) {
    let target_addr = format!("{target_host}:{target_port}");
    match tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(&target_addr)).await {
        Ok(Ok(mut local_stream)) => {
            let _ = local_stream.set_nodelay(true);
            if let Ok(mut data_stream) = connect_tunnel(server, tls, 8).await {
                let hdr = format!("DATA {token} {req_id}\n");
                if data_stream.write_all(hdr.as_bytes()).await.is_ok() {
                    let _ = tokio::io::copy_bidirectional(&mut local_stream, &mut data_stream).await;
                }
            }
        }
        Ok(Err(e)) => {
            send_client_fail(server, token, tls, req_id, &e.to_string()).await;
        }
        Err(_) => {
            send_client_fail(server, token, tls, req_id, "connect timeout").await;
        }
    }
}

async fn send_client_fail(
    server: &str,
    token: &str,
    tls: &ClientTls,
    req_id: &str,
    reason: &str,
) {
    if let Ok(mut s) = connect_tunnel(server, tls, 5).await {
        let msg = format!("FAIL {token} {req_id} {}\n", reason.replace('\n', " "));
        let _ = s.write_all(msg.as_bytes()).await;
    }
}
