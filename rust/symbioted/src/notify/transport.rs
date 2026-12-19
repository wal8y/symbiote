use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::io::AsyncWriteExt;

use crate::integrations::{blocked_ip, resolve_target};

pub const USER_AGENT: &str = "symbiote-soc";

#[derive(Debug, Clone)]
pub struct Outcome {
    pub ok: bool,
    pub status: Option<u16>,
    pub error: Option<String>,
    pub retry: bool,
    pub body: Option<Value>,
}

impl Outcome {
    pub fn sent(status: Option<u16>) -> Self {
        Outcome { ok: true, status, error: None, retry: false, body: None }
    }

    pub fn failed(error: impl Into<String>, retry: bool) -> Self {
        Outcome { ok: false, status: None, error: Some(error.into()), retry, body: None }
    }
}

pub struct HttpCall<'a> {
    pub method: reqwest::Method,
    pub url: &'a str,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub allow_private: bool,
    pub name: &'a str,
    pub timeout: Duration,
}

pub async fn http(call: HttpCall<'_>) -> Outcome {
    let target = match url::Url::parse(call.url) {
        Ok(u) if matches!(u.scheme(), "http" | "https") => u,
        _ => return Outcome::failed("destination URL is not valid", false),
    };
    let pinned = match resolve_target(&target, call.allow_private).await {
        Ok(addr) => addr,
        Err(err) => return Outcome::failed(err, false),
    };
    let mut builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).timeout(call.timeout).connect_timeout(Duration::from_secs(4));
    if let (Some(addr), Some(host)) = (pinned, target.host_str()) {
        if host.parse::<IpAddr>().is_err() {
            builder = builder.resolve(host, addr);
        }
    }
    let client = match builder.build() {
        Ok(c) => c,
        Err(err) => return Outcome::failed(err.to_string(), false),
    };
    let mut request = client.request(call.method, target).header("user-agent", USER_AGENT);
    for (k, v) in &call.headers {
        request = request.header(k.as_str(), v.as_str());
    }
    match request.body(call.body).send().await {
        Ok(response) => {
            let status = response.status();
            let bytes = response.bytes().await.unwrap_or_default();
            let snippet: String = String::from_utf8_lossy(&bytes[..bytes.len().min(300)]).chars().filter(|c| !c.is_control()).collect();
            let body = if bytes.len() <= 4 * 1024 * 1024 { serde_json::from_slice::<Value>(&bytes).ok() } else { None };
            if status.is_success() {
                Outcome { ok: true, status: Some(status.as_u16()), error: None, retry: false, body }
            } else {
                let retry = status.is_server_error() || matches!(status.as_u16(), 408 | 429);
                let text = if status.is_redirection() {
                    format!("{} returned a redirect ({status}); redirects are not followed", call.name)
                } else if snippet.trim().is_empty() {
                    format!("{} returned {status}", call.name)
                } else {
                    format!("{} returned {status}: {}", call.name, snippet.trim())
                };
                Outcome { ok: false, status: Some(status.as_u16()), error: Some(text), retry, body }
            }
        }
        Err(err) => {
            let what = if err.is_timeout() { "timed out" } else if err.is_connect() { "connection failed" } else { "request failed" };
            Outcome::failed(format!("{} {what}", call.name), true)
        }
    }
}

pub async fn resolve_host(host: &str, port: u16, allow_private: bool) -> Result<SocketAddr, String> {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return Err("host required".into());
    }
    let addrs: Vec<SocketAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| format!("could not resolve {host}"))?
            .map_err(|_| format!("could not resolve {host}"))?
            .take(16)
            .collect(),
    };
    let first = addrs.first().copied().ok_or_else(|| format!("could not resolve {host}"))?;
    if !allow_private {
        if let Some(bad) = addrs.iter().find(|a| blocked_ip(a.ip())) {
            return Err(format!("blocked: {host} resolves to {} (private, loopback or reserved). Turn on \"Allow private network\" for on-prem receivers.", bad.ip()));
        }
    }
    Ok(first)
}

#[allow(deprecated)]
pub fn tls_connector() -> Result<tokio_rustls::TlsConnector, String> {
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let config = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| err.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

pub async fn udp(addr: SocketAddr, datagrams: &[Vec<u8>]) -> Outcome {
    let bind: SocketAddr = if addr.is_ipv4() { SocketAddr::from(([0, 0, 0, 0], 0)) } else { SocketAddr::from(([0u16; 8], 0)) };
    let socket = match tokio::net::UdpSocket::bind(bind).await {
        Ok(s) => s,
        Err(err) => return Outcome::failed(format!("udp socket: {err}"), true),
    };
    for gram in datagrams {
        if let Err(err) = socket.send_to(gram, addr).await {
            return Outcome::failed(format!("udp send to {addr}: {err}"), true);
        }
    }
    Outcome::sent(None)
}

pub async fn stream(addr: SocketAddr, tls_name: Option<&str>, payload: &[u8]) -> Outcome {
    let connect = tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(addr)).await;
    let tcp = match connect {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => return Outcome::failed(format!("connect {addr}: {err}"), true),
        Err(_) => return Outcome::failed(format!("connect {addr}: timed out"), true),
    };
    let result = match tls_name {
        None => write_all(tcp, payload).await,
        Some(name) => {
            let server = match tokio_rustls::rustls::pki_types::ServerName::try_from(name.to_string()) {
                Ok(n) => n,
                Err(_) => return Outcome::failed(format!("{name} is not a valid TLS server name"), false),
            };
            let connector = match tls_connector() {
                Ok(c) => c,
                Err(err) => return Outcome::failed(err, false),
            };
            match tokio::time::timeout(Duration::from_secs(8), connector.connect(server, tcp)).await {
                Ok(Ok(tls)) => write_all(tls, payload).await,
                Ok(Err(err)) => Err(format!("TLS handshake with {addr}: {err}")),
                Err(_) => Err(format!("TLS handshake with {addr}: timed out")),
            }
        }
    };
    match result {
        Ok(()) => Outcome::sent(None),
        Err(err) => Outcome::failed(err, true),
    }
}

async fn write_all<S: tokio::io::AsyncWrite + Unpin>(mut s: S, payload: &[u8]) -> Result<(), String> {
    let work = async {
        s.write_all(payload).await?;
        s.flush().await?;
        let _ = s.shutdown().await;
        Ok::<(), std::io::Error>(())
    };
    match tokio::time::timeout(Duration::from_secs(10), work).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(format!("write failed: {err}")),
        Err(_) => Err("write timed out".into()),
    }
}
