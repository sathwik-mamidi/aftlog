use anyhow::{Context, Result};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::cli::HookAgent;

const HOOK_TIMEOUT: Duration = Duration::from_millis(150);
// SessionStart is the one event worth waiting for: the daemon holds its
// response until the baseline snapshot exists, which stops the agent's first
// command from racing baseline capture. Still hard-capped and exit-0 — a
// slow/hung daemon costs at most this long, once per session.
const SESSION_START_TIMEOUT: Duration = Duration::from_millis(2500);

pub fn run(agent: HookAgent, daemon_url: &str) -> Result<()> {
    let mut stdin = String::new();
    let _ = std::io::stdin().read_to_string(&mut stdin);

    let session_start = is_session_start(&stdin);
    let read_timeout = if session_start {
        SESSION_START_TIMEOUT
    } else {
        HOOK_TIMEOUT
    };
    let delivered =
        post_hook(daemon_url, agent.as_str(), stdin.as_bytes(), read_timeout).unwrap_or(false);
    // Losing SessionStart means the baseline races the agent's first command,
    // so it alone gets one retry. Once per session, still capped, still exit 0
    // — not the hot path (a duplicate is harmless: the daemon resumes the
    // existing session).
    if !delivered && session_start {
        std::thread::sleep(Duration::from_millis(100));
        let _ = post_hook(daemon_url, agent.as_str(), stdin.as_bytes(), read_timeout);
    }
    Ok(())
}

fn is_session_start(body: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|payload| crate::events::event_name(&payload))
        .map(|name| name == "SessionStart" || name == "session_start")
        .unwrap_or(false)
}

pub fn daemon_health(daemon_url: &str) -> bool {
    request(daemon_url, "GET", "/health", &[], HOOK_TIMEOUT).unwrap_or(false)
}

fn post_hook(daemon_url: &str, agent: &str, body: &[u8], read_timeout: Duration) -> Result<bool> {
    let path = format!("/hook/{agent}");
    request(daemon_url, "POST", &path, body, read_timeout)
}

fn request(
    daemon_url: &str,
    method: &str,
    path: &str,
    body: &[u8],
    read_timeout: Duration,
) -> Result<bool> {
    let target = parse_http_url(daemon_url).context("parse daemon URL")?;
    let addr = resolve_addr(&target.host, target.port).context("resolve daemon address")?;
    let mut stream = TcpStream::connect_timeout(&addr, HOOK_TIMEOUT).context("connect daemon")?;
    stream
        .set_read_timeout(Some(read_timeout))
        .context("set read timeout")?;
    stream
        .set_write_timeout(Some(HOOK_TIMEOUT))
        .context("set write timeout")?;

    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n",
        host = target.host,
        port = target.port,
        len = body.len()
    );
    stream
        .write_all(request.as_bytes())
        .context("write HTTP request headers")?;
    if !body.is_empty() {
        stream.write_all(body).context("write HTTP request body")?;
    }

    let mut response = [0_u8; 64];
    let read = stream.read(&mut response).unwrap_or(0);
    if read == 0 {
        return Ok(false);
    }
    Ok(response.starts_with(b"HTTP/1.1 2") || response.starts_with(b"HTTP/1.0 2"))
}

struct HttpTarget {
    host: String,
    port: u16,
}

fn parse_http_url(value: &str) -> Result<HttpTarget> {
    let without_scheme = value
        .strip_prefix("http://")
        .ok_or_else(|| anyhow::anyhow!("only http:// daemon URLs are supported"))?;
    let authority = without_scheme.split('/').next().unwrap_or(without_scheme);
    let (host, port) = if let Some((host, port)) = authority.rsplit_once(':') {
        (host.to_string(), port.parse::<u16>()?)
    } else {
        (authority.to_string(), 80)
    };
    Ok(HttpTarget { host, port })
}

fn resolve_addr(host: &str, port: u16) -> Result<SocketAddr> {
    (host, port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| anyhow::anyhow!("no address for {host}:{port}"))
}
