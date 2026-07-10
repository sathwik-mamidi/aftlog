use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub fn aftlog_home() -> PathBuf {
    if let Ok(value) = env::var("AFTLOG_HOME") {
        return PathBuf::from(value);
    }

    user_home().join(".aftlog")
}

pub fn user_home() -> PathBuf {
    env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn sessions_dir() -> PathBuf {
    aftlog_home().join("sessions")
}

pub fn config_backups_dir() -> PathBuf {
    aftlog_home().join("config-backups")
}

pub fn last_session_path() -> PathBuf {
    aftlog_home().join("last-session")
}

pub fn unrouted_events_path() -> PathBuf {
    aftlog_home().join("unrouted-events.jsonl")
}

pub fn feed_log_path() -> PathBuf {
    aftlog_home().join("feed.log")
}

pub fn append_text_line(path: &Path, line: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("open {} for append", path.display()))?;
    let mut data = line.as_bytes().to_vec();
    data.push(b'\n');
    file.write_all(&data).context("write feed line")
}

pub fn ensure_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path).with_context(|| format!("create {}", path.display()))
}

pub fn session_dir(session_id: &str) -> PathBuf {
    sessions_dir().join(sanitize_id(session_id))
}

pub fn write_last_session(session_id: &str) -> Result<()> {
    ensure_dir(&aftlog_home())?;
    fs::write(last_session_path(), session_id).context("write last-session pointer")
}

pub fn read_last_session() -> Result<Option<String>> {
    let path = last_session_path();
    if !path.exists() {
        return Ok(None);
    }
    let value = fs::read_to_string(&path).context("read last-session pointer")?;
    let trimmed = value.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_string()))
    }
}

pub fn append_jsonl<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("open {} for append", path.display()))?;
    // One write syscall per line: concurrent appenders (watcher thread + daemon)
    // must not interleave partial lines.
    let mut line = serde_json::to_vec(value).context("serialize JSONL record")?;
    line.push(b'\n');
    file.write_all(&line).context("write JSONL record")?;
    Ok(())
}

pub fn write_json_pretty<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    let data = serde_json::to_vec_pretty(value).context("serialize JSON")?;
    fs::write(path, data).with_context(|| format!("write {}", path.display()))
}

pub fn now() -> DateTime<Utc> {
    Utc::now()
}

pub fn timestamp_for_path(ts: DateTime<Utc>) -> String {
    ts.format("%Y%m%dT%H%M%SZ").to_string()
}

pub fn sanitize_id(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "session".to_string()
    } else {
        out
    }
}

pub fn display_path(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}
