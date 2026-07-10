use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};
use uuid::Uuid;

use crate::events::{self, Confidence, EventType, NormalizedEvent, SourceAgent, SourceType};
use crate::{git, hook_client, report, snapshot, storage};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionMetadata {
    pub session_id: String,
    pub provider_session_id: Option<String>,
    pub source_agent: SourceAgent,
    pub cwd: String,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub transcript_path: Option<String>,
    pub git: git::GitInfo,
    pub allow_dirty: bool,
    pub warnings: Vec<String>,
}

impl SessionMetadata {
    pub fn new(
        session_id: String,
        provider_session_id: Option<String>,
        source_agent: SourceAgent,
        cwd: PathBuf,
        transcript_path: Option<String>,
        git: git::GitInfo,
        allow_dirty: bool,
    ) -> Self {
        let mut warnings = Vec::new();
        if git.inside_repo && git.dirty {
            warnings.push(
                "working tree was dirty at session start; pre-existing changes are separated but revert confidence is lower"
                    .to_string(),
            );
        }
        if !git.inside_repo {
            warnings.push(
                "not a git repository; aftlog will produce a summary and best-effort restore bundle"
                    .to_string(),
            );
        }

        Self {
            session_id,
            provider_session_id,
            source_agent,
            cwd: cwd.to_string_lossy().into_owned(),
            started_at: storage::now(),
            ended_at: None,
            transcript_path,
            git,
            allow_dirty,
            warnings,
        }
    }

    pub fn cwd_path(&self) -> PathBuf {
        PathBuf::from(&self.cwd)
    }
}

/// A cwd this broad is never a real agent workspace. GUI-launched helper
/// processes report `/` as their cwd; watching or snapshotting it attributes
/// the whole machine's background churn to one session (and once shadow-copied
/// 9.7 GB of `/` before the daemon was restarted). Returns why the cwd is
/// refused, or None if it looks like a project directory.
pub fn overly_broad_cwd(cwd: &Path) -> Option<String> {
    let canonical = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
    if canonical == Path::new("/") {
        return Some("the filesystem root".to_string());
    }

    let home = storage::user_home();
    let home = home.canonicalize().unwrap_or(home);
    if canonical == home {
        return Some("the home directory itself".to_string());
    }
    if home.starts_with(&canonical) {
        return Some(format!(
            "an ancestor of the home directory ({})",
            canonical.display()
        ));
    }

    let temp_roots = ["/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp"];
    let env_temp = std::env::temp_dir();
    let env_temp = env_temp.canonicalize().unwrap_or(env_temp);
    if canonical == env_temp || temp_roots.iter().any(|root| canonical == Path::new(*root)) {
        return Some(format!("a shared temp directory ({})", canonical.display()));
    }

    // Depth of both spellings: macOS symlinks top-level dirs into /private
    // (/etc -> /private/etc), which would otherwise pass a canonical-only rule.
    let normal_depth = |path: &Path| {
        path.components()
            .filter(|component| matches!(component, std::path::Component::Normal(_)))
            .count()
    };
    if normal_depth(&canonical).min(normal_depth(cwd)) < 2 {
        return Some(format!(
            "a top-level system directory ({})",
            canonical.display()
        ));
    }

    None
}

pub async fn record(command: Vec<String>, allow_dirty: bool) -> Result<()> {
    if command.is_empty() {
        return Err(anyhow!("missing command after `aftlog record --`"));
    }

    let cwd = std::env::current_dir().context("read current directory")?;
    if let Some(reason) = overly_broad_cwd(&cwd) {
        return Err(anyhow!(
            "refusing to record from {}: it is {reason}; run `aftlog record` from a project directory",
            cwd.display()
        ));
    }
    let mut git_info = git::require_clean_if_git(&cwd, allow_dirty)?;
    if git_info.inside_repo {
        git_info.baseline = git::create_baseline(&cwd);
    }
    let session_id = format!(
        "wrapper-{}-{}",
        storage::timestamp_for_path(storage::now()),
        Uuid::new_v4()
    );
    let session_dir = storage::session_dir(&session_id);
    storage::ensure_dir(&session_dir)?;

    let mut metadata = SessionMetadata::new(
        session_id.clone(),
        None,
        SourceAgent::Wrapper,
        cwd.clone(),
        None,
        git_info,
        allow_dirty,
    );
    write_metadata(&session_dir, &metadata)?;
    storage::write_last_session(&session_id)?;
    git::write_pre_diff(&session_dir, &cwd)?;

    let shadow_dir = session_dir.join("shadow");
    let before = snapshot::take_snapshot(
        &cwd,
        &snapshot::SnapshotOptions {
            shadow_dir: Some(shadow_dir),
            ..Default::default()
        },
    )?;
    storage::write_json_pretty(&session_dir.join("baseline.snapshot.json"), &before)?;
    if before.truncated {
        metadata.warnings.push(
            "baseline snapshot hit a walk cap; the diff and restore coverage are incomplete"
                .to_string(),
        );
        write_metadata(&session_dir, &metadata)?;
        eprintln!("aftlog warning: baseline snapshot hit a walk cap; diff and restore coverage are incomplete");
    }
    append_normalized(
        &session_dir,
        &NormalizedEvent {
            event_id: Uuid::new_v4().to_string(),
            session_id: session_id.clone(),
            timestamp: metadata.started_at,
            source_agent: SourceAgent::Wrapper,
            source_type: SourceType::Wrapper,
            cwd: Some(metadata.cwd.clone()),
            process_id: None,
            parent_process_id: None,
            event_type: EventType::SessionStart,
            confidence: Confidence::High,
            payload: json!({ "command": command }),
            redactions: Vec::new(),
            raw_event_ref: None,
        },
    )?;

    println!("aftlog recording session {session_id}");
    let started = std::time::Instant::now();
    let mut child = ProcessCommand::new(&command[0])
        .args(&command[1..])
        .current_dir(&cwd)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("spawn {}", command[0]))?;

    let status = child.wait().context("wait for recorded process")?;
    let duration_ms = started.elapsed().as_millis();
    append_normalized(
        &session_dir,
        &NormalizedEvent {
            event_id: Uuid::new_v4().to_string(),
            session_id: session_id.clone(),
            timestamp: storage::now(),
            source_agent: SourceAgent::Wrapper,
            source_type: SourceType::Wrapper,
            cwd: Some(metadata.cwd.clone()),
            process_id: Some(child.id()),
            parent_process_id: None,
            event_type: EventType::CommandEnd,
            confidence: Confidence::High,
            payload: json!({
                "command": command,
                "exit_code": status.code(),
                "duration_ms": duration_ms,
            }),
            redactions: Vec::new(),
            raw_event_ref: None,
        },
    )?;

    let mut ended_metadata = metadata;
    ended_metadata.ended_at = Some(storage::now());
    write_metadata(&session_dir, &ended_metadata)?;

    let after = snapshot::take_snapshot(&cwd, &snapshot::SnapshotOptions::default())?;
    let session_report = report::finalize_session(&session_dir, &ended_metadata, &before, &after)?;
    // Wrapper sessions cannot resume, so the unchanged-file shadows are dead
    // weight the moment the report exists; reclaim them immediately.
    match crate::gc::prune_session_shadow(&session_dir, &crate::gc::keep_set(&session_report)) {
        Ok(stats) if stats.files_removed > 0 => println!(
            "aftlog: pruned {} unneeded shadow copies ({} reclaimed)",
            stats.files_removed,
            crate::gc::format_bytes(stats.bytes_removed)
        ),
        Err(error) => eprintln!("aftlog: shadow prune failed: {error:#}"),
        _ => {}
    }
    let summary = fs::read_to_string(session_dir.join("summary.md")).unwrap_or_default();
    println!("──────────────────────────────────────────────");
    print!("{summary}");
    println!("──────────────────────────────────────────────");
    println!(
        "aftlog report: {}",
        session_dir.join("summary.md").to_string_lossy()
    );

    if !status.success() {
        std::process::exit(status.code().unwrap_or(1));
    }
    Ok(())
}

pub async fn status() -> Result<()> {
    let health = hook_client::daemon_health("http://127.0.0.1:8787");
    println!(
        "daemon: {}",
        if health { "reachable" } else { "not reachable" }
    );

    for agent in ["claude", "codex"] {
        let installed = crate::install::is_installed(agent)?;
        println!(
            "{agent} hooks: {}",
            if installed {
                "installed"
            } else {
                "not installed"
            }
        );
    }

    if let Some(last) = storage::read_last_session()? {
        println!("last session: {last}");
        println!(
            "last report: {}",
            storage::session_dir(&last).join("report.html").display()
        );
    } else {
        println!("last session: none");
    }
    Ok(())
}

pub async fn doctor() -> Result<()> {
    println!("aftlog doctor");
    check("aftlog home writable", ensure_home_writable());
    check(
        "daemon reachable at http://127.0.0.1:8787",
        Ok(hook_client::daemon_health("http://127.0.0.1:8787")),
    );
    check("git executable available", command_available("git"));
    check("claude executable detected", command_available("claude"));
    check("codex executable detected", command_available("codex"));
    check(
        "claude hooks installed",
        crate::install::is_installed("claude"),
    );
    check(
        "codex hooks installed",
        crate::install::is_installed("codex"),
    );

    let cwd = std::env::current_dir().context("read current directory")?;
    let git_info = git::inspect(&cwd);
    if git_info.inside_repo {
        println!(
            "[{}] current repo clean",
            if git_info.dirty { "warn" } else { "ok" }
        );
    } else {
        println!("[info] current folder is not a git repo");
    }
    Ok(())
}

pub fn tail(session: Option<String>, risk: bool, commands: bool) -> Result<()> {
    let path = storage::feed_log_path();
    let matches = |line: &str| -> bool {
        if let Some(session) = &session {
            // Alias form ("[S2 ") or any substring of the full session id.
            if !line.contains(&format!("[{session} ")) && !line.contains(session.as_str()) {
                return false;
            }
        }
        if risk && !line.contains("[!") {
            return false;
        }
        if commands && !line.contains("] bash:") {
            return false;
        }
        true
    };

    let mut offset: u64 = 0;
    if path.exists() {
        let content = fs::read_to_string(&path).context("read feed log")?;
        let backlog = content
            .lines()
            .filter(|line| matches(line))
            .collect::<Vec<_>>();
        for line in backlog
            .iter()
            .rev()
            .take(20)
            .collect::<Vec<_>>()
            .iter()
            .rev()
        {
            println!("{line}");
        }
        offset = content.len() as u64;
    } else {
        println!(
            "no feed yet at {}; start the daemon and record a session",
            path.display()
        );
    }
    println!("--- following {} (Ctrl+C to stop) ---", path.display());

    use std::io::{Read as IoRead, Seek, SeekFrom, Write as IoWrite};
    let mut partial = String::new();
    loop {
        std::thread::sleep(std::time::Duration::from_millis(500));
        let len = fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
        if len < offset {
            offset = 0;
            partial.clear();
        }
        if len > offset {
            let mut file = fs::File::open(&path).context("open feed log")?;
            file.seek(SeekFrom::Start(offset))
                .context("seek feed log")?;
            let mut fresh = String::new();
            file.read_to_string(&mut fresh).context("read feed log")?;
            offset = len;
            partial.push_str(&fresh);
            // Only emit complete lines; keep any trailing partial for later.
            while let Some(newline_at) = partial.find('\n') {
                let line: String = partial.drain(..=newline_at).collect();
                let line = line.trim_end_matches('\n');
                if matches(line) {
                    println!("{line}");
                }
            }
            let _ = std::io::stdout().flush();
        }
    }
}

pub fn scan_sessions() -> Result<()> {
    println!("scan-sessions is a v0 placeholder; hook and wrapper capture are implemented first.");
    Ok(())
}

pub fn write_metadata(session_dir: &Path, metadata: &SessionMetadata) -> Result<()> {
    storage::write_json_pretty(&session_dir.join("metadata.json"), metadata)
}

pub fn read_metadata(session_dir: &Path) -> Result<SessionMetadata> {
    let data = fs::read(session_dir.join("metadata.json")).context("read metadata.json")?;
    serde_json::from_slice(&data).context("parse metadata.json")
}

pub fn append_normalized(session_dir: &Path, event: &NormalizedEvent) -> Result<()> {
    storage::append_jsonl(&session_dir.join("events.jsonl"), event)
}

pub fn provider_session_to_aftlog_id(
    agent: &SourceAgent,
    provider_session_id: Option<&str>,
) -> String {
    if let Some(provider_session_id) = provider_session_id {
        format!(
            "{}-{}",
            agent.as_str(),
            storage::sanitize_id(provider_session_id)
        )
    } else {
        format!(
            "{}-{}-{}",
            agent.as_str(),
            storage::timestamp_for_path(storage::now()),
            Uuid::new_v4()
        )
    }
}

pub fn session_dir_from_target(target: Option<&str>) -> Result<(String, PathBuf)> {
    let id = match target {
        None | Some("last") => {
            storage::read_last_session()?.ok_or_else(|| anyhow!("no last session recorded yet"))?
        }
        Some(value) => value.to_string(),
    };
    Ok((id.clone(), storage::session_dir(&id)))
}

fn ensure_home_writable() -> Result<bool> {
    storage::ensure_dir(&storage::aftlog_home())?;
    let probe = storage::aftlog_home().join(".doctor-write-test");
    fs::write(&probe, b"ok").context("write doctor probe")?;
    let _ = fs::remove_file(probe);
    Ok(true)
}

fn command_available(command: &str) -> Result<bool> {
    let status = ProcessCommand::new("sh")
        .arg("-c")
        .arg(format!("command -v {command} >/dev/null 2>&1"))
        .status()
        .with_context(|| format!("check {command}"))?;
    Ok(status.success())
}

fn check(label: &str, result: Result<bool>) {
    match result {
        Ok(true) => println!("[ok] {label}"),
        Ok(false) => println!("[warn] {label}"),
        Err(error) => println!("[fail] {label}: {error:#}"),
    }
}

pub fn append_hook_event(
    session_dir: &Path,
    raw: &events::RawEventRecord,
    normalized: &NormalizedEvent,
) -> Result<()> {
    storage::append_jsonl(&session_dir.join("raw-events.jsonl"), raw)?;
    append_normalized(session_dir, normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_root_home_and_ancestors() {
        assert!(overly_broad_cwd(Path::new("/")).is_some());

        let home = storage::user_home();
        assert!(overly_broad_cwd(&home).is_some());
        if let Some(parent) = home.parent() {
            assert!(overly_broad_cwd(parent).is_some());
        }
    }

    #[test]
    fn refuses_shared_temp_roots() {
        assert!(overly_broad_cwd(Path::new("/tmp")).is_some());
        assert!(overly_broad_cwd(&std::env::temp_dir()).is_some());
    }

    #[test]
    fn refuses_top_level_system_dirs_behind_symlinks() {
        // /etc canonicalizes to /private/etc on macOS; both spellings must be
        // refused as top-level system directories.
        assert!(overly_broad_cwd(Path::new("/etc")).is_some());
        assert!(overly_broad_cwd(Path::new("/opt")).is_some());
    }

    #[test]
    fn allows_project_directories() {
        // Deep temp dirs (where tests and scratch projects live) stay allowed;
        // only the shared temp roots themselves are refused.
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(overly_broad_cwd(dir.path()), None);

        let project = storage::user_home().join("Developer").join("aftlog");
        assert_eq!(overly_broad_cwd(&project), None);
    }
}
