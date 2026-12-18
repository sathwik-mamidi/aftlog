use anyhow::{Context, Result};
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Router;
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Component, Path as FsPath, PathBuf};
use tokio::sync::mpsc;

use crate::events::{self, Confidence, EventType, SourceAgent};
use crate::{gc, git, report, session, snapshot, storage};

#[derive(Clone)]
struct AppState {
    tx: mpsc::UnboundedSender<HookDelivery>,
}

struct HookDelivery {
    agent: String,
    body: Bytes,
    /// SessionStart deliveries carry an ack: the HTTP response is held until
    /// the baseline is captured, so the shim (which waits longer for
    /// SessionStart) keeps the agent from out-running baseline setup.
    done: Option<tokio::sync::oneshot::Sender<()>>,
}

struct ActiveSession {
    metadata: session::SessionMetadata,
    before: snapshot::FileSnapshot,
    alias: String,
    _watcher: Option<RecommendedWatcher>,
}

struct SessionStart {
    session_id: String,
    provider_session_id: Option<String>,
    source_agent: SourceAgent,
    cwd: PathBuf,
    transcript_path: Option<String>,
    contaminated: bool,
    started_by_session_start: bool,
    alias: String,
}

const NEW_SESSION_CONTAMINATION_WARNING: &str =
    "another aftlog session is already active in this cwd; uncorrelated file changes are low-confidence";
const EXISTING_SESSION_CONTAMINATION_WARNING: &str =
    "another aftlog session started in this cwd while this session was active; uncorrelated file changes are low-confidence";

pub async fn run(addr: String, full_summary: bool) -> Result<()> {
    storage::ensure_dir(&storage::sessions_dir())?;

    // Reclaim shadow copies of long-finished sessions (the interval's first
    // tick fires immediately, so a daemon restart sweeps on startup).
    tokio::spawn(async {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            interval.tick().await;
            match tokio::task::spawn_blocking(gc::sweep_finished_sessions).await {
                Ok(Ok(stats)) if stats.files_removed > 0 => {
                    let message = format!(
                        "[gc] pruned {} shadow file(s) ({}) from {} finished session(s)",
                        stats.files_removed,
                        gc::format_bytes(stats.bytes_removed),
                        stats.sessions_pruned
                    );
                    println!("{message}");
                    let stamped = format!("{} {message}", storage::now().format("%H:%M:%S"));
                    let _ = storage::append_text_line(&storage::feed_log_path(), &stamped);
                }
                Ok(Err(error)) => eprintln!("aftlog gc error: {error:#}"),
                Err(error) => eprintln!("aftlog gc join error: {error:#}"),
                _ => {}
            }
        }
    });

    // All hook events flow through one worker so they are processed strictly
    // in arrival order (a per-event task could baseline a session from its
    // SessionEnd if it overtook the SessionStart), and so processing is
    // decoupled from the shim's ~150ms connection lifetime.
    let (tx, mut rx) = mpsc::unbounded_channel::<HookDelivery>();
    tokio::spawn(async move {
        let mut active: HashMap<String, ActiveSession> = HashMap::new();
        // Short stable labels (S1, S2, …) so concurrent sessions stay readable
        // in the feed; the full session id remains in the summary path.
        let mut aliases: HashMap<String, String> = HashMap::new();
        let mut alias_counter = 0usize;
        // Sessions refused for an overly broad cwd; remembered so the refusal
        // is announced once, not on every hook event they keep sending.
        let mut refused: HashSet<String> = HashSet::new();
        while let Some(delivery) = rx.recv().await {
            let HookDelivery { agent, body, done } = delivery;
            if let Err(error) = handle_hook(
                agent,
                body,
                &mut active,
                &mut aliases,
                &mut alias_counter,
                &mut refused,
                full_summary,
            )
            .await
            {
                eprintln!("aftlog hook error: {error:#}");
            }
            if let Some(done) = done {
                let _ = done.send(());
            }
        }
    });

    let state = AppState { tx };
    let app = Router::new()
        .route("/health", get(health))
        .route("/hook/:agent", post(hook))
        .with_state(state);

    let addr: SocketAddr = addr.parse().context("parse daemon listen address")?;
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind {addr}"))?;
    println!("aftlog daemon listening on http://{addr}");
    axum::serve(listener, app).await.context("serve daemon")
}

async fn health() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

#[derive(Clone, Copy)]
enum FeedKind {
    Info,
    Warn,
    Risk,
    Final,
}

fn stdout_is_tty() -> bool {
    use std::io::IsTerminal;
    static TTY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *TTY.get_or_init(|| std::io::stdout().is_terminal())
}

// Cycle a small palette per alias; the text label is the source of truth
// (logs, CI, and plain terminals must stay readable without color).
fn alias_color(alias: &str) -> u8 {
    let n = alias.trim_start_matches('S').parse::<usize>().unwrap_or(0);
    [34, 32, 35, 36][n.saturating_sub(1) % 4]
}

/// Live receipt line: shown in the daemon terminal (colored when a TTY) and
/// appended plain to ~/.aftlog/feed.log so `aftlog tail` can follow a
/// backgrounded daemon.
fn feed(alias: &str, agent: &SourceAgent, message: &str, kind: FeedKind) {
    let label = format!("[{alias} {}]", agent.as_str());
    if stdout_is_tty() {
        let color = alias_color(alias);
        let style = match kind {
            FeedKind::Risk => "\x1b[31m",
            FeedKind::Warn => "\x1b[33m",
            FeedKind::Final => "\x1b[1m",
            FeedKind::Info => "",
        };
        println!("\x1b[{color}m{label}\x1b[0m {style}{message}\x1b[0m");
    } else {
        println!("{label} {message}");
    }
    let stamped = format!("{} {label} {message}", storage::now().format("%H:%M:%S"));
    let _ = storage::append_text_line(&storage::feed_log_path(), &stamped);
}

fn truncate_for_feed(text: &str, max: usize) -> String {
    let flat = crate::scanner::redact_inline(&text.replace('\n', " "));
    if flat.chars().count() <= max {
        flat
    } else {
        let cut: String = flat.chars().take(max).collect();
        format!("{cut}…")
    }
}

fn feed_hook_event(
    alias: &str,
    source_agent: &SourceAgent,
    normalized: &crate::events::NormalizedEvent,
) {
    let payload = &normalized.payload;
    let command = payload.get("command").and_then(Value::as_str);
    let tool = payload.get("tool_name").and_then(Value::as_str);
    match normalized.event_type {
        EventType::UserPrompt => {
            let prompt = payload.get("summary").and_then(Value::as_str).unwrap_or("");
            feed(
                alias,
                source_agent,
                &format!("prompt: {}", truncate_for_feed(prompt, 100)),
                FeedKind::Info,
            );
        }
        EventType::CommandStart => {
            if let Some(command) = command {
                // Heuristic hint, not a verdict: helps triage the live feed
                // without turning aftlog into a permissions product.
                let (suffix, kind) = match crate::scanner::classify_command(command) {
                    Some(tag @ ("destructive" | "sensitive")) => {
                        (format!(" [!{tag}]"), FeedKind::Risk)
                    }
                    Some(tag) => (format!(" [!{tag}]"), FeedKind::Info),
                    None => (String::new(), FeedKind::Info),
                };
                feed(
                    alias,
                    source_agent,
                    &format!("bash: {}{suffix}", truncate_for_feed(command, 120)),
                    kind,
                );
            }
        }
        EventType::CommandEnd => {
            if let Some(code) = payload.get("exit_code").and_then(Value::as_i64) {
                if code != 0 {
                    feed(
                        alias,
                        source_agent,
                        &format!("bash exited {code}"),
                        FeedKind::Warn,
                    );
                }
            }
        }
        EventType::ToolCallStart => {
            if let Some(tool) = tool {
                feed(
                    alias,
                    source_agent,
                    &format!("tool: {tool}"),
                    FeedKind::Info,
                );
            }
        }
        _ => {}
    }
}

async fn hook(
    Path(agent): Path<String>,
    State(state): State<AppState>,
    body: Bytes,
) -> impl IntoResponse {
    // SessionStart is acknowledged only after the baseline exists — otherwise
    // the agent's first command can race the snapshot and its edits get
    // absorbed into the baseline. All other events are fire-and-forget.
    let is_session_start = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|payload| events::event_name(&payload))
        .map(|name| name == "SessionStart" || name == "session_start")
        .unwrap_or(false);

    if is_session_start {
        let (done, ready) = tokio::sync::oneshot::channel();
        let _ = state.tx.send(HookDelivery {
            agent,
            body,
            done: Some(done),
        });
        let _ = tokio::time::timeout(std::time::Duration::from_secs(10), ready).await;
    } else {
        let _ = state.tx.send(HookDelivery {
            agent,
            body,
            done: None,
        });
    }
    (StatusCode::OK, "ok")
}

async fn handle_hook(
    agent: String,
    body: Bytes,
    active: &mut HashMap<String, ActiveSession>,
    aliases: &mut HashMap<String, String>,
    alias_counter: &mut usize,
    refused: &mut HashSet<String>,
    full_summary: bool,
) -> Result<()> {
    let source_agent = SourceAgent::from_str(&agent);
    let payload = parse_payload(&body);
    let raw = events::new_raw_event(source_agent.clone(), payload);
    let event_name = events::event_name(&raw.payload).unwrap_or_else(|| "unknown".to_string());
    let provider_session_id = events::extract_provider_session_id(&raw.payload);
    let cwd = events::cwd(&raw.payload).map(PathBuf::from);

    let mut finalize = None;
    {
        let Some(session_id) = resolve_session_id(
            active,
            &source_agent,
            provider_session_id.as_deref(),
            cwd.as_deref(),
        ) else {
            return storage::append_jsonl(&storage::unrouted_events_path(), &raw);
        };

        if !active.contains_key(&session_id) {
            let existing_session_dir = storage::session_dir(&session_id);
            let can_resume_from_disk = existing_session_dir.join("metadata.json").exists()
                && existing_session_dir.join("baseline.snapshot.json").exists();
            // Never start a session from its ending event: the baseline would
            // be taken after the changes and the report would claim nothing
            // happened. An existing on-disk baseline is safe to resume and
            // finalize, which also recovers sessions after a daemon restart.
            if should_finalize(&source_agent, &event_name) && !can_resume_from_disk {
                eprintln!(
                    "aftlog warning: session-ending event for unknown session {session_id}; recorded to unrouted-events.jsonl"
                );
                return storage::append_jsonl(&storage::unrouted_events_path(), &raw);
            }
            // A session can only be started from an event that carries a cwd;
            // never fall back to the daemon's own cwd (misattribution). When
            // recovering from disk, the recorded cwd is authoritative.
            let cwd = match cwd.clone() {
                Some(cwd) => cwd,
                None if can_resume_from_disk => {
                    session::read_metadata(&existing_session_dir)?.cwd_path()
                }
                None => return storage::append_jsonl(&storage::unrouted_events_path(), &raw),
            };
            // A cwd like `/` (GUI-launched agent helpers report it) would put
            // a recursive watch and a shadow copy on the whole disk.
            if let Some(reason) = session::overly_broad_cwd(&cwd) {
                if refused.insert(session_id.clone()) {
                    eprintln!(
                        "aftlog warning: refusing to record session {session_id}: cwd {} is {reason}; its events go to unrouted-events.jsonl",
                        cwd.display()
                    );
                    feed(
                        "??",
                        &source_agent,
                        &format!(
                            "refused session {session_id}: cwd {} is {reason}",
                            cwd.display()
                        ),
                        FeedKind::Warn,
                    );
                }
                return storage::append_jsonl(&storage::unrouted_events_path(), &raw);
            }
            let cwd_string = cwd.to_string_lossy().into_owned();
            let contaminated = active
                .values()
                .any(|session| session.metadata.cwd == cwd_string);
            if contaminated {
                eprintln!(
                    "aftlog warning: a second session started in already-watched cwd {}; uncorrelated file changes will be labeled low-confidence",
                    cwd.display()
                );
                for session in active
                    .values_mut()
                    .filter(|session| session.metadata.cwd == cwd_string)
                {
                    if !session
                        .metadata
                        .warnings
                        .iter()
                        .any(|warning| warning == EXISTING_SESSION_CONTAMINATION_WARNING)
                    {
                        session
                            .metadata
                            .warnings
                            .push(EXISTING_SESSION_CONTAMINATION_WARNING.to_string());
                        session::write_metadata(
                            &storage::session_dir(&session.metadata.session_id),
                            &session.metadata,
                        )?;
                        feed(
                            &session.alias,
                            &session.metadata.source_agent,
                            "warning: another session is active in this cwd; file attribution is uncertain",
                            FeedKind::Warn,
                        );
                    }
                }
            }
            let started_by_session_start =
                event_name == "SessionStart" || event_name == "session_start";
            let alias = match aliases.get(&session_id) {
                Some(alias) => alias.clone(),
                None => {
                    *alias_counter += 1;
                    let alias = format!("S{alias_counter}");
                    aliases.insert(session_id.clone(), alias.clone());
                    alias
                }
            };
            let start_id = session_id.clone();
            let start_provider = provider_session_id.clone();
            let start_agent = source_agent.clone();
            let transcript = events::transcript_path(&raw.payload);
            let new_session = tokio::task::spawn_blocking(move || {
                start_session(SessionStart {
                    session_id: start_id,
                    provider_session_id: start_provider,
                    source_agent: start_agent,
                    cwd,
                    transcript_path: transcript,
                    contaminated,
                    started_by_session_start,
                    alias,
                })
            })
            .await
            .context("join start_session task")??;
            active.insert(session_id.clone(), new_session);
        }

        let alias = active
            .get(&session_id)
            .map(|session| session.alias.clone())
            .unwrap_or_else(|| "S?".to_string());
        let normalized = events::normalize_hook_event(&raw, &session_id);
        session::append_hook_event(&storage::session_dir(&session_id), &raw, &normalized)?;
        feed_hook_event(&alias, &source_agent, &normalized);

        if should_finalize(&source_agent, &event_name) {
            if let Some(mut ending) = active.remove(&session_id) {
                if ending.metadata.transcript_path.is_none() {
                    ending.metadata.transcript_path = events::transcript_path(&raw.payload);
                }
                finalize = Some(ending);
            }
        } else if let Some(transcript_path) = events::transcript_path(&raw.payload) {
            if let Some(current) = active.get_mut(&session_id) {
                if current.metadata.transcript_path.is_none() {
                    current.metadata.transcript_path = Some(transcript_path);
                    session::write_metadata(&storage::session_dir(&session_id), &current.metadata)?;
                }
            }
        }
    }

    if let Some(active) = finalize {
        tokio::task::spawn_blocking(move || finish_session(active, full_summary))
            .await
            .context("join finish_session task")??;
    }

    Ok(())
}

fn start_session(start: SessionStart) -> Result<ActiveSession> {
    let SessionStart {
        session_id,
        provider_session_id,
        source_agent,
        cwd,
        transcript_path,
        contaminated,
        started_by_session_start,
        alias,
    } = start;
    let session_dir = storage::session_dir(&session_id);
    storage::ensure_dir(&session_dir)?;
    storage::write_last_session(&session_id)?;

    // Same session id seen before (Codex finalizes on every turn's Stop;
    // Claude fires SessionEnd/SessionStart on resume): keep the original
    // baseline so diffs and shadow restores span the whole session instead of
    // being clobbered with post-change state.
    let baseline_path = session_dir.join("baseline.snapshot.json");
    if baseline_path.exists() {
        // A corrupt/missing metadata file must not cause us to overwrite a
        // valid old baseline with the already-mutated current worktree.
        let mut metadata = session::read_metadata(&session_dir)
            .context("read metadata for existing session baseline")?;
        metadata.ended_at = None;
        if let Some(transcript) = transcript_path {
            metadata.transcript_path.get_or_insert(transcript);
        }
        session::write_metadata(&session_dir, &metadata)?;
        let before = snapshot::read_snapshot(&baseline_path)?;
        feed(
            &alias,
            &source_agent,
            &format!("session resumed: {} ({session_id})", metadata.cwd),
            FeedKind::Info,
        );
        let watcher = start_watcher(
            &session_id,
            source_agent,
            &metadata.cwd_path(),
            &session_dir,
            alias.clone(),
        )
        .ok();
        return Ok(ActiveSession {
            metadata,
            before,
            alias,
            _watcher: watcher,
        });
    }

    feed(
        &alias,
        &source_agent,
        &format!("session started: {} ({session_id})", cwd.display()),
        FeedKind::Info,
    );
    // Watch before snapshotting: edits racing the snapshot walk are then at
    // least captured as events instead of vanishing entirely.
    let watcher = start_watcher(
        &session_id,
        source_agent.clone(),
        &cwd,
        &session_dir,
        alias.clone(),
    )
    .ok();

    let mut git_info = git::inspect(&cwd);
    if git_info.inside_repo {
        git_info.baseline = git::create_baseline(&cwd);
    }
    git::write_pre_diff(&session_dir, &cwd)?;

    let mut metadata = session::SessionMetadata::new(
        session_id.clone(),
        provider_session_id,
        source_agent.clone(),
        cwd.clone(),
        transcript_path,
        git_info,
        true,
    );
    if contaminated {
        metadata
            .warnings
            .push(NEW_SESSION_CONTAMINATION_WARNING.to_string());
    }
    // A fresh baseline mid-session cannot see what already happened; never
    // present it as a full-session record.
    if !started_by_session_start {
        metadata.warnings.push(
            "session was created from a mid-session event (SessionStart was not observed); changes made before this point are missing from the baseline, diff, and revert plan"
                .to_string(),
        );
        feed(
            &alias,
            &metadata.source_agent,
            "warning: SessionStart was not observed; baseline starts mid-session",
            FeedKind::Warn,
        );
    }
    // Write metadata before the snapshot walk: an interrupted baseline must
    // not leave a session dir that read_metadata can't load.
    session::write_metadata(&session_dir, &metadata)?;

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
        metadata.warnings.push(format!(
            "baseline snapshot hit a walk cap ({} files / {} shadow bytes); the diff and restore coverage are incomplete",
            snapshot::SNAPSHOT_MAX_FILES,
            snapshot::SHADOW_TOTAL_LIMIT_BYTES,
        ));
        feed(
            &alias,
            &metadata.source_agent,
            "warning: baseline snapshot hit a walk cap; diff and restore coverage are incomplete",
            FeedKind::Warn,
        );
        session::write_metadata(&session_dir, &metadata)?;
    }

    Ok(ActiveSession {
        metadata,
        before,
        alias,
        _watcher: watcher,
    })
}

fn finish_session(active: ActiveSession, full_summary: bool) -> Result<()> {
    // FSEvents delivers with latency; give the watcher a moment to flush the
    // session's final file events before they are read for correlation.
    // (Runs on a blocking thread, and the watcher is still alive here.)
    std::thread::sleep(std::time::Duration::from_millis(1200));
    let session_dir = storage::session_dir(&active.metadata.session_id);
    let alias = active.alias;
    let mut metadata = active.metadata;
    metadata.ended_at = Some(storage::now());
    session::write_metadata(&session_dir, &metadata)?;
    let after =
        snapshot::take_snapshot(&metadata.cwd_path(), &snapshot::SnapshotOptions::default())?;
    let report = report::finalize_session(&session_dir, &metadata, &active.before, &after)?;
    let agent = &metadata.source_agent;

    // Compact receipt by default: a 44-command dump trains people to stop
    // reading. The full summary stays on disk (or use --full-summary).
    feed(
        &alias,
        agent,
        &format!(
            "finalized: {} file change(s), {} command(s), {} secret finding(s)",
            report.files.len(),
            crate::report::command_count(&report),
            report.secret_findings.len()
        ),
        FeedKind::Final,
    );
    if !report.files.is_empty() {
        let mut changed = report
            .files
            .iter()
            .take(6)
            .map(|file| file.path.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        if report.files.len() > 6 {
            changed.push_str(&format!(" (+{} more)", report.files.len() - 6));
        }
        feed(
            &alias,
            agent,
            &format!("  changed: {changed}"),
            FeedKind::Info,
        );
    }
    let notable = notable_commands(&report, 4);
    for line in &notable {
        feed(&alias, agent, &format!("  notable: {line}"), FeedKind::Info);
    }
    if !report.warnings.is_empty() {
        feed(
            &alias,
            agent,
            &format!("  warnings: {} (details in summary)", report.warnings.len()),
            FeedKind::Warn,
        );
    }
    if !report.secret_findings.is_empty() {
        feed(
            &alias,
            agent,
            &format!(
                "  secret-risk: {} candidate(s) — see summary",
                report.secret_findings.len()
            ),
            FeedKind::Risk,
        );
    }
    feed(
        &alias,
        agent,
        &format!("  summary: {}", session_dir.join("summary.md").display()),
        FeedKind::Info,
    );
    feed(
        &alias,
        agent,
        &format!("  revert: aftlog revert-plan {}", report.session_id),
        FeedKind::Info,
    );

    if full_summary {
        let summary = std::fs::read_to_string(session_dir.join("summary.md")).unwrap_or_default();
        println!("──────────────────────────────────────────────");
        print!("{summary}");
        println!("──────────────────────────────────────────────");
    }
    Ok(())
}

/// Unique commands, riskiest first, for the compact receipt. Commands are
/// already redacted by the report layer.
fn notable_commands(report: &report::SessionReport, max: usize) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut risky = Vec::new();
    let mut plain = Vec::new();
    for command in &report.commands {
        if !seen.insert(command.command.clone()) {
            continue;
        }
        let text = if command.command.chars().count() > 100 {
            let cut: String = command.command.chars().take(100).collect();
            format!("{cut}…")
        } else {
            command.command.clone()
        };
        match crate::scanner::classify_command(&command.command) {
            Some(tag) => risky.push(format!("{text} [!{tag}]")),
            None => plain.push(text),
        }
    }
    risky.extend(plain);
    risky.truncate(max);
    risky
}

fn start_watcher(
    session_id: &str,
    source_agent: SourceAgent,
    cwd: &FsPath,
    session_dir: &FsPath,
    alias: String,
) -> Result<RecommendedWatcher> {
    let session_id = session_id.to_string();
    // FSEvents reports canonical paths; watching/stripping a symlinked cwd
    // (macOS /tmp -> /private/tmp) would make every relative path wrong and
    // kill correlation.
    let cwd = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
    let cwd_string = cwd.to_string_lossy().into_owned();
    let session_dir = session_dir.to_path_buf();
    // FSEvents bursts several events per file write; suppress consecutive
    // duplicates so the live feed stays readable.
    let mut last_fed: Option<(EventType, String)> = None;
    let mut watcher = notify::recommended_watcher(move |result: notify::Result<notify::Event>| {
        let Ok(event) = result else {
            return;
        };
        let event_type = match event.kind {
            EventKind::Create(_) => EventType::FileCreated,
            EventKind::Remove(_) => EventType::FileDeleted,
            EventKind::Modify(_) => EventType::FileModified,
            _ => return,
        };
        for path in event.paths {
            // Skip .git/node_modules/target/... churn; the snapshot walk
            // excludes the same directories.
            let noisy = path.components().any(|component| {
                matches!(component, Component::Normal(name)
                    if snapshot::excluded_dir_name(name.to_string_lossy().as_ref()))
            });
            if noisy {
                continue;
            }
            let rel = path
                .strip_prefix(&cwd_string)
                .map(|path| path.to_string_lossy().into_owned())
                .unwrap_or_else(|_| path.to_string_lossy().into_owned());
            let feed_key = (event_type.clone(), rel.clone());
            if last_fed.as_ref() != Some(&feed_key) {
                let verb = match event_type {
                    EventType::FileCreated => "created",
                    EventType::FileDeleted => "deleted",
                    _ => "modified",
                };
                if crate::scanner::looks_sensitive_path(&rel) {
                    feed(
                        &alias,
                        &source_agent,
                        &format!("{verb}: {rel} [!secret-risk]"),
                        FeedKind::Risk,
                    );
                } else {
                    feed(
                        &alias,
                        &source_agent,
                        &format!("{verb}: {rel}"),
                        FeedKind::Info,
                    );
                }
                last_fed = Some(feed_key);
            }
            let normalized = events::fs_event(
                &session_id,
                source_agent.clone(),
                Some(cwd_string.clone()),
                event_type.clone(),
                rel,
                Confidence::Low,
            );
            let _ = session::append_normalized(&session_dir, &normalized);
        }
    })?;
    watcher.watch(&cwd, RecursiveMode::Recursive)?;
    Ok(watcher)
}

fn resolve_session_id(
    active: &HashMap<String, ActiveSession>,
    source_agent: &SourceAgent,
    provider_session_id: Option<&str>,
    cwd: Option<&FsPath>,
) -> Option<String> {
    if provider_session_id.is_some() {
        return Some(session::provider_session_to_aftlog_id(
            source_agent,
            provider_session_id,
        ));
    }

    let cwd = cwd?;
    let cwd_string = cwd.to_string_lossy();
    if let Some((session_id, _)) = active.iter().find(|(_, session)| {
        session.metadata.source_agent == *source_agent && session.metadata.cwd == cwd_string
    }) {
        return Some(session_id.clone());
    }

    Some(session::provider_session_to_aftlog_id(source_agent, None))
}

fn should_finalize(source_agent: &SourceAgent, event_name: &str) -> bool {
    match source_agent {
        SourceAgent::Claude => event_name == "SessionEnd" || event_name == "session_end",
        SourceAgent::Codex => event_name == "Stop" || event_name == "stop",
        SourceAgent::Wrapper => event_name == "SessionEnd" || event_name == "session_end",
        SourceAgent::Cursor | SourceAgent::Unknown => {
            event_name == "SessionEnd" || event_name == "session_end"
        }
    }
}

fn parse_payload(body: &[u8]) -> Value {
    serde_json::from_slice(body).unwrap_or_else(|_| {
        json!({
            "raw": String::from_utf8_lossy(body).to_string()
        })
    })
}
