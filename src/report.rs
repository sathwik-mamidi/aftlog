use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

use crate::events::{Confidence, EventType, NormalizedEvent, SourceAgent, SourceType};
use crate::scanner::{PackageChange, SecretFinding};
use crate::session::SessionMetadata;
use crate::{git, scanner, session, snapshot, storage};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionReport {
    pub session_id: String,
    pub source_agent: String,
    pub cwd: String,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub git_repo: bool,
    /// None in a repo with no commits (or legacy sessions): git revert is
    /// unavailable and revert falls back to the shadow restore plan.
    #[serde(default)]
    pub git_baseline: Option<String>,
    pub dirty_at_start: bool,
    pub git_status: Vec<String>,
    pub warnings: Vec<String>,
    pub commands: Vec<CommandSummary>,
    pub files: Vec<snapshot::FileChange>,
    pub package_changes: Vec<PackageChange>,
    pub secret_findings: Vec<SecretFinding>,
    pub network_findings: Vec<String>,
    pub outputs: ReportOutputs,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandSummary {
    pub command: String,
    pub event_type: String,
    pub cwd: Option<String>,
    pub exit_code: Option<i64>,
    pub duration_ms: Option<u128>,
    pub confidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportOutputs {
    pub summary_md: String,
    pub report_html: String,
    pub report_json: String,
    pub revert_patch: String,
    pub restore_plan_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreAction {
    pub path: String,
    pub action: String,
    pub confidence: String,
    pub shadow_path: Option<String>,
    pub restore_available: bool,
}

pub fn finalize_session(
    session_dir: &Path,
    metadata: &SessionMetadata,
    before: &snapshot::FileSnapshot,
    after: &snapshot::FileSnapshot,
) -> Result<SessionReport> {
    storage::write_json_pretty(&session_dir.join("post.snapshot.json"), after)?;

    let mut files = snapshot::diff_snapshots(before, after);
    // Read events before appending derived ones, then correlate file changes
    // against hook-reported tool windows: changes with a live FS
    // event inside a tool window are high confidence, the rest stay low.
    let hook_events = read_events(session_dir)?;
    let windows = tool_windows(&hook_events, metadata);
    apply_confidence(
        &mut files,
        &hook_events,
        &windows,
        &metadata.source_agent,
        after,
    );

    let mut warnings = metadata.warnings.clone();
    // Zero live watcher events despite detected changes means the FS watcher
    // was blind (e.g. FSEvents blocked by a sandbox). Say so instead of
    // quietly degrading correlation.
    let saw_live_fs_events = hook_events.iter().any(|event| {
        matches!(event.source_type, SourceType::Fsevents) && event.payload.get("basis").is_none()
    });
    if !saw_live_fs_events
        && !files.is_empty()
        && !matches!(metadata.source_agent, SourceAgent::Wrapper)
    {
        warnings.push(
            "the file watcher captured no live events this session (FSEvents may be unavailable, e.g. sandboxed daemon); change attribution fell back to file-mtime heuristics"
                .to_string(),
        );
    }
    // Validate the baseline object before diffing against it: a vanished
    // baseline (gc, re-clone) must downgrade to the restore plan, not produce
    // an empty patch that reverts nothing while claiming success.
    let git_baseline = metadata.git.baseline.as_deref().filter(|baseline| {
        let exists = git::object_exists(&metadata.cwd_path(), baseline);
        if !exists {
            warnings.push(format!(
                "recorded git baseline {baseline} no longer exists in the repo; git revert is unavailable, falling back to the shadow restore plan"
            ));
        }
        exists
    });

    // Tracked files are restorable via the revert patch even without a shadow
    // copy — don't report a changed 5MB tracked file as unrestorable.
    if git_baseline.is_some() {
        let tracked = git::tracked_set(&metadata.cwd_path());
        for change in files.iter_mut() {
            change.covered_by_git = tracked.contains(&change.path);
        }
    }

    if metadata.git.inside_repo {
        // Confidence must be known before the patch is cut: low-confidence
        // changes are excluded from the default revert patch.
        let low_confidence_paths = files
            .iter()
            .filter(|change| change.confidence == "low")
            .map(|change| change.path.clone())
            .collect::<Vec<_>>();
        let diff_failures = git::write_post_diff(
            session_dir,
            &metadata.cwd_path(),
            git_baseline,
            &low_confidence_paths,
        )?;
        warnings.extend(diff_failures);
        fs::write(
            session_dir.join("git-status.txt"),
            git::git_status(&metadata.cwd_path()).unwrap_or_default(),
        )
        .context("write git-status.txt")?;
    } else {
        fs::write(session_dir.join("pre.diff"), b"")?;
        fs::write(session_dir.join("post.diff"), b"")?;
        fs::write(session_dir.join("session.diff"), b"")?;
        fs::write(
            session_dir.join("revert.patch"),
            b"Non-git session: see restore-plan.json for the best-effort restore bundle.\n",
        )?;
    }

    storage::write_json_pretty(&session_dir.join("file-changes.json"), &files)?;
    append_file_change_events(session_dir, metadata, &files)?;

    let package_changes = scanner::package_changes(&files);
    let mut secret_findings = scanner::scan_changed_files(&metadata.cwd_path(), &files);
    secret_findings.extend(scanner::scan_transcript(
        metadata.transcript_path.as_deref(),
    ));
    let restore_actions = restore_actions(session_dir, &files);
    storage::write_json_pretty(&session_dir.join("restore-plan.json"), &restore_actions)?;

    append_scanner_events(session_dir, metadata, &package_changes, &secret_findings)?;
    let commands = command_summaries(session_dir)?;

    let report = SessionReport {
        session_id: metadata.session_id.clone(),
        source_agent: metadata.source_agent.as_str().to_string(),
        cwd: metadata.cwd.clone(),
        started_at: metadata.started_at.to_rfc3339(),
        ended_at: metadata.ended_at.map(|ts| ts.to_rfc3339()),
        git_repo: metadata.git.inside_repo,
        git_baseline: git_baseline.map(ToString::to_string),
        dirty_at_start: metadata.git.dirty,
        git_status: read_git_status_lines(session_dir),
        warnings,
        commands,
        files,
        package_changes,
        secret_findings,
        network_findings: vec![
            "v0 network visibility is partial and only available for future wrapped proxy capture"
                .to_string(),
        ],
        outputs: ReportOutputs {
            summary_md: storage::display_path(&session_dir.join("summary.md")),
            report_html: storage::display_path(&session_dir.join("report.html")),
            report_json: storage::display_path(&session_dir.join("report.json")),
            revert_patch: storage::display_path(&session_dir.join("revert.patch")),
            restore_plan_json: storage::display_path(&session_dir.join("restore-plan.json")),
        },
    };

    storage::write_json_pretty(&session_dir.join("report.json"), &report)?;
    fs::write(session_dir.join("summary.md"), render_summary(&report))
        .context("write summary.md")?;
    fs::write(session_dir.join("report.html"), render_html(&report))
        .context("write report.html")?;
    session::append_normalized(
        session_dir,
        &NormalizedEvent {
            event_id: Uuid::new_v4().to_string(),
            session_id: metadata.session_id.clone(),
            timestamp: storage::now(),
            source_agent: metadata.source_agent.clone(),
            source_type: SourceType::Git,
            cwd: Some(metadata.cwd.clone()),
            process_id: None,
            parent_process_id: None,
            event_type: EventType::RevertPlanCreated,
            confidence: Confidence::Medium,
            payload: json!({
                "revert_patch": report.outputs.revert_patch,
                "restore_plan_json": report.outputs.restore_plan_json,
            }),
            redactions: Vec::new(),
            raw_event_ref: None,
        },
    )?;

    Ok(report)
}

pub fn show_report_target(target: Option<&str>) -> Result<()> {
    let (_id, dir) = session::session_dir_from_target(target)?;
    let html = dir.join("report.html");
    let summary = dir.join("summary.md");
    if !html.exists() {
        return Err(anyhow!("report not found at {}", html.display()));
    }
    println!("report: {}", html.display());
    println!("summary: {}", summary.display());
    Ok(())
}

pub fn show_revert_plan(target: Option<&str>) -> Result<()> {
    let (_id, dir) = session::session_dir_from_target(target)?;
    let report = read_report(&dir)?;
    let low = report
        .files
        .iter()
        .filter(|file| file.confidence == "low")
        .count();
    println!("session: {}", report.session_id);
    println!("cwd: {}", report.cwd);
    println!(
        "files changed: {} ({} low-confidence, excluded from default revert)",
        report.files.len(),
        low
    );
    let unrestorable = report
        .files
        .iter()
        .filter(|file| {
            !file.restore_available
                && !file.covered_by_git
                && !matches!(file.kind, snapshot::FileChangeKind::Created)
        })
        .count();
    println!("revert patch: {}", report.outputs.revert_patch);
    if report.git_repo && report.git_baseline.is_some() {
        println!("plan: git apply {}", report.outputs.revert_patch);
        println!("plan: restore untracked session files from the shadow snapshot");
        if low > 0 {
            println!("plan: pass --include-low-confidence to also revert the {low} low-confidence change(s) (revert-low-confidence.patch)");
        }
        if unrestorable > 0 {
            println!("WARNING: {unrestorable} changed untracked file(s) have no shadow copy (over the 1MB limit); revert cannot restore them");
        }
        println!("mutation: none; this command only prints the plan");
    } else {
        if report.git_repo {
            println!("note: no valid git baseline for this session (repo with no commits, or the baseline commit later vanished) — git revert is unavailable, shadow restore plan applies");
        }
        println!("restore plan: {}", report.outputs.restore_plan_json);
        println!("plan: best-effort restore; low-confidence actions skipped by default");
        if unrestorable > 0 {
            println!("WARNING: {unrestorable} changed file(s) CANNOT be restored — they exceeded the 1MB shadow-copy limit and have no backup");
        }
        println!("mutation: none; this command only prints the plan");
    }
    Ok(())
}

pub fn apply_revert(
    target: Option<&str>,
    confirm: bool,
    include_low_confidence: bool,
) -> Result<()> {
    if !confirm {
        return Err(anyhow!(
            "refusing to mutate files without --confirm; run `aftlog revert-plan last` first"
        ));
    }

    let (_id, dir) = session::session_dir_from_target(target)?;
    let metadata = session::read_metadata(&dir)?;
    let report = read_report(&dir)?;
    let cwd = PathBuf::from(&report.cwd);

    // Git revert requires a baseline that was still valid at finalize time
    // (report.git_baseline is validated there); a repo with no commits, a
    // vanished baseline object, or a legacy session falls through to the
    // shadow restore plan instead of dead-ending or silently no-op'ing.
    let git_revertable = report.git_repo && report.git_baseline.is_some();
    if report.git_repo && !git_revertable {
        println!(
            "no valid git baseline for this session (repo without commits, vanished baseline, or a pre-baseline session); using the best-effort shadow restore plan instead"
        );
    }

    if git_revertable {
        let branch = git::create_backup_branch(&cwd, &report.session_id)?;
        let backup_patch = git::write_worktree_backup(&dir, &cwd)?;
        println!("created backup branch: {branch}");
        println!(
            "saved pre-revert working tree patch: {}",
            backup_patch.display()
        );
        // The default patch excludes low-confidence tracked changes. If the
        // user opts in later, apply only the low-confidence patch so this flow
        // remains safe after the default revert already ran.
        apply_patch_if_needed(&cwd, &dir.join("revert.patch"), "revert.patch")?;
        if include_low_confidence {
            let low_patch = dir.join("revert-low-confidence.patch");
            if low_patch.exists() {
                apply_patch_if_needed(&cwd, &low_patch, "revert-low-confidence.patch")?;
            } else {
                println!("revert-low-confidence.patch missing; tracked low-confidence changes from older reports cannot be applied separately");
            }
        }
        // The patch only covers tracked files; untracked files the session
        // touched (created, modified, or deleted) are handled from the
        // restore plan, backed up first.
        let outcome = apply_untracked_restores(&dir, &cwd, include_low_confidence)?;
        print_restore_outcome(&outcome, "untracked-file");
        return Ok(());
    }

    let outcome = apply_restore_actions(&dir, &metadata.cwd_path(), include_low_confidence)?;
    println!("best-effort restore for {}:", report.session_id);
    print_restore_outcome(&outcome, "best-effort");
    if outcome.applied == 0 && outcome.skipped_low == 0 && outcome.unrestorable == 0 {
        println!("nothing to restore");
    }
    Ok(())
}

fn apply_patch_if_needed(cwd: &Path, patch_path: &Path, label: &str) -> Result<()> {
    // Read bytes, not a String: a patch touching a non-UTF-8 text file is not
    // valid UTF-8, and treating that read failure as "empty" would silently
    // skip every tracked file while reporting success.
    let patch = match fs::read(patch_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            return Err(anyhow!("read {}: {error}", patch_path.display()));
        }
    };
    // A patch that failed to generate must not be mistaken for "no changes".
    if patch.starts_with(git::DIFF_ERROR_PREFIX.as_bytes()) {
        return Err(anyhow!(
            "{label} was never generated correctly: {}",
            String::from_utf8_lossy(&patch)
                .lines()
                .next()
                .unwrap_or_default()
        ));
    }
    if patch.iter().all(|byte| byte.is_ascii_whitespace()) {
        println!("{label} is empty; no tracked changes to revert");
        return Ok(());
    }
    if !patch.starts_with(b"diff ") {
        return Err(anyhow!(
            "{label} is not a git patch; refusing to treat it as empty"
        ));
    }
    if git::patch_check(cwd, patch_path, false)? {
        git::apply_patch(cwd, patch_path)?;
        println!("applied {label}");
        return Ok(());
    }
    if git::patch_check(cwd, patch_path, true)? {
        println!("{label} already appears to be applied; skipping");
        return Ok(());
    }
    Err(anyhow!("{label} does not apply cleanly"))
}

// Git-mode companion to the patch: the patch reverts tracked files only, so
// untracked files the session created/modified/deleted are restored from the
// shadow snapshot here, with the same low-confidence gate as non-git restore.
fn apply_untracked_restores(
    session_dir: &Path,
    cwd: &Path,
    include_low_confidence: bool,
) -> Result<RestoreOutcome> {
    let data = fs::read(session_dir.join("restore-plan.json")).context("read restore-plan.json")?;
    let actions: Vec<RestoreAction> =
        serde_json::from_slice(&data).context("parse restore-plan")?;
    // One directory per run: a second revert (for example the documented
    // follow-up with --include-low-confidence) must not overwrite the first
    // run's backups with already-reverted files.
    let backup_dir = session_dir
        .join("pre-revert-backup")
        .join(storage::timestamp_for_path(storage::now()));
    let mut applied = 0;
    let mut skipped = 0;
    let mut unrestorable = 0;

    for action in actions {
        if git::is_tracked(cwd, &action.path) {
            continue;
        }
        if action.confidence == "low" && !include_low_confidence {
            skipped += 1;
            continue;
        }

        let target = cwd.join(&action.path);
        if target.is_file() {
            let backup = backup_dir.join(&action.path);
            if let Some(parent) = backup.parent() {
                fs::create_dir_all(parent).context("create backup parent")?;
            }
            fs::copy(&target, &backup)
                .with_context(|| format!("backup {} to {}", target.display(), backup.display()))?;
        }

        match action.action.as_str() {
            "delete_created_file" => {
                if target.is_file() {
                    fs::remove_file(&target)
                        .with_context(|| format!("delete {}", target.display()))?;
                    applied += 1;
                }
            }
            "restore_shadow_copy" => {
                if !action.restore_available {
                    unrestorable += 1;
                    continue;
                }
                let Some(shadow) = action.shadow_path.as_deref() else {
                    unrestorable += 1;
                    continue;
                };
                let shadow = Path::new(shadow);
                if !shadow.exists() {
                    unrestorable += 1;
                    continue;
                }
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).context("create restore parent")?;
                }
                fs::copy(shadow, &target)
                    .with_context(|| format!("restore {}", target.display()))?;
                applied += 1;
            }
            _ => {}
        }
    }

    Ok(RestoreOutcome {
        applied,
        skipped_low: skipped,
        unrestorable,
    })
}

struct RestoreOutcome {
    applied: usize,
    skipped_low: usize,
    unrestorable: usize,
}

fn print_restore_outcome(outcome: &RestoreOutcome, scope: &str) {
    if outcome.applied > 0 {
        println!(
            "applied {} {scope} restore action(s) (originals backed up in pre-revert-backup/)",
            outcome.applied
        );
    }
    if outcome.skipped_low > 0 {
        println!(
            "skipped {} low-confidence {scope} action(s); rerun with --include-low-confidence to include them",
            outcome.skipped_low
        );
    }
    if outcome.unrestorable > 0 {
        println!(
            "WARNING: {} {scope} file(s) could NOT be restored (no shadow copy — files over {} bytes are not shadow-copied)",
            outcome.unrestorable,
            snapshot::SHADOW_COPY_LIMIT_BYTES
        );
    }
}

pub fn read_report(session_dir: &Path) -> Result<SessionReport> {
    let data = fs::read(session_dir.join("report.json")).context("read report.json")?;
    serde_json::from_slice(&data).context("parse report.json")
}

/// Number of commands run. Hooked sessions record a start and an end event per
/// command, so count starts; wrapper sessions only record ends.
pub fn command_count(report: &SessionReport) -> usize {
    let starts = report
        .commands
        .iter()
        .filter(|command| command.event_type == "start")
        .count();
    if starts > 0 {
        starts
    } else {
        report.commands.len()
    }
}

fn command_summaries(session_dir: &Path) -> Result<Vec<CommandSummary>> {
    let events = read_events(session_dir)?;
    let mut commands = Vec::new();
    for event in events {
        if !matches!(
            event.event_type,
            EventType::CommandStart | EventType::CommandEnd
        ) {
            continue;
        }
        let command = command_from_payload(&event.payload);
        if command.trim().is_empty() {
            continue;
        }
        commands.push(CommandSummary {
            command,
            event_type: match event.event_type {
                EventType::CommandStart => "start".to_string(),
                EventType::CommandEnd => "end".to_string(),
                _ => "command".to_string(),
            },
            cwd: event.cwd,
            exit_code: event.payload.get("exit_code").and_then(Value::as_i64),
            duration_ms: event
                .payload
                .get("duration_ms")
                .and_then(Value::as_u64)
                .map(u128::from),
            confidence: serde_json::to_value(event.confidence)
                .ok()
                .and_then(|value| value.as_str().map(ToString::to_string))
                .unwrap_or_else(|| "medium".to_string()),
        });
    }
    Ok(commands)
}

fn command_from_payload(payload: &Value) -> String {
    if let Some(value) = payload.get("command").and_then(Value::as_str) {
        return scanner::redact_inline(value);
    }
    if let Some(values) = payload.get("command").and_then(Value::as_array) {
        let command = values
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" ");
        return scanner::redact_inline(&command);
    }
    String::new()
}

// FSEvents timestamps are assigned at delivery, which lags the actual write;
// pad window ends so an edit made just before PostToolUse still correlates.
// Kept short: everything inside the pad is attributed to the tool, so a large
// pad would claim the user's own edits made right after a tool finished.
const CORRELATION_GRACE: chrono::Duration = chrono::Duration::milliseconds(1000);

fn tool_windows(
    events: &[NormalizedEvent],
    metadata: &SessionMetadata,
) -> Vec<(DateTime<Utc>, DateTime<Utc>)> {
    let session_end = metadata.ended_at.unwrap_or_else(storage::now);
    let mut windows = Vec::new();
    let mut open: Option<DateTime<Utc>> = None;
    for event in events {
        if !matches!(event.source_type, SourceType::Hook | SourceType::Wrapper) {
            continue;
        }
        match event.event_type {
            EventType::ToolCallStart | EventType::CommandStart => {
                if open.is_none() {
                    open = Some(event.timestamp);
                }
            }
            EventType::ToolCallEnd | EventType::CommandEnd => {
                if let Some(start) = open.take() {
                    windows.push((start, event.timestamp + CORRELATION_GRACE));
                }
            }
            // A tool that was denied, interrupted, or errored never sends its
            // end event. Close the window at the turn boundary so the user's
            // own edits afterwards are not attributed to the agent.
            EventType::UserPrompt | EventType::SessionEnd => {
                if let Some(start) = open.take() {
                    windows.push((start, event.timestamp));
                }
            }
            _ => {}
        }
    }
    if let Some(start) = open {
        windows.push((start, session_end + CORRELATION_GRACE));
    }
    windows
}

fn apply_confidence(
    files: &mut [snapshot::FileChange],
    events: &[NormalizedEvent],
    windows: &[(DateTime<Utc>, DateTime<Utc>)],
    source_agent: &SourceAgent,
    after: &snapshot::FileSnapshot,
) {
    for change in files.iter_mut() {
        // Wrapper sessions supervise the whole process but have no per-event
        // FS trace, so everything in the window is medium at best.
        if matches!(source_agent, SourceAgent::Wrapper) {
            change.confidence = "medium".to_string();
            continue;
        }
        let correlated = events.iter().any(|event| {
            matches!(event.source_type, SourceType::Fsevents)
                && event.payload.get("basis").is_none()
                && event.payload.get("path").and_then(Value::as_str) == Some(change.path.as_str())
                && windows
                    .iter()
                    .any(|(start, end)| event.timestamp >= *start && event.timestamp <= *end)
        });
        if correlated {
            change.confidence = "high".to_string();
            continue;
        }
        // Fallback for environments where FSEvents delivers nothing (e.g. a
        // sandboxed daemon): the file's final mtime inside a tool window is
        // weaker evidence (only the last write, forgeable) => medium.
        let mtime_in_window = after
            .files
            .get(&change.path)
            .and_then(|meta| meta.modified_ms)
            .and_then(|ms| i64::try_from(ms).ok())
            .and_then(DateTime::<Utc>::from_timestamp_millis)
            .map(|mtime| {
                windows
                    .iter()
                    .any(|(start, end)| mtime >= *start && mtime <= *end)
            })
            .unwrap_or(false);
        if mtime_in_window {
            change.confidence = "medium".to_string();
        }
    }
}

fn read_events(session_dir: &Path) -> Result<Vec<NormalizedEvent>> {
    let path = session_dir.join("events.jsonl");
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(path).context("read events.jsonl")?;
    let mut events = Vec::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        if let Ok(event) = serde_json::from_str::<NormalizedEvent>(line) {
            events.push(event);
        }
    }
    Ok(events)
}

fn read_git_status_lines(session_dir: &Path) -> Vec<String> {
    fs::read_to_string(session_dir.join("git-status.txt"))
        .unwrap_or_default()
        .lines()
        .map(ToString::to_string)
        .collect()
}

fn append_scanner_events(
    session_dir: &Path,
    metadata: &SessionMetadata,
    packages: &[PackageChange],
    secrets: &[SecretFinding],
) -> Result<()> {
    for package in packages {
        session::append_normalized(
            session_dir,
            &NormalizedEvent {
                event_id: Uuid::new_v4().to_string(),
                session_id: metadata.session_id.clone(),
                timestamp: storage::now(),
                source_agent: metadata.source_agent.clone(),
                source_type: SourceType::Scanner,
                cwd: Some(metadata.cwd.clone()),
                process_id: None,
                parent_process_id: None,
                event_type: EventType::PackageChange,
                confidence: Confidence::Medium,
                payload: serde_json::to_value(package)?,
                redactions: Vec::new(),
                raw_event_ref: None,
            },
        )?;
    }

    for finding in secrets {
        session::append_normalized(
            session_dir,
            &NormalizedEvent {
                event_id: Uuid::new_v4().to_string(),
                session_id: metadata.session_id.clone(),
                timestamp: storage::now(),
                source_agent: metadata.source_agent.clone(),
                source_type: SourceType::Scanner,
                cwd: Some(metadata.cwd.clone()),
                process_id: None,
                parent_process_id: None,
                event_type: EventType::SecretCandidate,
                confidence: Confidence::Medium,
                payload: serde_json::to_value(finding)?,
                redactions: vec!["secret evidence redacted".to_string()],
                raw_event_ref: None,
            },
        )?;
    }

    Ok(())
}

fn append_file_change_events(
    session_dir: &Path,
    metadata: &SessionMetadata,
    files: &[snapshot::FileChange],
) -> Result<()> {
    for file in files {
        let event_type = match file.kind {
            snapshot::FileChangeKind::Created => EventType::FileCreated,
            snapshot::FileChangeKind::Modified => EventType::FileModified,
            snapshot::FileChangeKind::Deleted => EventType::FileDeleted,
        };
        session::append_normalized(
            session_dir,
            &NormalizedEvent {
                event_id: Uuid::new_v4().to_string(),
                session_id: metadata.session_id.clone(),
                timestamp: storage::now(),
                source_agent: metadata.source_agent.clone(),
                source_type: SourceType::Fsevents,
                cwd: Some(metadata.cwd.clone()),
                process_id: None,
                parent_process_id: None,
                event_type,
                confidence: match file.confidence.as_str() {
                    "high" => Confidence::High,
                    "medium" => Confidence::Medium,
                    _ => Confidence::Low,
                },
                payload: json!({
                    "path": file.path,
                    "basis": "snapshot_diff",
                    "restore_available": file.restore_available,
                }),
                redactions: Vec::new(),
                raw_event_ref: None,
            },
        )?;
    }
    Ok(())
}

fn restore_actions(session_dir: &Path, files: &[snapshot::FileChange]) -> Vec<RestoreAction> {
    files
        .iter()
        .map(|change| {
            let shadow_path = if change.restore_available
                && !matches!(change.kind, snapshot::FileChangeKind::Created)
            {
                Some(storage::display_path(&snapshot::restore_shadow_path(
                    session_dir,
                    &change.path,
                )))
            } else {
                None
            };

            RestoreAction {
                path: change.path.clone(),
                action: match change.kind {
                    snapshot::FileChangeKind::Created => "delete_created_file",
                    snapshot::FileChangeKind::Modified => "restore_shadow_copy",
                    snapshot::FileChangeKind::Deleted => "restore_shadow_copy",
                }
                .to_string(),
                confidence: change.confidence.clone(),
                shadow_path,
                restore_available: change.restore_available,
            }
        })
        .collect()
}

fn apply_restore_actions(
    session_dir: &Path,
    cwd: &Path,
    include_low_confidence: bool,
) -> Result<RestoreOutcome> {
    let data = fs::read(session_dir.join("restore-plan.json")).context("read restore-plan.json")?;
    let actions: Vec<RestoreAction> =
        serde_json::from_slice(&data).context("parse restore-plan")?;
    // One directory per run: a second revert (for example the documented
    // follow-up with --include-low-confidence) must not overwrite the first
    // run's backups with already-reverted files.
    let backup_dir = session_dir
        .join("pre-revert-backup")
        .join(storage::timestamp_for_path(storage::now()));
    fs::create_dir_all(&backup_dir).context("create pre-revert backup")?;
    let mut applied = 0;
    let mut skipped = 0;
    let mut unrestorable = 0;

    for action in actions {
        // Low-confidence changes may be the user's own edits; never auto-revert
        // them without an explicit opt-in.
        if action.confidence == "low" && !include_low_confidence {
            skipped += 1;
            continue;
        }
        let target = cwd.join(&action.path);
        if target.exists() {
            let backup = backup_dir.join(&action.path);
            if let Some(parent) = backup.parent() {
                fs::create_dir_all(parent).context("create backup parent")?;
            }
            if target.is_file() {
                fs::copy(&target, &backup).with_context(|| {
                    format!("backup {} to {}", target.display(), backup.display())
                })?;
            }
        }

        match action.action.as_str() {
            "delete_created_file" => {
                if target.is_file() {
                    fs::remove_file(&target)
                        .with_context(|| format!("delete {}", target.display()))?;
                    applied += 1;
                }
            }
            "restore_shadow_copy" => {
                if !action.restore_available {
                    unrestorable += 1;
                    continue;
                }
                let Some(shadow) = action.shadow_path.as_deref() else {
                    unrestorable += 1;
                    continue;
                };
                let shadow = Path::new(shadow);
                if !shadow.exists() {
                    unrestorable += 1;
                    continue;
                }
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).context("create restore parent")?;
                }
                fs::copy(shadow, &target)
                    .with_context(|| format!("restore {}", target.display()))?;
                applied += 1;
            }
            _ => {}
        }
    }

    Ok(RestoreOutcome {
        applied,
        skipped_low: skipped,
        unrestorable,
    })
}

fn render_summary(report: &SessionReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("# aftlog session {}\n\n", report.session_id));
    out.push_str(&format!(
        "- Agent: {}\n- Folder: `{}`\n- Started: {}\n- Ended: {}\n",
        report.source_agent,
        report.cwd,
        report.started_at,
        report.ended_at.as_deref().unwrap_or("unknown")
    ));
    out.push_str(&format!(
        "- Files changed: {}\n- Commands observed: {}\n- Package/dependency changes: {}\n- Secret-risk findings: {}\n- Git status entries: {}\n\n",
        report.files.len(),
        command_count(report),
        report.package_changes.len(),
        report.secret_findings.len(),
        report.git_status.len()
    ));

    if !report.warnings.is_empty() {
        out.push_str("## Warnings\n\n");
        for warning in &report.warnings {
            out.push_str(&format!("- {warning}\n"));
        }
        out.push('\n');
    }

    out.push_str("## Commands\n\n");
    if report.commands.is_empty() {
        out.push_str("- No shell commands were observed.\n\n");
    } else {
        for command in &report.commands {
            let exit = command
                .exit_code
                .map(|code| format!(", exit {code}"))
                .unwrap_or_default();
            out.push_str(&format!(
                "- `{}` ({}, {} confidence{})\n",
                command.command, command.event_type, command.confidence, exit
            ));
        }
        out.push('\n');
    }

    out.push_str("## Files\n\n");
    if report.files.is_empty() {
        out.push_str("- No file changes detected.\n\n");
    } else {
        for file in &report.files {
            let restorable = if !file.restore_available
                && !file.covered_by_git
                && !matches!(file.kind, snapshot::FileChangeKind::Created)
            {
                " — **NOT RESTORABLE** (no shadow copy; file exceeded the 1MB limit)"
            } else {
                ""
            };
            out.push_str(&format!(
                "- {:?}: `{}` ({} confidence){restorable}\n",
                file.kind, file.path, file.confidence
            ));
        }
        out.push('\n');
    }

    out.push_str("## Package Changes\n\n");
    if report.package_changes.is_empty() {
        out.push_str("- No dependency files changed.\n\n");
    } else {
        for package in &report.package_changes {
            out.push_str(&format!(
                "- `{}` ({}, {})\n",
                package.path, package.ecosystem, package.kind
            ));
        }
        out.push('\n');
    }

    out.push_str("## Git Status\n\n");
    if report.git_status.is_empty() {
        out.push_str("- No git status entries recorded, or this was not a git repo.\n\n");
    } else {
        for line in &report.git_status {
            out.push_str(&format!("- `{line}`\n"));
        }
        out.push('\n');
    }

    out.push_str("## Secret-Risk Findings\n\n");
    if report.secret_findings.is_empty() {
        out.push_str("- No secret candidates found in changed files or transcript scan.\n\n");
    } else {
        for finding in &report.secret_findings {
            out.push_str(&format!(
                "- `{}`: {} ({}, evidence: `{}`)\n",
                finding.path, finding.rule, finding.confidence, finding.evidence
            ));
        }
        out.push('\n');
    }

    out.push_str("## Revert\n\n");
    if report.git_repo && report.git_baseline.is_some() {
        out.push_str(&format!(
            "- Review only: `aftlog revert-plan {}`\n- Apply after review: `aftlog revert {} --confirm` (low-confidence changes are skipped unless you add `--include-low-confidence`)\n- Patch: `{}`\n",
            report.session_id, report.session_id, report.outputs.revert_patch
        ));
    } else {
        if report.git_repo {
            out.push_str(
                "- Note: no valid git baseline is available for this session (repo with no commits, or the baseline commit later vanished), so git revert is unavailable; the shadow restore plan is used instead.\n",
            );
        }
        out.push_str(&format!(
            "- Review only: `aftlog revert-plan {}`\n- Apply after review: `aftlog revert {} --confirm` (low-confidence changes are skipped unless you add `--include-low-confidence`)\n- Restore plan: `{}`\n",
            report.session_id, report.session_id, report.outputs.restore_plan_json
        ));
    }

    let unrestorable = report
        .files
        .iter()
        .filter(|file| {
            !file.restore_available
                && !file.covered_by_git
                && !matches!(file.kind, snapshot::FileChangeKind::Created)
        })
        .count();
    if unrestorable > 0 {
        out.push_str(&format!(
            "- **WARNING: {unrestorable} changed file(s) cannot be restored** — they exceeded the 1MB shadow-copy limit (marked NOT RESTORABLE above).\n"
        ));
    }
    let excluded_status_entries = report
        .git_status
        .iter()
        .filter(|line| {
            line.get(3..)
                .and_then(|path| path.split('/').next())
                .map(|first| snapshot::excluded_dir_name(first.trim()))
                .unwrap_or(false)
        })
        .count();
    if excluded_status_entries > 0 {
        let (noun, verb) = if excluded_status_entries == 1 {
            ("entry", "is")
        } else {
            ("entries", "are")
        };
        out.push_str(&format!(
            "- Note: {excluded_status_entries} git-status {noun} {verb} inside excluded directories (node_modules, target, .cache, …). aftlog records them as evidence but revert does not touch them — e.g. installed packages stay installed.\n"
        ));
    }

    out
}

fn render_html(report: &SessionReport) -> String {
    let summary = render_summary(report);
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>aftlog {session}</title>
  <style>
    :root {{ color-scheme: light; --text:#1f2933; --muted:#52606d; --line:#d9e2ec; --bg:#f8fafc; --panel:#ffffff; --risk:#b42318; }}
    body {{ margin:0; font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; color:var(--text); background:var(--bg); }}
    header {{ padding:28px 32px 18px; border-bottom:1px solid var(--line); background:var(--panel); }}
    main {{ max-width:1120px; margin:0 auto; padding:24px 20px 48px; }}
    h1 {{ font-size:24px; margin:0 0 6px; letter-spacing:0; }}
    h2 {{ font-size:16px; margin:28px 0 10px; }}
    code, pre {{ font-family: ui-monospace,SFMono-Regular,Menlo,monospace; }}
    pre {{ white-space:pre-wrap; background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:16px; overflow:auto; }}
    table {{ width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--line); border-radius:8px; overflow:hidden; }}
    th, td {{ text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); vertical-align:top; }}
    th {{ color:var(--muted); font-weight:600; background:#eef2f6; }}
    tr:last-child td {{ border-bottom:0; }}
    .meta {{ color:var(--muted); }}
    .risk {{ color:var(--risk); font-weight:600; }}
  </style>
</head>
<body>
  <header>
    <h1>aftlog session {session}</h1>
    <div class="meta">{agent} · {cwd}</div>
  </header>
  <main>
    <h2>Plain Summary</h2>
    <pre>{summary}</pre>
    <h2>Files Changed</h2>
    {files}
    <h2>Commands</h2>
    {commands}
    <h2>Secret-Risk Findings</h2>
    {secrets}
  </main>
</body>
</html>
"#,
        session = html_escape(&report.session_id),
        agent = html_escape(&report.source_agent),
        cwd = html_escape(&report.cwd),
        summary = html_escape(&summary),
        files = files_table(report),
        commands = commands_table(report),
        secrets = secrets_table(report),
    )
}

fn files_table(report: &SessionReport) -> String {
    if report.files.is_empty() {
        return "<p class=\"meta\">No file changes detected.</p>".to_string();
    }
    let rows = report
        .files
        .iter()
        .map(|file| {
            format!(
                "<tr><td>{:?}</td><td><code>{}</code></td><td>{}</td></tr>",
                file.kind,
                html_escape(&file.path),
                html_escape(&file.confidence)
            )
        })
        .collect::<String>();
    format!("<table><tr><th>Kind</th><th>Path</th><th>Confidence</th></tr>{rows}</table>")
}

fn commands_table(report: &SessionReport) -> String {
    if report.commands.is_empty() {
        return "<p class=\"meta\">No shell commands observed.</p>".to_string();
    }
    let rows = report
        .commands
        .iter()
        .map(|command| {
            format!(
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                html_escape(&command.command),
                html_escape(&command.event_type),
                html_escape(&command.confidence)
            )
        })
        .collect::<String>();
    format!("<table><tr><th>Command</th><th>Event</th><th>Confidence</th></tr>{rows}</table>")
}

fn secrets_table(report: &SessionReport) -> String {
    if report.secret_findings.is_empty() {
        return "<p class=\"meta\">No secret candidates found.</p>".to_string();
    }
    let rows = report
        .secret_findings
        .iter()
        .map(|finding| {
            format!(
                "<tr><td><code>{}</code></td><td class=\"risk\">{}</td><td><code>{}</code></td></tr>",
                html_escape(&finding.path),
                html_escape(&finding.rule),
                html_escape(&finding.evidence)
            )
        })
        .collect::<String>();
    format!("<table><tr><th>Path</th><th>Rule</th><th>Evidence</th></tr>{rows}</table>")
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::{FileChange, FileChangeKind, FileMeta, FileSnapshot};
    use std::collections::BTreeMap;

    #[test]
    fn mtime_fallback_gives_medium_confidence_without_live_events() {
        let window_start = DateTime::<Utc>::from_timestamp_millis(1_000_000).unwrap();
        let window_end = DateTime::<Utc>::from_timestamp_millis(1_010_000).unwrap();
        let windows = vec![(window_start, window_end)];

        let mut files = vec![
            FileChange {
                path: "in-window.txt".to_string(),
                kind: FileChangeKind::Modified,
                confidence: "low".to_string(),
                restore_available: true,
                covered_by_git: false,
            },
            FileChange {
                path: "outside.txt".to_string(),
                kind: FileChangeKind::Modified,
                confidence: "low".to_string(),
                restore_available: true,
                covered_by_git: false,
            },
        ];

        let mut after = FileSnapshot {
            root: "/x".to_string(),
            files: BTreeMap::new(),
            truncated: false,
            file_cap_hit: false,
        };
        let meta = |ms: u128| FileMeta {
            len: 1,
            modified_ms: Some(ms),
            hash: None,
            shadow_copied: true,
        };
        after
            .files
            .insert("in-window.txt".to_string(), meta(1_005_000));
        after
            .files
            .insert("outside.txt".to_string(), meta(2_000_000));

        // No live FS events at all — the sandboxed-daemon scenario.
        apply_confidence(&mut files, &[], &windows, &SourceAgent::Claude, &after);

        assert_eq!(files[0].confidence, "medium");
        assert_eq!(files[1].confidence, "low");
    }
}
