use anyhow::{Context, Result};
use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path};
use walkdir::WalkDir;

use crate::snapshot::FileChangeKind;
use crate::{report, session, snapshot, storage};

// Sessions can resume after finalize (Codex finalizes every turn's Stop;
// Claude fires SessionEnd/SessionStart on --resume), and a resumed turn may
// modify files whose only pre-change copy is the shadow. Pruning right at
// finalize would destroy that coverage, so hook sessions keep their full
// shadow for a grace window and the daemon sweeps them afterwards.
const DEFAULT_GRACE_HOURS: i64 = 24;

/// Marker written after a session's shadow is pruned so the hourly sweep can
/// skip it without re-parsing its snapshots.
const PRUNED_MARKER: &str = "shadow-pruned";

pub struct PruneStats {
    pub files_removed: usize,
    pub bytes_removed: u64,
}

#[derive(Default)]
pub struct SweepStats {
    pub sessions_pruned: usize,
    pub files_removed: usize,
    pub bytes_removed: u64,
}

fn grace_hours() -> i64 {
    std::env::var("AFTLOG_SHADOW_GC_GRACE_HOURS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(DEFAULT_GRACE_HOURS)
}

/// The shadow copies revert can still use: the pre-change content of modified
/// and deleted files. Created files revert by deletion and unchanged files
/// never revert, so their shadows are dead weight once the session finalizes.
pub fn keep_set(report: &report::SessionReport) -> HashSet<String> {
    report
        .files
        .iter()
        .filter(|file| {
            matches!(
                file.kind,
                FileChangeKind::Modified | FileChangeKind::Deleted
            )
        })
        .map(|file| file.path.clone())
        .collect()
}

/// Delete every shadow file outside `keep`, drop now-empty directories, and
/// flip the pruned files' `shadow_copied` flags in the baseline snapshot so a
/// later resume + finalize reports restore availability honestly.
pub fn prune_session_shadow(session_dir: &Path, keep: &HashSet<String>) -> Result<PruneStats> {
    let shadow_dir = session_dir.join("shadow");
    let mut stats = PruneStats {
        files_removed: 0,
        bytes_removed: 0,
    };

    if shadow_dir.exists() {
        // contents_first: files land before their parent dirs, so emptied
        // directories can be removed in the same pass.
        for entry in WalkDir::new(&shadow_dir).contents_first(true) {
            let Ok(entry) = entry else { continue };
            let path = entry.path();
            if entry.file_type().is_dir() {
                let _ = fs::remove_dir(path);
                continue;
            }
            let rel = path
                .strip_prefix(&shadow_dir)
                .unwrap_or(path)
                .components()
                .filter_map(|component| match component {
                    Component::Normal(value) => Some(value.to_string_lossy().into_owned()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("/");
            if keep.contains(&rel) {
                continue;
            }
            let len = entry.metadata().map(|meta| meta.len()).unwrap_or(0);
            if fs::remove_file(path).is_ok() {
                stats.files_removed += 1;
                stats.bytes_removed += len;
            }
        }
    }

    let baseline_path = session_dir.join("baseline.snapshot.json");
    if stats.files_removed > 0 && baseline_path.exists() {
        let mut baseline = snapshot::read_snapshot(&baseline_path)?;
        for (path, meta) in baseline.files.iter_mut() {
            if meta.shadow_copied && !keep.contains(path) {
                meta.shadow_copied = false;
            }
        }
        storage::write_json_pretty(&baseline_path, &baseline)?;
    }

    fs::write(session_dir.join(PRUNED_MARKER), storage::now().to_rfc3339())
        .context("write shadow-pruned marker")?;
    Ok(stats)
}

/// Prune the shadows of every finalized session whose end is older than the
/// grace window. Sessions still active (ended_at unset), unfinalized (no
/// report.json), or already pruned (marker) are skipped.
pub fn sweep_finished_sessions() -> Result<SweepStats> {
    let mut stats = SweepStats::default();
    let sessions_dir = storage::sessions_dir();
    if !sessions_dir.exists() {
        return Ok(stats);
    }
    let cutoff = storage::now() - chrono::Duration::hours(grace_hours());

    for entry in fs::read_dir(&sessions_dir).context("read sessions dir")? {
        let Ok(entry) = entry else { continue };
        let session_dir = entry.path();
        if !session_dir.is_dir() || session_dir.join(PRUNED_MARKER).exists() {
            continue;
        }
        let Ok(metadata) = session::read_metadata(&session_dir) else {
            continue;
        };
        let Some(ended_at) = metadata.ended_at else {
            continue;
        };
        if ended_at > cutoff {
            continue;
        }
        let Ok(report) = report::read_report(&session_dir) else {
            continue;
        };
        let pruned = prune_session_shadow(&session_dir, &keep_set(&report))?;
        if pruned.files_removed > 0 {
            stats.sessions_pruned += 1;
            stats.files_removed += pruned.files_removed;
            stats.bytes_removed += pruned.bytes_removed;
        }
    }
    Ok(stats)
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.1} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::{FileMeta, FileSnapshot};

    fn shadow_file(session_dir: &Path, rel: &str, content: &str) {
        let path = session_dir.join("shadow").join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    #[test]
    fn prune_keeps_revert_set_and_updates_baseline_flags() {
        let dir = tempfile::tempdir().unwrap();
        let session_dir = dir.path();
        shadow_file(session_dir, "unchanged.txt", "aaaa");
        shadow_file(session_dir, "sub/modified.txt", "before");
        shadow_file(session_dir, "sub/also-unchanged.txt", "bbbb");

        let mut baseline = FileSnapshot::empty(Path::new("/proj"));
        for rel in [
            "unchanged.txt",
            "sub/modified.txt",
            "sub/also-unchanged.txt",
        ] {
            baseline.files.insert(
                rel.to_string(),
                FileMeta {
                    len: 4,
                    modified_ms: None,
                    hash: None,
                    shadow_copied: true,
                },
            );
        }
        storage::write_json_pretty(&session_dir.join("baseline.snapshot.json"), &baseline).unwrap();

        let keep: HashSet<String> = ["sub/modified.txt".to_string()].into();
        let stats = prune_session_shadow(session_dir, &keep).unwrap();

        assert_eq!(stats.files_removed, 2);
        assert!(session_dir.join("shadow/sub/modified.txt").exists());
        assert!(!session_dir.join("shadow/unchanged.txt").exists());
        assert!(!session_dir.join("shadow/sub/also-unchanged.txt").exists());
        assert!(session_dir.join(PRUNED_MARKER).exists());

        let updated = snapshot::read_snapshot(&session_dir.join("baseline.snapshot.json")).unwrap();
        assert!(updated.files["sub/modified.txt"].shadow_copied);
        assert!(!updated.files["unchanged.txt"].shadow_copied);
        assert!(!updated.files["sub/also-unchanged.txt"].shadow_copied);
    }

    #[test]
    fn prune_removes_emptied_directories() {
        let dir = tempfile::tempdir().unwrap();
        let session_dir = dir.path();
        shadow_file(session_dir, "deep/nested/only.txt", "x");

        let stats = prune_session_shadow(session_dir, &HashSet::new()).unwrap();

        assert_eq!(stats.files_removed, 1);
        assert!(!session_dir.join("shadow").exists());
    }
}
