use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitInfo {
    pub inside_repo: bool,
    pub root: Option<String>,
    pub head: Option<String>,
    pub dirty: bool,
    /// Commit hash capturing the exact worktree state at session start
    /// (`git stash create`, or HEAD when clean). Session diffs and the revert
    /// patch are computed against this, so pre-existing uncommitted work is
    /// never treated as a session change.
    #[serde(default)]
    pub baseline: Option<String>,
}

impl GitInfo {
    pub fn none() -> Self {
        Self {
            inside_repo: false,
            root: None,
            head: None,
            dirty: false,
            baseline: None,
        }
    }
}

pub fn inspect(cwd: &Path) -> GitInfo {
    let Some(root) = repo_root(cwd) else {
        return GitInfo::none();
    };

    let head = git_output(cwd, &["rev-parse", "HEAD"]).ok();
    let dirty = !git_output(cwd, &["status", "--porcelain"])
        .unwrap_or_default()
        .trim()
        .is_empty();

    GitInfo {
        inside_repo: true,
        root: Some(root.to_string_lossy().into_owned()),
        head,
        dirty,
        baseline: None,
    }
}

pub fn create_baseline(cwd: &Path) -> Option<String> {
    let stash = git_output(cwd, &["stash", "create", "aftlog session baseline"]).ok()?;
    if !stash.trim().is_empty() {
        return Some(stash.trim().to_string());
    }
    // Clean tree: HEAD already is the worktree state.
    git_output(cwd, &["rev-parse", "HEAD"])
        .ok()
        .map(|head| head.trim().to_string())
}

pub fn require_clean_if_git(cwd: &Path, allow_dirty: bool) -> Result<GitInfo> {
    let info = inspect(cwd);
    if info.inside_repo && info.dirty && !allow_dirty {
        return Err(anyhow!(
            "working tree is dirty; commit/stash first or rerun with --allow-dirty"
        ));
    }
    Ok(info)
}

/// Prefix written into a diff/patch file when git failed to produce it.
/// Revert refuses to treat such a file as "empty patch, nothing to do".
pub const DIFF_ERROR_PREFIX: &str = "aftlog-error:";

pub fn write_pre_diff(session_dir: &Path, cwd: &Path) -> Result<()> {
    // HEAD diff includes staged changes, unlike a bare `git diff`.
    write_diff_file(session_dir.join("pre.diff"), cwd, &["HEAD"]).map(|_| ())
}

/// Returns descriptions of any diffs git failed to produce (surfaced as
/// report warnings); the affected files contain a DIFF_ERROR_PREFIX sentinel.
pub fn write_post_diff(
    session_dir: &Path,
    cwd: &Path,
    baseline: Option<&str>,
    low_confidence_paths: &[String],
) -> Result<Vec<String>> {
    let mut failures = Vec::new();
    let mut track = |name: &str, ok: bool| {
        if !ok {
            failures.push(format!(
                "git failed to produce {name}; the file contains the git error instead of a diff"
            ));
        }
    };

    track(
        "post.diff",
        write_diff_file(session_dir.join("post.diff"), cwd, &["HEAD"])?,
    );
    match baseline {
        Some(baseline) => {
            track(
                "session.diff",
                write_diff_file(session_dir.join("session.diff"), cwd, &[baseline])?,
            );
            // revert.patch is what `revert --confirm` applies by default, so
            // low-confidence changes (possibly the user's own edits) are
            // excluded from it; revert-full.patch keeps the unfiltered reverse.
            let excludes = low_confidence_paths
                .iter()
                .map(|path| format!(":(exclude,literal){path}"))
                .collect::<Vec<_>>();
            let mut filtered_args = vec!["-R", baseline];
            if !excludes.is_empty() {
                filtered_args.push("--");
                filtered_args.extend(excludes.iter().map(String::as_str));
            }
            track(
                "revert.patch",
                write_diff_file(session_dir.join("revert.patch"), cwd, &filtered_args)?,
            );
            track(
                "revert-full.patch",
                write_diff_file(
                    session_dir.join("revert-full.patch"),
                    cwd,
                    &["-R", baseline],
                )?,
            );
            if low_confidence_paths.is_empty() {
                fs::write(session_dir.join("revert-low-confidence.patch"), b"")?;
            } else {
                let low_paths = low_confidence_paths
                    .iter()
                    .map(|path| format!(":(literal){path}"))
                    .collect::<Vec<_>>();
                let mut low_args = vec!["-R", baseline, "--"];
                low_args.extend(low_paths.iter().map(String::as_str));
                track(
                    "revert-low-confidence.patch",
                    write_diff_file(
                        session_dir.join("revert-low-confidence.patch"),
                        cwd,
                        &low_args,
                    )?,
                );
            }
        }
        None => {
            // No baseline commit could be created (e.g. repo with no commits yet):
            // a diff-based revert would fold in pre-existing changes, so refuse to
            // produce one rather than produce a dangerous one.
            fs::write(
                session_dir.join("session.diff"),
                b"No git baseline was recorded for this session; see file-changes.json.\n",
            )?;
            fs::write(
                session_dir.join("revert.patch"),
                b"No git baseline was recorded for this session; git revert is unavailable.\n",
            )?;
            fs::write(
                session_dir.join("revert-full.patch"),
                b"No git baseline was recorded for this session; git revert is unavailable.\n",
            )?;
            fs::write(
                session_dir.join("revert-low-confidence.patch"),
                b"No git baseline was recorded for this session; git revert is unavailable.\n",
            )?;
        }
    }
    Ok(failures)
}

pub fn git_status(cwd: &Path) -> Result<String> {
    git_output(
        cwd,
        &[
            "status",
            "--porcelain=v1",
            "--untracked-files=all",
            "--ignored=matching",
        ],
    )
}

pub fn create_backup_branch(cwd: &Path, session_id: &str) -> Result<String> {
    let branch = format!("aftlog-backup-{}", crate::storage::sanitize_id(session_id));
    let exists = git_output(
        cwd,
        &[
            "show-ref",
            "--verify",
            "--quiet",
            &format!("refs/heads/{branch}"),
        ],
    )
    .is_ok();
    let branch = if exists {
        format!("{branch}-{}", chrono::Utc::now().format("%H%M%S"))
    } else {
        branch
    };
    let status = Command::new("git")
        .args(["branch", &branch])
        .current_dir(cwd)
        .status()
        .context("create git backup branch")?;
    if !status.success() {
        return Err(anyhow!("git branch failed while creating backup branch"));
    }
    Ok(branch)
}

pub fn apply_patch(cwd: &Path, patch: &Path) -> Result<()> {
    // Worktree-only apply: the revert patch is worktree-vs-baseline, so its
    // preimage matches the worktree, not necessarily the index (`--index`
    // rejects unstaged session changes).
    let status = Command::new("git")
        .arg("apply")
        .arg(patch)
        .current_dir(cwd)
        .status()
        .context("run git apply")?;
    if !status.success() {
        return Err(anyhow!("git apply failed"));
    }
    Ok(())
}

pub fn patch_check(cwd: &Path, patch: &Path, reverse: bool) -> Result<bool> {
    let mut command = Command::new("git");
    command.arg("apply").arg("--check");
    if reverse {
        command.arg("--reverse");
    }
    let status = command
        .arg(patch)
        .current_dir(cwd)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("run git apply --check")?;
    Ok(status.success())
}

pub fn write_worktree_backup(session_dir: &Path, cwd: &Path) -> Result<PathBuf> {
    // Timestamped so a second revert run keeps the first run's backup.
    let path = session_dir.join(format!(
        "backup-working-tree-{}.diff",
        crate::storage::timestamp_for_path(crate::storage::now())
    ));
    // No backup, no revert: refuse rather than proceed without one.
    if !write_diff_file(path.clone(), cwd, &["HEAD"])? {
        return Err(anyhow!(
            "git could not produce the pre-revert working-tree backup; aborting revert (see {})",
            path.display()
        ));
    }
    Ok(path)
}

/// The stash-create baseline commit is unreferenced, so `git gc`, a re-clone,
/// or a recreated repo can make it vanish; diffing against a missing object
/// must not silently produce an empty (= "nothing to revert") patch.
pub fn object_exists(cwd: &Path, hash: &str) -> bool {
    Command::new("git")
        .args(["cat-file", "-e", &format!("{hash}^{{commit}}")])
        .current_dir(cwd)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

/// Tracked files under `cwd`, as cwd-relative paths (one `git ls-files` call).
pub fn tracked_set(cwd: &Path) -> std::collections::HashSet<String> {
    git_output(cwd, &["ls-files", "-z"])
        .map(|out| {
            out.split('\0')
                .filter(|path| !path.is_empty())
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

pub fn is_tracked(cwd: &Path, path: &str) -> bool {
    Command::new("git")
        .args(["ls-files", "--error-unmatch", "--", path])
        .current_dir(cwd)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn repo_root(cwd: &Path) -> Option<PathBuf> {
    git_output(cwd, &["rev-parse", "--show-toplevel"])
        .ok()
        .map(PathBuf::from)
}

/// Returns whether git produced the diff. On failure the file gets a
/// DIFF_ERROR_PREFIX sentinel instead of silently pretending "no changes".
fn write_diff_file(path: PathBuf, cwd: &Path, extra_args: &[&str]) -> Result<bool> {
    if !inspect(cwd).inside_repo {
        fs::write(&path, b"").with_context(|| format!("write {}", path.display()))?;
        return Ok(true);
    }

    // --no-color: a user-level color.ui=always would otherwise put escape
    // codes in the patch and make it unusable.
    let mut args = vec!["diff", "--binary", "--no-ext-diff", "--no-color"];
    args.extend_from_slice(extra_args);
    // Patch bytes must be written exactly as git produced them: lossy UTF-8
    // conversion or trimming the trailing blank line corrupts binary patches.
    let output = Command::new("git")
        .args(&args)
        .current_dir(cwd)
        .output()
        .with_context(|| format!("run git {}", args.join(" ")))?;
    if output.status.success() {
        fs::write(&path, output.stdout).with_context(|| format!("write {}", path.display()))?;
        Ok(true)
    } else {
        let sentinel = format!(
            "{DIFF_ERROR_PREFIX} git {} failed: {}\n",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
        fs::write(&path, sentinel).with_context(|| format!("write {}", path.display()))?;
        Ok(false)
    }
}

pub fn git_output(cwd: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .output()
        .with_context(|| format!("run git {}", args.join(" ")))?;
    if !output.status.success() {
        return Err(anyhow!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .trim_end()
        .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(cwd: &Path, args: &[&str]) {
        let status = Command::new("git")
            .args(args)
            .current_dir(cwd)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    }

    #[test]
    fn revert_patch_spares_pre_existing_dirty_changes() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path();
        git(cwd, &["init", "-q"]);
        git(cwd, &["config", "user.name", "aftlog-test"]);
        git(cwd, &["config", "user.email", "test@aftlog.local"]);
        git(cwd, &["config", "commit.gpgsign", "false"]);
        fs::write(cwd.join("user.txt"), "committed\n").unwrap();
        fs::write(cwd.join("agent.txt"), "committed\n").unwrap();
        git(cwd, &["add", "-A"]);
        git(cwd, &["commit", "-q", "-m", "init"]);

        // The user's own uncommitted edit, made before the session starts.
        fs::write(cwd.join("user.txt"), "my uncommitted work\n").unwrap();
        let baseline = create_baseline(cwd).expect("baseline");

        // The agent's edit during the session.
        fs::write(cwd.join("agent.txt"), "agent change\n").unwrap();

        let session_dir = tempfile::tempdir().unwrap();
        write_post_diff(session_dir.path(), cwd, Some(&baseline), &[]).unwrap();

        let session_diff = fs::read_to_string(session_dir.path().join("session.diff")).unwrap();
        assert!(session_diff.contains("agent.txt"));
        assert!(!session_diff.contains("user.txt"));

        apply_patch(cwd, &session_dir.path().join("revert.patch")).unwrap();
        assert_eq!(
            fs::read_to_string(cwd.join("agent.txt")).unwrap(),
            "committed\n"
        );
        assert_eq!(
            fs::read_to_string(cwd.join("user.txt")).unwrap(),
            "my uncommitted work\n"
        );
    }

    #[test]
    fn low_confidence_paths_are_excluded_from_default_revert_patch() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path();
        git(cwd, &["init", "-q"]);
        git(cwd, &["config", "user.name", "aftlog-test"]);
        git(cwd, &["config", "user.email", "test@aftlog.local"]);
        git(cwd, &["config", "commit.gpgsign", "false"]);
        fs::write(cwd.join("certain.txt"), "committed\n").unwrap();
        fs::write(cwd.join("uncertain.txt"), "committed\n").unwrap();
        git(cwd, &["add", "-A"]);
        git(cwd, &["commit", "-q", "-m", "init"]);

        let baseline = create_baseline(cwd).expect("baseline");
        fs::write(cwd.join("certain.txt"), "agent change\n").unwrap();
        fs::write(cwd.join("uncertain.txt"), "maybe the user\n").unwrap();

        let session_dir = tempfile::tempdir().unwrap();
        write_post_diff(
            session_dir.path(),
            cwd,
            Some(&baseline),
            &["uncertain.txt".to_string()],
        )
        .unwrap();

        let filtered = fs::read_to_string(session_dir.path().join("revert.patch")).unwrap();
        assert!(filtered.contains("certain.txt"));
        assert!(!filtered.contains("uncertain.txt"));

        let full = fs::read_to_string(session_dir.path().join("revert-full.patch")).unwrap();
        assert!(full.contains("certain.txt"));
        assert!(full.contains("uncertain.txt"));

        let low =
            fs::read_to_string(session_dir.path().join("revert-low-confidence.patch")).unwrap();
        assert!(!low.contains("diff --git b/certain.txt a/certain.txt"));
        assert!(low.contains("uncertain.txt"));
    }

    #[test]
    fn failed_diff_writes_error_sentinel_not_empty_patch() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path();
        git(cwd, &["init", "-q"]);
        git(cwd, &["config", "user.name", "aftlog-test"]);
        git(cwd, &["config", "user.email", "test@aftlog.local"]);
        git(cwd, &["config", "commit.gpgsign", "false"]);
        fs::write(cwd.join("a.txt"), "x\n").unwrap();
        git(cwd, &["add", "-A"]);
        git(cwd, &["commit", "-q", "-m", "init"]);

        let session_dir = tempfile::tempdir().unwrap();
        // A baseline hash that is not an object in this repo: git diff fails.
        let failures = write_post_diff(
            session_dir.path(),
            cwd,
            Some("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
            &[],
        )
        .unwrap();

        assert!(!failures.is_empty());
        let patch = fs::read_to_string(session_dir.path().join("revert.patch")).unwrap();
        assert!(patch.starts_with(DIFF_ERROR_PREFIX));
    }
}
