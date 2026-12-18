use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::hash::{Hash, Hasher};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;
use walkdir::{DirEntry, WalkDir};

const HASH_LIMIT_BYTES: u64 = 8 * 1024 * 1024;
pub const SHADOW_COPY_LIMIT_BYTES: u64 = 1024 * 1024;
// Hard walk caps: one bad cwd (a hook once reported `/` and the walk shadow-
// copied 9.7 GB / 681k files) must never turn a baseline into a disk copy.
pub const SNAPSHOT_MAX_FILES: usize = 50_000;
pub const SHADOW_TOTAL_LIMIT_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileSnapshot {
    pub root: String,
    pub files: BTreeMap<String, FileMeta>,
    /// A walk cap was hit; the diff and shadow restore coverage are incomplete.
    #[serde(default)]
    pub truncated: bool,
    /// The file-count cap stopped the walk, so files missing from this
    /// snapshot may simply not have been reached.
    #[serde(default)]
    pub file_cap_hit: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileMeta {
    pub len: u64,
    pub modified_ms: Option<u128>,
    pub hash: Option<u64>,
    pub shadow_copied: bool,
}

#[derive(Debug, Clone)]
pub struct SnapshotOptions {
    pub shadow_dir: Option<PathBuf>,
    pub shadow_copy_limit_bytes: u64,
    pub max_files: usize,
    pub shadow_total_limit_bytes: u64,
}

impl Default for SnapshotOptions {
    fn default() -> Self {
        Self {
            shadow_dir: None,
            shadow_copy_limit_bytes: SHADOW_COPY_LIMIT_BYTES,
            max_files: SNAPSHOT_MAX_FILES,
            shadow_total_limit_bytes: SHADOW_TOTAL_LIMIT_BYTES,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FileChangeKind {
    Created,
    Modified,
    Deleted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileChange {
    pub path: String,
    pub kind: FileChangeKind,
    pub confidence: String,
    /// A shadow copy exists for this file (files over the copy limit have none).
    pub restore_available: bool,
    /// Tracked in git with a valid session baseline: the revert patch restores
    /// it even without a shadow copy.
    #[serde(default)]
    pub covered_by_git: bool,
}

impl FileSnapshot {
    pub fn empty(root: &Path) -> Self {
        Self {
            root: root.to_string_lossy().into_owned(),
            files: BTreeMap::new(),
            truncated: false,
            file_cap_hit: false,
        }
    }
}

pub fn take_snapshot(root: &Path, options: &SnapshotOptions) -> Result<FileSnapshot> {
    let root = root
        .canonicalize()
        .with_context(|| format!("canonicalize {}", root.display()))?;
    let mut snapshot = FileSnapshot::empty(&root);
    let mut shadow_budget = options.shadow_total_limit_bytes;

    for entry in WalkDir::new(&root)
        .follow_links(false)
        .into_iter()
        .filter_entry(include_entry)
    {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        if !entry.file_type().is_file() {
            continue;
        }
        if snapshot.files.len() >= options.max_files {
            snapshot.truncated = true;
            snapshot.file_cap_hit = true;
            break;
        }

        let path = entry.path();
        let rel = relative_path(&root, path)?;
        let meta = match file_meta(path, rel.as_str(), options, &mut shadow_budget) {
            Ok(meta) => meta,
            Err(_) => continue,
        };
        if options.shadow_dir.is_some()
            && !meta.shadow_copied
            && meta.len <= options.shadow_copy_limit_bytes
        {
            // Eligible for a shadow copy but the total budget ran out.
            snapshot.truncated = true;
        }
        snapshot.files.insert(rel, meta);
    }

    Ok(snapshot)
}

pub fn diff_snapshots(before: &FileSnapshot, after: &FileSnapshot) -> Vec<FileChange> {
    let mut changes = Vec::new();

    for (path, before_meta) in &before.files {
        match after.files.get(path) {
            // A capped walk proves nothing about files it never reached; do
            // not report them as deleted (or, below, as created).
            None if after.file_cap_hit => {}
            None => changes.push(FileChange {
                path: path.clone(),
                kind: FileChangeKind::Deleted,
                confidence: "low".to_string(),
                restore_available: before_meta.shadow_copied,
                covered_by_git: false,
            }),
            Some(after_meta) if content_changed(before_meta, after_meta) => {
                changes.push(FileChange {
                    path: path.clone(),
                    kind: FileChangeKind::Modified,
                    confidence: "low".to_string(),
                    restore_available: before_meta.shadow_copied,
                    covered_by_git: false,
                })
            }
            _ => {}
        }
    }

    for path in after.files.keys() {
        if !before.file_cap_hit && !before.files.contains_key(path) {
            changes.push(FileChange {
                path: path.clone(),
                kind: FileChangeKind::Created,
                confidence: "low".to_string(),
                restore_available: true,
                covered_by_git: false,
            });
        }
    }

    changes.sort_by(|a, b| a.path.cmp(&b.path));
    changes
}

// Compare content signals only: bookkeeping fields like `shadow_copied`
// differ between baseline and post snapshots for every unchanged file.
fn content_changed(before: &FileMeta, after: &FileMeta) -> bool {
    if before.len != after.len {
        return true;
    }
    match (before.hash, after.hash) {
        (Some(before_hash), Some(after_hash)) => before_hash != after_hash,
        _ => before.modified_ms != after.modified_ms,
    }
}

pub fn restore_shadow_path(session_dir: &Path, rel_path: &str) -> PathBuf {
    session_dir.join("shadow").join(rel_path)
}

pub fn read_snapshot(path: &Path) -> Result<FileSnapshot> {
    let data = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_slice(&data).with_context(|| format!("parse {}", path.display()))
}

pub fn excluded_dir_name(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | ".aftlog"
            | ".cargo-home"
            | "node_modules"
            | "target"
            | ".venv"
            | "venv"
            | "__pycache__"
            | ".next"
            | ".turbo"
            | ".cache"
            // SwiftPM/Xcode build output can add thousands of ModuleCache
            // lock-file lines to the feed.
            | ".build"
            | ".swiftpm"
            | "DerivedData"
            // Package-manager caches inside a project can generate similarly
            // noisy, non-source events.
            | ".npm-cache"
            | ".pnpm-store"
            | ".gradle"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".ruff_cache"
            | ".tox"
            | ".terraform"
    )
}

fn include_entry(entry: &DirEntry) -> bool {
    if !entry.file_type().is_dir() {
        return true;
    }
    !excluded_dir_name(entry.file_name().to_string_lossy().as_ref())
}

fn relative_path(root: &Path, path: &Path) -> Result<String> {
    let rel = path
        .strip_prefix(root)
        .with_context(|| format!("strip {} from {}", root.display(), path.display()))?;
    Ok(rel
        .components()
        .filter_map(|component| match component {
            Component::Normal(value) => Some(value.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/"))
}

fn file_meta(
    path: &Path,
    rel_path: &str,
    options: &SnapshotOptions,
    shadow_budget: &mut u64,
) -> Result<FileMeta> {
    let metadata = fs::metadata(path).with_context(|| format!("metadata {}", path.display()))?;
    let len = metadata.len();
    let modified_ms = metadata
        .modified()
        .ok()
        .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_millis());
    let hash = if len <= HASH_LIMIT_BYTES {
        Some(hash_file(path)?)
    } else {
        None
    };
    let shadow_copied = if let Some(shadow_dir) = &options.shadow_dir {
        if len <= options.shadow_copy_limit_bytes && len <= *shadow_budget {
            let target = shadow_dir.join(rel_path);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("create shadow parent {}", parent.display()))?;
            }
            fs::copy(path, &target).with_context(|| {
                format!("copy {} to shadow {}", path.display(), target.display())
            })?;
            *shadow_budget -= len;
            true
        } else {
            false
        }
    } else {
        false
    };

    Ok(FileMeta {
        len,
        modified_ms,
        hash,
        shadow_copied,
    })
}

fn hash_file(path: &Path) -> Result<u64> {
    let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    let mut buf = [0_u8; 16 * 1024];

    loop {
        let read = file
            .read(&mut buf)
            .with_context(|| format!("read {}", path.display()))?;
        if read == 0 {
            break;
        }
        buf[..read].hash(&mut hasher);
    }

    Ok(hasher.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn snapshot_diff_detects_created_modified_deleted() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("keep.txt"), "one").unwrap();
        fs::write(dir.path().join("delete.txt"), "bye").unwrap();

        let before = take_snapshot(dir.path(), &SnapshotOptions::default()).unwrap();
        fs::write(dir.path().join("keep.txt"), "two").unwrap();
        fs::remove_file(dir.path().join("delete.txt")).unwrap();
        fs::write(dir.path().join("new.txt"), "hello").unwrap();
        let after = take_snapshot(dir.path(), &SnapshotOptions::default()).unwrap();

        let changes = diff_snapshots(&before, &after);
        let kinds = changes
            .iter()
            .map(|change| (change.path.as_str(), &change.kind))
            .collect::<Vec<_>>();

        assert!(kinds.contains(&("keep.txt", &FileChangeKind::Modified)));
        assert!(kinds.contains(&("delete.txt", &FileChangeKind::Deleted)));
        assert!(kinds.contains(&("new.txt", &FileChangeKind::Created)));
    }

    #[test]
    fn build_and_cache_dirs_are_excluded_from_the_walk() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("real.txt"), "keep me").unwrap();
        for noisy in [
            ".build/ModuleCache",
            ".cargo-home/registry",
            ".npm-cache/_cacache",
            "DerivedData",
        ] {
            let sub = dir.path().join(noisy);
            fs::create_dir_all(&sub).unwrap();
            fs::write(sub.join("artifact.pcm"), "churn").unwrap();
        }

        let snapshot = take_snapshot(dir.path(), &SnapshotOptions::default()).unwrap();

        assert_eq!(snapshot.files.keys().collect::<Vec<_>>(), ["real.txt"]);
    }

    #[test]
    fn max_files_cap_truncates_the_walk() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..5 {
            fs::write(dir.path().join(format!("file-{i}.txt")), "x").unwrap();
        }

        let snapshot = take_snapshot(
            dir.path(),
            &SnapshotOptions {
                max_files: 3,
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(snapshot.files.len(), 3);
        assert!(snapshot.truncated);
    }

    #[test]
    fn shadow_total_budget_stops_copies_and_marks_truncated() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.txt"), vec![b'a'; 100]).unwrap();
        fs::write(dir.path().join("b.txt"), vec![b'b'; 100]).unwrap();
        fs::write(dir.path().join("c.txt"), vec![b'c'; 100]).unwrap();
        let shadow = tempfile::tempdir().unwrap();

        let snapshot = take_snapshot(
            dir.path(),
            &SnapshotOptions {
                shadow_dir: Some(shadow.path().to_path_buf()),
                shadow_total_limit_bytes: 250,
                ..Default::default()
            },
        )
        .unwrap();

        let copied = snapshot
            .files
            .values()
            .filter(|meta| meta.shadow_copied)
            .count();
        assert_eq!(copied, 2);
        assert!(snapshot.truncated);
    }

    #[test]
    fn shadow_copy_bookkeeping_is_not_a_content_change() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("same.txt"), "unchanged").unwrap();
        let shadow = tempfile::tempdir().unwrap();

        let before = take_snapshot(
            dir.path(),
            &SnapshotOptions {
                shadow_dir: Some(shadow.path().to_path_buf()),
                ..Default::default()
            },
        )
        .unwrap();
        let after = take_snapshot(dir.path(), &SnapshotOptions::default()).unwrap();

        assert!(diff_snapshots(&before, &after).is_empty());
    }

    #[test]
    fn capped_walk_does_not_invent_created_or_deleted_files() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["b.txt", "c.txt", "d.txt"] {
            fs::write(dir.path().join(name), name).unwrap();
        }
        let options = SnapshotOptions {
            max_files: 2,
            ..SnapshotOptions::default()
        };

        let before = take_snapshot(dir.path(), &options).unwrap();
        // A new file that sorts first pushes an untouched one past the cap.
        fs::write(dir.path().join("a.txt"), "new").unwrap();
        let after = take_snapshot(dir.path(), &options).unwrap();

        assert!(before.file_cap_hit && after.file_cap_hit);
        assert!(diff_snapshots(&before, &after).is_empty());
    }
}
