use anyhow::{anyhow, Context, Result};
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};

use crate::cli::InstallAgent;
use crate::storage;

const SESSION_START_HOOK_TIMEOUT_SECS: u64 = 8;

pub fn install(agent: InstallAgent, dry_run: bool, daemon_url: &str) -> Result<()> {
    match agent {
        InstallAgent::Claude => install_json_hooks(
            "claude",
            claude_settings_path(),
            claude_hook_additions(&hook_command("claude", daemon_url, dry_run)?),
            dry_run,
        ),
        InstallAgent::Codex => install_json_hooks(
            "codex",
            codex_hooks_path(),
            codex_hook_additions(&hook_command("codex", daemon_url, dry_run)?),
            dry_run,
        ),
    }
}

pub fn uninstall(agent: InstallAgent, dry_run: bool) -> Result<()> {
    let agent = agent.as_str();
    let path = match agent {
        "claude" => claude_settings_path(),
        "codex" => codex_hooks_path(),
        _ => return Err(anyhow!("unsupported agent {agent}")),
    };

    let original = read_json_or_empty(&path)?;
    let mut next = original.clone();
    let removed = remove_aftlog_hooks(&mut next, agent);
    if removed == 0 {
        println!("{agent}: no aftlog hooks found in {}", path.display());
        return Ok(());
    }

    show_diff(&path, &original, &next)?;
    if dry_run {
        println!("dry-run: not writing {}", path.display());
        return Ok(());
    }

    backup_config(agent, &path)?;
    write_json(&path, &next)?;
    println!("{agent}: removed {removed} aftlog hook handler(s)");
    Ok(())
}

pub fn is_installed(agent: &str) -> Result<bool> {
    let path = match agent {
        "claude" => claude_settings_path(),
        "codex" => codex_hooks_path(),
        _ => return Ok(false),
    };
    if !path.exists() {
        return Ok(false);
    }
    let value = read_json_or_empty(&path)?;
    Ok(contains_aftlog_hook(&value, agent))
}

fn install_json_hooks(agent: &str, path: PathBuf, additions: Value, dry_run: bool) -> Result<()> {
    let original = read_json_or_empty(&path)?;
    let mut next = original.clone();
    let changed = merge_hook_additions(&mut next, additions, agent);
    if changed == 0 {
        println!(
            "{agent}: aftlog hooks already installed in {}",
            path.display()
        );
        return Ok(());
    }

    show_diff(&path, &original, &next)?;
    if dry_run {
        println!("dry-run: not writing {}", path.display());
        return Ok(());
    }

    backup_config(agent, &path)?;
    write_json(&path, &next)?;
    println!(
        "{agent}: installed/refreshed {changed} aftlog hook group(s) in {}",
        path.display()
    );
    Ok(())
}

fn claude_settings_path() -> PathBuf {
    storage::user_home().join(".claude").join("settings.json")
}

fn codex_hooks_path() -> PathBuf {
    std::env::var_os("CODEX_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| storage::user_home().join(".codex"))
        .join("hooks.json")
}

fn hook_command(agent: &str, daemon_url: &str, dry_run: bool) -> Result<String> {
    // Reference a stable copy of the binary, not the build path that produced
    // it: a `cargo clean` must not break every installed hook.
    let exe = if dry_run {
        installed_binary_path()
    } else {
        ensure_stable_binary()?
    };
    Ok(format!(
        "{} hook-shim --agent {agent} --daemon-url {}",
        shell_quote(&exe.to_string_lossy()),
        shell_quote(daemon_url)
    ))
}

fn installed_binary_path() -> PathBuf {
    storage::aftlog_home().join("bin").join("aftlog")
}

fn ensure_stable_binary() -> Result<PathBuf> {
    let current = std::env::current_exe().context("resolve current executable")?;
    let target = installed_binary_path();
    // Compare resolved paths too: when aftlog is run through a symlink to the
    // installed copy, unlinking the target would delete the running binary.
    let same_file = matches!(
        (current.canonicalize(), target.canonicalize()),
        (Ok(a), Ok(b)) if a == b
    );
    if current == target || same_file {
        return Ok(target);
    }
    if let Some(parent) = target.parent() {
        storage::ensure_dir(parent)?;
    }
    // Unlink first so running shims keep their old inode.
    let _ = fs::remove_file(&target);
    fs::copy(&current, &target).with_context(|| format!("copy binary to {}", target.display()))?;
    // macOS scans a new executable on first launch (~0.6s measured), enough
    // to blow a 1s hook timeout; pay that here instead of on the first hook.
    let _ = std::process::Command::new(&target)
        .arg("--help")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    println!("installed binary: {}", target.display());
    Ok(target)
}

// No matchers anywhere: an observe-only recorder wants every source/reason,
// including values vendors add later.
fn claude_hook_additions(command: &str) -> Value {
    json!({
        "hooks": {
            "SessionStart": [{
                "hooks": [session_start_hook(command)]
            }],
            "UserPromptSubmit": [{
                "hooks": [command_hook(command, "aftlog: recording prompt")]
            }],
            "PreToolUse": [{
                "hooks": [command_hook(command, "aftlog: recording tool start")]
            }],
            "PostToolUse": [{
                "hooks": [command_hook(command, "aftlog: recording tool result")]
            }],
            "Stop": [{
                "hooks": [command_hook(command, "aftlog: recording turn stop")]
            }],
            "SessionEnd": [{
                "hooks": [command_hook(command, "aftlog: finalizing session")]
            }]
        }
    })
}

fn codex_hook_additions(command: &str) -> Value {
    json!({
        "hooks": {
            "SessionStart": [{
                "hooks": [session_start_hook(command)]
            }],
            "UserPromptSubmit": [{
                "hooks": [command_hook(command, "aftlog: recording prompt")]
            }],
            "PreToolUse": [{
                "hooks": [command_hook(command, "aftlog: recording tool start")]
            }],
            "PostToolUse": [{
                "hooks": [command_hook(command, "aftlog: recording tool result")]
            }],
            "Stop": [{
                "hooks": [command_hook(command, "aftlog: finalizing turn")]
            }]
        }
    })
}

fn command_hook(command: &str, status: &str) -> Value {
    command_hook_with_timeout(command, status, 1)
}

fn session_start_hook(command: &str) -> Value {
    command_hook_with_timeout(
        command,
        "aftlog: starting session recorder",
        SESSION_START_HOOK_TIMEOUT_SECS,
    )
}

// SessionStart uses a longer outer timeout than the shim's internal wait. The
// daemon may need a few seconds to baseline a large cwd, and the shim can make
// one retry without Codex/Claude showing a hook-timeout failure.
fn command_hook_with_timeout(command: &str, status: &str, timeout_secs: u64) -> Value {
    json!({
        "type": "command",
        "command": command,
        "timeout": timeout_secs,
        "statusMessage": status
    })
}

fn merge_hook_additions(root: &mut Value, additions: Value, agent: &str) -> usize {
    ensure_object(root);
    let hooks = root
        .as_object_mut()
        .unwrap()
        .entry("hooks")
        .or_insert_with(|| Value::Object(Map::new()));
    ensure_object(hooks);

    let Some(addition_hooks) = additions.get("hooks").and_then(Value::as_object) else {
        return 0;
    };

    let mut changed = 0;
    for (event, groups) in addition_hooks {
        let event_groups = hooks
            .as_object_mut()
            .unwrap()
            .entry(event)
            .or_insert_with(|| Value::Array(Vec::new()));
        if !event_groups.is_array() {
            continue;
        }

        let Some(groups) = groups.as_array() else {
            continue;
        };

        let mut next_groups = event_groups.as_array().cloned().unwrap_or_default();
        let before = next_groups.clone();
        remove_aftlog_from_groups(&mut next_groups, agent);
        next_groups.extend(groups.iter().cloned());
        if next_groups != before {
            *event_groups = Value::Array(next_groups);
            changed += groups.len();
        }
    }
    changed
}

fn remove_aftlog_hooks(root: &mut Value, agent: &str) -> usize {
    let Some(hooks) = root.get_mut("hooks").and_then(Value::as_object_mut) else {
        return 0;
    };

    let mut removed = 0;
    let events = hooks.keys().cloned().collect::<Vec<_>>();
    for event in events {
        let Some(groups) = hooks.get_mut(&event).and_then(Value::as_array_mut) else {
            continue;
        };
        removed += remove_aftlog_from_groups(groups, agent);
        if groups.is_empty() {
            hooks.remove(&event);
        }
    }

    removed
}

fn remove_aftlog_from_groups(groups: &mut Vec<Value>, agent: &str) -> usize {
    let mut removed = 0;
    for group in groups.iter_mut() {
        let Some(handlers) = group.get_mut("hooks").and_then(Value::as_array_mut) else {
            continue;
        };
        let before = handlers.len();
        handlers.retain(|handler| !handler_is_aftlog_agent(handler, agent));
        removed += before.saturating_sub(handlers.len());
    }
    groups.retain(|group| {
        group
            .get("hooks")
            .and_then(Value::as_array)
            .map(|handlers| !handlers.is_empty())
            .unwrap_or(true)
    });
    removed
}

fn contains_aftlog_hook(value: &Value, agent: &str) -> bool {
    match value {
        Value::Array(values) => values
            .iter()
            .any(|value| contains_aftlog_hook(value, agent)),
        Value::Object(map) => {
            handler_is_aftlog_agent(value, agent)
                || map.values().any(|value| contains_aftlog_hook(value, agent))
        }
        _ => false,
    }
}

fn handler_is_aftlog_agent(handler: &Value, agent: &str) -> bool {
    handler
        .get("command")
        .and_then(Value::as_str)
        .map(|command| {
            command.contains("hook-shim")
                && command.contains("aftlog")
                && command.contains(&format!("--agent {agent}"))
        })
        .unwrap_or(false)
}

fn ensure_object(value: &mut Value) {
    if !value.is_object() {
        *value = Value::Object(Map::new());
    }
}

fn read_json_or_empty(path: &Path) -> Result<Value> {
    if !path.exists() {
        return Ok(Value::Object(Map::new()));
    }
    let data = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_slice(&data).with_context(|| format!("parse {}", path.display()))
}

fn write_json(path: &Path, value: &Value) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    let data = serde_json::to_vec_pretty(value).context("serialize config JSON")?;
    fs::write(path, data).with_context(|| format!("write {}", path.display()))
}

fn backup_config(agent: &str, path: &Path) -> Result<Option<PathBuf>> {
    if !path.exists() {
        return Ok(None);
    }
    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("config.json");
    let backup_dir = storage::config_backups_dir()
        .join(agent)
        .join(storage::timestamp_for_path(storage::now()));
    storage::ensure_dir(&backup_dir)?;
    let backup = backup_dir.join(filename);
    fs::copy(path, &backup)
        .with_context(|| format!("backup {} to {}", path.display(), backup.display()))?;
    println!("backup: {}", backup.display());
    Ok(Some(backup))
}

fn show_diff(path: &Path, original: &Value, next: &Value) -> Result<()> {
    let before = serde_json::to_string_pretty(original).context("serialize original")?;
    let after = serde_json::to_string_pretty(next).context("serialize updated")?;
    println!("config: {}", path.display());
    println!("diff:");
    for line in diff_lines(&before, &after) {
        println!("{line}");
    }
    Ok(())
}

fn diff_lines(before: &str, after: &str) -> Vec<String> {
    let before_lines = before.lines().collect::<Vec<_>>();
    let after_lines = after.lines().collect::<Vec<_>>();
    if before_lines == after_lines {
        return vec!["  no changes".to_string()];
    }

    let mut lines = Vec::new();
    lines.push("--- before".to_string());
    lines.push("+++ after".to_string());
    let max = before_lines.len().max(after_lines.len());
    for index in 0..max {
        match (before_lines.get(index), after_lines.get(index)) {
            (Some(left), Some(right)) if left == right => lines.push(format!("  {left}")),
            (Some(left), Some(right)) => {
                lines.push(format!("- {left}"));
                lines.push(format!("+ {right}"));
            }
            (Some(left), None) => lines.push(format!("- {left}")),
            (None, Some(right)) => lines.push(format!("+ {right}")),
            (None, None) => {}
        }
    }
    lines
}

fn shell_quote(value: &str) -> String {
    if value
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '/' | '.' | '_' | '-' | ':' | '='))
    {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}
