# aftlog

[![CI](https://github.com/sathwik-mamidi/aftlog/actions/workflows/ci.yml/badge.svg)](https://github.com/sathwik-mamidi/aftlog/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A local-first flight recorder for AI coding agent sessions.**

**[Website](https://sathwik-mamidi.github.io/aftlog/)**

`aftlog` records what a coding agent did, turns the activity into a readable
receipt, and prepares a conservative revert plan. It captures shell commands,
file changes (including untracked and ignored files), dependency-file changes,
and possible secret exposure across Claude Code, Codex, or any CLI launched
through its wrapper.

The recorder is observe-only. It does not block the agent, upload session data,
or replace a sandbox and version control.

> [!IMPORTANT]
> `aftlog` is an MVP. macOS is the currently validated platform. Linux should
> work through
> the same filesystem-watcher abstraction but is not yet regularly tested;
> Windows is not currently supported.

## What is aftlog?

Coding agents can edit files through tools, run commands that create ignored
artifacts, install packages, or touch sensitive configuration. Their native
transcripts are useful, but they do not always provide one cross-agent view of
the resulting working tree.

`aftlog` adds that missing after-action log:

- A live, filterable feed of tool activity and filesystem changes.
- Markdown, JSON, and standalone HTML reports for every finalized session.
- Git-aware diffs that separate pre-existing work from session changes.
- Snapshots for untracked and ignored files that Git cannot restore.
- Heuristic secret-risk and dependency-file findings, with known secret values
  redacted from rendered commands and findings.
- A two-step revert flow that shows the plan first, creates backups, and skips
  low-confidence changes unless you explicitly include them.

Everything is stored locally under `~/.aftlog` by default.

## Quick start

### Prerequisites

- A current stable Rust toolchain
- Git
- macOS for the currently tested experience
- Claude Code and/or Codex if you want automatic hook capture

### Install

From GitHub:

```bash
cargo install --git https://github.com/sathwik-mamidi/aftlog --locked
```

From a local checkout:

```bash
cargo install --path . --locked
```

Start the local daemon in a dedicated terminal:

```bash
aftlog daemon
```

The default listener is `http://127.0.0.1:8787`. Keep it bound to loopback;
the hook endpoint is intentionally unauthenticated because it is designed as a
local process boundary.

### Connect an agent

Preview the settings change before installing hooks:

```bash
aftlog install claude --dry-run
aftlog install codex --dry-run
```

Install one or both integrations:

```bash
aftlog install claude
aftlog install codex
```

The installer:

- Backs up an existing config before changing it.
- Merges only aftlog's handlers into `~/.claude/settings.json` or
  `$CODEX_HOME/hooks.json` (normally `~/.codex/hooks.json`).
- Copies the running binary to `~/.aftlog/bin/aftlog` so hooks keep working
  after a Cargo build directory is cleaned.

Codex requires new or changed command hooks to be reviewed and trusted. Open
`/hooks` in Codex after installation and approve the aftlog definitions. See
the official [Codex hooks documentation](https://developers.openai.com/codex/hooks)
and [Claude Code hooks reference](https://code.claude.com/docs/en/hooks) for the
underlying lifecycle behavior.

Run a preflight check:

```bash
aftlog doctor
aftlog status
```

### Record any CLI command

Automatic hooks are optional. The wrapper can record any child process:

```bash
aftlog record -- codex
aftlog record -- claude
aftlog record -- cargo test
```

In a Git repository, wrapper recording requires a clean working tree by
default. Use `--allow-dirty` only when you have reviewed the lower-confidence
tradeoff:

```bash
aftlog record --allow-dirty -- codex
```

## Review a session

Follow the cross-session feed:

```bash
aftlog tail
aftlog tail --commands
aftlog tail --risk
aftlog tail --session S2
```

Locate the latest report and inspect its revert plan:

```bash
aftlog report last
aftlog revert-plan last
```

Each session directory contains the main outputs below:

| Artifact | Purpose |
| --- | --- |
| `summary.md` | Human-readable activity receipt |
| `report.html` | Standalone visual report |
| `report.json` | Structured report for tooling |
| `events.jsonl` | Normalized event stream |
| `raw-events.jsonl` | Original hook payloads |
| `session.diff` | Changes relative to the session baseline |
| `revert.patch` | Conservative reverse patch for tracked files |
| `restore-plan.json` | Restore actions for files outside Git coverage |

## Revert a session

Revert is deliberately a separate, explicit action:

```bash
aftlog revert-plan last
aftlog revert last --confirm
```

The default revert excludes low-confidence changes because they may be edits
made concurrently by you or another session. Include them only after reviewing
the report:

```bash
aftlog revert last --confirm --include-low-confidence
```

For Git-backed sessions, aftlog creates a backup branch and saves a pre-revert
working-tree patch before applying its generated patch. Untracked files are
backed up separately before restore actions run. Each revert run writes its
backups under a new timestamp, so running revert again never overwrites an
earlier backup.

This is a recovery aid, not a guarantee. Files larger than 1 MiB are not
shadow-copied, snapshot walks are capped, excluded build/cache directories are
not reverted, and later changes can make a patch conflict. Always read the
plan.

## Privacy and security model

- Session data stays on the machine unless you move or publish it.
- `AFTLOG_HOME` can override the default `~/.aftlog` storage directory.
- Raw hook payloads and agent transcripts can contain prompts, paths, command
  output, or secrets. Protect the aftlog data directory like other development
  logs.
- Secret detection is heuristic. A clean report does not prove that no secret
  was exposed, and a finding can be a false positive.
- The daemon should remain on `127.0.0.1`; do not expose it to an untrusted
  network.
- aftlog observes activity after hooks are installed. It is not a permission
  system, policy engine, antivirus, or complete forensic recorder.

Please report security issues through the process in [SECURITY.md](SECURITY.md).

## Current scope

Implemented:

- Claude Code and Codex user-level hook installation
- Wrapper capture for arbitrary CLI agents and commands
- Live session feed with risk and command filters
- Filesystem snapshots, change confidence, Git baselines, and local reports
- Secret-candidate and dependency-file scanning
- Backup-first, review-first revert flow

Not yet complete:

- First-class Cursor hook installation
- Reliable network endpoint capture
- Historical session-log import (`scan-sessions` is currently a placeholder)
- Regular Linux CI and Windows support

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the contribution workflow. Bug
reports and focused pull requests are welcome, especially around hook schema
coverage, cross-platform filesystem behavior, report correctness, and safe
revert edge cases.

## Uninstall hooks

```bash
aftlog uninstall claude --dry-run
aftlog uninstall codex --dry-run
aftlog uninstall claude
aftlog uninstall codex
```

Uninstalling hooks does not delete `~/.aftlog` session data.

## License

aftlog is available under the [MIT License](LICENSE).
