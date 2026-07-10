use clap::{Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(name = "aftlog")]
#[command(about = "Local-first flight recorder for AI coding agent sessions")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the local hook listener daemon.
    Daemon {
        #[arg(long, default_value = "127.0.0.1:8787")]
        addr: String,
        /// Print the entire summary.md when a session finalizes (default is a
        /// compact receipt).
        #[arg(long)]
        full_summary: bool,
    },

    /// Install observe-only hooks for an agent.
    Install {
        #[arg(value_enum)]
        agent: InstallAgent,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        daemon_url: String,
    },

    /// Remove aftlog hooks for an agent.
    Uninstall {
        #[arg(value_enum)]
        agent: InstallAgent,
        #[arg(long)]
        dry_run: bool,
    },

    /// Show daemon, hook, and recent-session status.
    Status,

    /// Follow the live session feed (works when the daemon runs in the background).
    Tail {
        /// Only lines for this session alias (e.g. S2) or session id.
        #[arg(long)]
        session: Option<String>,
        /// Only risk-tagged lines ([!destructive], [!sensitive], [!secret-risk], …).
        #[arg(long)]
        risk: bool,
        /// Only command lines.
        #[arg(long)]
        commands: bool,
    },

    /// Run preflight checks.
    Doctor,

    /// Fail-open command hook used by installed agent hooks.
    #[command(hide = true)]
    HookShim {
        #[arg(long, value_enum)]
        agent: HookAgent,
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        daemon_url: String,
    },

    /// Run a CLI agent under aftlog supervision.
    #[command(alias = "run")]
    Record {
        #[arg(long)]
        allow_dirty: bool,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        command: Vec<String>,
    },

    /// Show the HTML report path for a session.
    Report {
        #[arg(default_value = "last")]
        target: String,
    },

    /// Print the revert plan for a session. Does not mutate files.
    RevertPlan {
        #[arg(default_value = "last")]
        target: String,
    },

    /// Apply a generated revert plan. Requires --confirm.
    Revert {
        #[arg(default_value = "last")]
        target: String,
        #[arg(long)]
        confirm: bool,
        #[arg(long)]
        include_low_confidence: bool,
    },

    /// Ingest existing agent session logs. Placeholder in v0.
    ScanSessions,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum InstallAgent {
    Claude,
    Codex,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum HookAgent {
    Claude,
    Codex,
    Cursor,
    Wrapper,
}

impl InstallAgent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
        }
    }
}

impl HookAgent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Cursor => "cursor",
            Self::Wrapper => "wrapper",
        }
    }
}
