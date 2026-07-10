mod cli;
mod daemon;
mod events;
mod gc;
mod git;
mod hook_client;
mod install;
mod report;
mod scanner;
mod session;
mod snapshot;
mod storage;

use anyhow::Result;
use clap::Parser;
use cli::{Cli, Command};

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Daemon { addr, full_summary } => daemon::run(addr, full_summary).await,
        Command::Install {
            agent,
            dry_run,
            daemon_url,
        } => install::install(agent, dry_run, &daemon_url),
        Command::Uninstall { agent, dry_run } => install::uninstall(agent, dry_run),
        Command::Status => session::status().await,
        Command::Tail {
            session,
            risk,
            commands,
        } => session::tail(session, risk, commands),
        Command::Doctor => session::doctor().await,
        Command::HookShim { agent, daemon_url } => hook_client::run(agent, &daemon_url),
        Command::Record {
            allow_dirty,
            command,
        } => session::record(command, allow_dirty).await,
        Command::Report { target } => report::show_report_target(Some(target.as_str())),
        Command::RevertPlan { target } => report::show_revert_plan(Some(target.as_str())),
        Command::Revert {
            target,
            confirm,
            include_low_confidence,
        } => report::apply_revert(Some(target.as_str()), confirm, include_low_confidence),
        Command::ScanSessions => session::scan_sessions(),
    }
}
