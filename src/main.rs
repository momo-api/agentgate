mod audit;
mod config;
mod daemon;
mod protect;
mod proxy;
mod rules;
mod sandbox;
mod scanner;
mod ui;

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "agentgate",
    version,
    about = "Local-first AI developer security gatekeeper (OWASP MCP & ASI Top 10)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a Skill, MCP server, or repository before installing
    Scan {
        /// Target file or directory to scan
        path: PathBuf,
        /// Emit machine-readable JSON report
        #[arg(long)]
        json: bool,
        /// Additional YAML rules file or directory to hot-load
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Enable LLM semantic audit via an OpenAI-compatible endpoint
        #[arg(long)]
        ai: bool,
        /// OpenAI-compatible chat completions URL (env: AGENTGATE_AI_URL)
        #[arg(long)]
        ai_url: Option<String>,
        /// Model ID for semantic audit (env: AGENTGATE_AI_MODEL)
        #[arg(long)]
        ai_model: Option<String>,
        /// API key for semantic audit endpoint (env: AGENTGATE_AI_KEY or OPENAI_API_KEY)
        #[arg(long)]
        ai_key: Option<String>,
    },
    /// Audit local AI configs, SSH hygiene, persistence, and GPU miner anomalies
    Audit {
        /// Save current AI config & autostart SHA-256 hashes as trusted baseline
        #[arg(long)]
        save_baseline: bool,
        /// Emit machine-readable JSON report
        #[arg(long)]
        json: bool,
        /// Send desktop notification and log alert when verdict is WARN/ALERT
        #[arg(long)]
        notify: bool,
    },
    /// Run an untrusted command or MCP server inside a zero-trust sandbox (bubblewrap / sandbox-exec)
    Run {
        /// Enable sandbox isolation
        #[arg(long, default_value_t = true)]
        sandbox: bool,
        /// Disable all network access inside the sandbox
        #[arg(long)]
        net_none: bool,
        /// Workspace directory to expose inside the sandbox (defaults to current dir)
        #[arg(long)]
        workdir: Option<PathBuf>,
        /// Mount workspace read-only instead of read-write
        #[arg(long)]
        ro: bool,
        /// Command and arguments to execute (after --)
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Wrap a stdio MCP server with ETDI schema SHA-256 pinning, poisoning guard & secret redaction
    Proxy {
        /// Path to the JSON file storing pinned tool schema hashes
        #[arg(long)]
        pin: PathBuf,
        /// Optional JSONL audit log path (defaults to ~/.config/agentgate/audit.jsonl)
        #[arg(long)]
        audit_log: Option<PathBuf>,
        /// Strict mode: block tools/list responses on poisoning or schema drift
        #[arg(long, default_value_t = true)]
        strict: bool,
        /// Redact API keys and private key headers in outbound client->MCP payloads (MCP01)
        #[arg(long, default_value_t = true)]
        redact_secrets: bool,
        /// Target stdio MCP command and arguments (after --)
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Inspect, wrap, or revert local AI client MCP configs behind AgentGate ETDI proxy
    Protect {
        /// Wrap unprotected stdio MCP servers with backups in ~/.config/agentgate/backups/
        #[arg(long)]
        apply: bool,
        /// Revert wrapped MCP servers back to their original commands
        #[arg(long)]
        revert: bool,
        /// Display current MCP protection matrix (default action)
        #[arg(long)]
        status: bool,
        /// Filter to a single client (e.g. claude-desktop, claude-code, antigravity, cursor)
        #[arg(long)]
        client: Option<String>,
        /// Comma-separated MCP server names to skip when applying protection
        #[arg(long)]
        exclude: Option<String>,
        /// Emit machine-readable JSON report
        #[arg(long)]
        json: bool,
    },
    /// Manage built-in and hot-reloadable YAML threat rules
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },
    /// Manage background Cockpit UI & periodic Host Sentinel daemon (systemd / launchd)
    Daemon {
        #[command(subcommand)]
        action: DaemonAction,
    },
    /// Launch the lightweight local Web Security Cockpit on 127.0.0.1
    Ui {
        /// Local port to bind on 127.0.0.1
        #[arg(long, default_value_t = 17654)]
        port: u16,
    },
}

#[derive(Subcommand)]
enum RulesAction {
    /// List all active built-in and custom YAML rules
    List {
        /// Emit machine-readable JSON list
        #[arg(long)]
        json: bool,
    },
    /// Validate a YAML rule file or directory
    Validate {
        /// Path to YAML file or directory
        path: PathBuf,
    },
    /// Create ~/.config/agentgate/rules/ with a sample custom YAML rule file
    Init,
}

#[derive(Subcommand)]
enum DaemonAction {
    /// Install and start Cockpit UI + periodic Host Sentinel audit timer
    Install {
        /// Local Cockpit UI port
        #[arg(long, default_value_t = 17654)]
        port: u16,
        /// Audit interval in minutes
        #[arg(long, default_value_t = 10)]
        interval_min: u32,
    },
    /// Stop and remove AgentGate background daemon units
    Uninstall,
    /// Show status of AgentGate background daemon units
    Status,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Scan {
            path,
            json,
            rules,
            ai,
            ai_url,
            ai_model,
            ai_key,
        } => {
            let ai_cfg = if ai {
                Some(config::resolve_ai_config(ai_url, ai_model, ai_key))
            } else {
                None
            };
            scanner::run_scan(&path, json, ai_cfg.as_ref(), rules.as_deref())
        }
        Commands::Audit {
            save_baseline,
            json,
            notify,
        } => audit::run_audit(save_baseline, json, notify),
        Commands::Run {
            sandbox: _,
            net_none,
            workdir,
            ro,
            cmd,
        } => sandbox::run_sandboxed(workdir, ro, net_none, &cmd),
        Commands::Proxy {
            pin,
            audit_log,
            strict,
            redact_secrets,
            cmd,
        } => proxy::run_proxy(&pin, audit_log.as_deref(), strict, redact_secrets, &cmd),
        Commands::Protect {
            apply,
            revert,
            status: _,
            client,
            exclude,
            json,
        } => protect::run_protect(apply, revert, client.as_deref(), exclude.as_deref(), json),
        Commands::Rules { action } => match action {
            RulesAction::List { json } => rules::run_rules_list(json),
            RulesAction::Validate { path } => rules::run_rules_validate(&path),
            RulesAction::Init => rules::run_rules_init(),
        },
        Commands::Daemon { action } => match action {
            DaemonAction::Install { port, interval_min } => {
                daemon::install_daemon(port, interval_min)
            }
            DaemonAction::Uninstall => daemon::uninstall_daemon(),
            DaemonAction::Status => daemon::status_daemon(),
        },
        Commands::Ui { port } => ui::run_ui(port),
    }
}
