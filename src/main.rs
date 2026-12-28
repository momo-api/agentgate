mod audit;
mod config;
mod daemon;
mod ebpf_shield;
mod guard;
mod policy;
mod proc_tree;
mod protect;
mod proxy;
mod quarantine;
mod rules;
mod sandbox;
mod scanner;
mod ui;
mod yara_engine;

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "agentgate",
    version,
    about = "AI-era Huorong-style local security gatekeeper (eBPF LSM, YARA-X, Quarantine, MCP Proxy, Sandbox)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a Skill, MCP server, binary, or repository (static + YAML + YARA-X + optional AI)
    Scan {
        /// Target file or directory to scan
        path: PathBuf,
        /// Emit machine-readable JSON report
        #[arg(long)]
        json: bool,
        /// Additional YAML rules file or directory to hot-load
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Additional YARA-X (.yar/.yara) file or directory to compile
        #[arg(long)]
        yara: Option<PathBuf>,
        /// Automatically quarantine files triggering CRITICAL findings
        #[arg(long)]
        quarantine: bool,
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
    /// Manage VirusTotal YARA-X binary & script signature engine
    Yara {
        #[command(subcommand)]
        action: YaraAction,
    },
    /// Manage XOR-neutralized Quarantine Vault
    Quarantine {
        #[command(subcommand)]
        action: QuarantineAction,
    },
    /// Manage Huorong-style HIPS protected vault paths, trusted binaries & IP blocks
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    /// Run real-time file/execution guard (user-space inotify or root fanotify)
    Guard {
        /// Guard mode: 'user' (unprivileged inotify + YARA-X) or 'fanotify' (root pre-exec)
        #[arg(long, default_value = "user")]
        mode: String,
    },
    /// Check status or run CO-RE eBPF LSM kernel credential vault & egress shield
    Shield {
        /// Custom path to compiled agentgate_lsm.bpf.o
        #[arg(long)]
        bpf_obj: Option<PathBuf>,
        /// Override HIPS enforcement mode (enforce | monitor)
        #[arg(long)]
        mode: Option<String>,
        /// Show unprivileged kernel & daemon readiness status
        #[arg(long)]
        status: bool,
        /// Emit machine-readable JSON status
        #[arg(long)]
        json: bool,
    },
    /// Manage background Cockpit UI, Guard, Tray & Sentinel daemon (systemd / launchd)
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
        #[arg(long)]
        json: bool,
    },
    /// Validate a YAML rule file or directory
    Validate { path: PathBuf },
    /// Create ~/.config/agentgate/rules/ with a sample custom YAML rule file
    Init,
}

#[derive(Subcommand)]
enum YaraAction {
    /// List compiled YARA-X signatures
    List {
        #[arg(long)]
        json: bool,
    },
    /// Validate a .yar/.yara file or directory
    Validate { path: PathBuf },
}

#[derive(Subcommand)]
enum QuarantineAction {
    /// List quarantined items
    List {
        #[arg(long)]
        json: bool,
    },
    /// Manually quarantine a suspicious file
    Add {
        path: PathBuf,
        #[arg(long, default_value = "MANUAL")]
        rule_id: String,
        #[arg(long, default_value = "Manually quarantined")]
        reason: String,
    },
    /// Restore a quarantined file to its original path
    Restore { id: String },
    /// Securely delete a quarantined item from the vault
    Delete { id: String },
}

#[derive(Subcommand)]
enum PolicyAction {
    /// Show current HIPS policy
    Show {
        #[arg(long)]
        json: bool,
    },
    /// Allowlist a binary name in trusted_binaries
    TrustBin { binary: String },
    /// Add an IPv4 address to kernel eBPF BLOCKED_IPV4 denylist
    BlockIp { ip: String },
    /// Switch enforcement mode (enforce | monitor)
    Mode { mode: String },
    /// Reset policy to defaults
    Reset,
}

#[derive(Subcommand)]
enum DaemonAction {
    /// Install and start Cockpit UI, Guard, Tray Popup & periodic Host Sentinel timer
    Install {
        #[arg(long, default_value_t = 17654)]
        port: u16,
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
            yara,
            quarantine,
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
            scanner::run_scan(
                &path,
                json,
                ai_cfg.as_ref(),
                rules.as_deref(),
                yara.as_deref(),
                quarantine,
            )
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
        Commands::Yara { action } => match action {
            YaraAction::List { json } => yara_engine::run_yara_list(json),
            YaraAction::Validate { path } => yara_engine::run_yara_validate(&path),
        },
        Commands::Quarantine { action } => match action {
            QuarantineAction::List { json } => quarantine::run_quarantine_list(json),
            QuarantineAction::Add {
                path,
                rule_id,
                reason,
            } => quarantine::run_quarantine_add(&path, &rule_id, &reason),
            QuarantineAction::Restore { id } => quarantine::run_quarantine_restore(&id),
            QuarantineAction::Delete { id } => quarantine::run_quarantine_delete(&id),
        },
        Commands::Policy { action } => match action {
            PolicyAction::Show { json } => policy::run_policy_show(json),
            PolicyAction::TrustBin { binary } => policy::run_policy_trust(&binary),
            PolicyAction::BlockIp { ip } => policy::run_policy_block_ip(&ip),
            PolicyAction::Mode { mode } => policy::run_policy_mode(&mode),
            PolicyAction::Reset => policy::run_policy_reset(),
        },
        Commands::Guard { mode } => guard::run_guard(&mode),
        Commands::Shield {
            bpf_obj,
            mode,
            status,
            json,
        } => {
            if status || json {
                ebpf_shield::print_shield_status(bpf_obj.as_deref(), json)
            } else {
                ebpf_shield::run_shield_daemon(bpf_obj.as_deref(), mode.as_deref())
            }
        }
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
