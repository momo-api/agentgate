mod ai_judge;
mod audit;
mod config;
mod daemon;
mod ebpf_shield;
mod feeds;
mod guard;
mod net_monitor;
mod policy;
mod proc_tree;
mod protect;
mod proxy;
mod quarantine;
mod rules;
mod sandbox;
mod scanner;
mod ui;
mod update;
mod yara_engine;

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "agentgate",
    version,
    about = "AI-era Huorong-style local security gatekeeper (eBPF LSM, YARA-X, Threat Feeds, Net Control, Quarantine, MCP Proxy)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a Skill, MCP server, binary, or repository (static + YAML + YARA-X + Hash DB + AI + optional ClamAV)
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
        /// Also scan via optional ClamAV companion engine (clamdscan/clamscan)
        #[arg(long)]
        clamav: bool,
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
        #[arg(long)]
        save_baseline: bool,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        notify: bool,
    },
    /// Run an untrusted command or MCP server inside a zero-trust sandbox (bubblewrap / sandbox-exec)
    Run {
        #[arg(long, default_value_t = true)]
        sandbox: bool,
        #[arg(long)]
        net_none: bool,
        #[arg(long)]
        workdir: Option<PathBuf>,
        #[arg(long)]
        ro: bool,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Wrap a stdio MCP server with ETDI schema SHA-256 pinning, poisoning guard & secret redaction
    Proxy {
        #[arg(long)]
        pin: PathBuf,
        #[arg(long)]
        audit_log: Option<PathBuf>,
        #[arg(long, default_value_t = true)]
        strict: bool,
        #[arg(long, default_value_t = true)]
        redact_secrets: bool,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Inspect, wrap, or revert local AI client MCP configs behind AgentGate ETDI proxy
    Protect {
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        revert: bool,
        #[arg(long)]
        status: bool,
        #[arg(long)]
        client: Option<String>,
        #[arg(long)]
        repin: Option<String>,
        #[arg(long)]
        exclude: Option<String>,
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
    /// Sync and inspect live open-source malware SHA-256, C2 IP, and YARA threat-intel feeds
    Feed {
        #[command(subcommand)]
        action: FeedAction,
    },
    /// Inspect live outbound TCP connections with process-tree lineage and C2 classification
    Net {
        #[arg(long)]
        json: bool,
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
    /// Run real-time file/network/execution guard (user-space inotify+net or root fanotify)
    Guard {
        #[arg(long, default_value = "user")]
        mode: String,
    },
    /// Check status or run CO-RE eBPF LSM kernel credential vault & 32K C2 egress shield
    Shield {
        #[arg(long)]
        bpf_obj: Option<PathBuf>,
        #[arg(long)]
        mode: Option<String>,
        #[arg(long)]
        status: bool,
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
        #[arg(long, default_value_t = 17654)]
        port: u16,
    },
    /// Check GitHub Releases and perform SHA-256 verified self-update
    Update {
        /// Only check if a newer version is available
        #[arg(long)]
        check: bool,
        /// Reinstall the latest release even if already on the same version
        #[arg(long)]
        force: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum RulesAction {
    List {
        #[arg(long)]
        json: bool,
    },
    Validate {
        path: PathBuf,
    },
    Init,
}

#[derive(Subcommand)]
enum YaraAction {
    List {
        #[arg(long)]
        json: bool,
    },
    Validate {
        path: PathBuf,
    },
}

#[derive(Subcommand)]
enum FeedAction {
    Update {
        #[arg(long)]
        json: bool,
    },
    Status {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum QuarantineAction {
    List {
        #[arg(long)]
        json: bool,
    },
    Add {
        path: PathBuf,
        #[arg(long, default_value = "MANUAL")]
        rule_id: String,
        #[arg(long, default_value = "Manually quarantined")]
        reason: String,
    },
    Restore {
        id: String,
    },
    Delete {
        id: String,
    },
}

#[derive(Subcommand)]
enum PolicyAction {
    Show {
        #[arg(long)]
        json: bool,
    },
    TrustBin {
        binary: String,
    },
    BlockIp {
        ip: String,
    },
    Mode {
        mode: String,
    },
    Reset,
}

#[derive(Subcommand)]
enum DaemonAction {
    Install {
        #[arg(long, default_value_t = 17654)]
        port: u16,
        #[arg(long, default_value_t = 10)]
        interval_min: u32,
    },
    Uninstall,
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
            clamav,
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
                clamav,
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
            repin,
            exclude,
            json,
        } => protect::run_protect(
            apply,
            revert,
            repin.as_deref(),
            client.as_deref(),
            exclude.as_deref(),
            json,
        ),
        Commands::Rules { action } => match action {
            RulesAction::List { json } => rules::run_rules_list(json),
            RulesAction::Validate { path } => rules::run_rules_validate(&path),
            RulesAction::Init => rules::run_rules_init(),
        },
        Commands::Yara { action } => match action {
            YaraAction::List { json } => yara_engine::run_yara_list(json),
            YaraAction::Validate { path } => yara_engine::run_yara_validate(&path),
        },
        Commands::Feed { action } => match action {
            FeedAction::Update { json } => feeds::run_feed_update(json),
            FeedAction::Status { json } => feeds::run_feed_status(json),
        },
        Commands::Net { json } => net_monitor::run_net_list(json),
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
        Commands::Update { check, force, json } => update::run_update(check, force, json),
    }
}
