use crate::config;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetRule {
    pub binary: String,
    pub target: String,
    pub action: String, // ALLOW | BLOCK
}

fn default_trusted_net_binaries() -> Vec<String> {
    [
        "chrome",
        "chromium",
        "firefox",
        "antigravity",
        "antigravity-app",
        "language_server",
        "clash-verge",
        "verge-mihomo",
        "mihomo",
        "telegram-deskto",
        "ssh",
        "git",
        "git-remote-http",
        "git-remote-https",
        "cargo",
        "rustc",
        "python3",
        "node",
        "go",
        "npm",
        "pnpm",
        "uv",
        "colab",
        "ChatGPT",
        "gh",
        "dockerd",
        "containerd",
        "systemd-resolve",
        "agentgate",
        "agentgate-tray",
        "claude",
        "codex",
        "cursor",
        "code",
        "node_repl",
        "dots-bridge",
        "aws-remote-runn",
        "ollama",
        "wechat",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HipsPolicy {
    pub enforcement_mode: String, // enforce | monitor
    #[serde(default)]
    pub auto_quarantine: bool,
    #[serde(default)]
    pub ai_guard_drop_zones: bool,
    #[serde(default)]
    pub net_prompt_unknown: bool,
    #[serde(default)]
    pub net_strict_kernel: bool,
    pub protected_paths: Vec<String>,
    pub trusted_binaries: Vec<String>,
    #[serde(default = "default_trusted_net_binaries")]
    pub trusted_net_binaries: Vec<String>,
    pub watch_dirs: Vec<String>,
    pub quarantine_drop_zones: Vec<String>,
    #[serde(default)]
    pub blocked_ips: Vec<String>,
    #[serde(default)]
    pub allowed_net_rules: Vec<NetRule>,
    #[serde(default)]
    pub blocked_net_rules: Vec<NetRule>,
}

impl Default for HipsPolicy {
    fn default() -> Self {
        Self {
            enforcement_mode: "enforce".to_string(),
            auto_quarantine: true,
            ai_guard_drop_zones: false,
            net_prompt_unknown: false,
            net_strict_kernel: false,
            protected_paths: vec![
                "~/.ssh".into(),
                "~/.aws".into(),
                "~/.kube".into(),
                "~/.gnupg".into(),
                "~/.config/google-chrome/Default/Login Data".into(),
                "~/.config/chromium/Default/Login Data".into(),
                "~/Documents/*.kdbx".into(),
                "~/文档/*.kdbx".into(),
            ],
            trusted_binaries: vec![
                "ssh",
                "ssh-add",
                "ssh-agent",
                "gcr-ssh-agent",
                "scp",
                "sftp",
                "git",
                "keepassxc",
                "keepassxc-cli",
                "agentgate",
                "gpg",
                "gpg-agent",
                "chrome",
                "chromium",
                "firefox",
                "systemd",
                "nautilus",
                "code",
                "antigravity",
                "antigravity-app",
                "language_server",
                "claude",
                "codex",
                "cursor",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            trusted_net_binaries: default_trusted_net_binaries(),
            watch_dirs: vec![
                "~/Downloads".into(),
                "~/下载".into(),
                "~/.gemini/config".into(),
                "~/.claude".into(),
                "~/.config/Claude".into(),
                "~/.cursor".into(),
            ],
            quarantine_drop_zones: vec![
                "~/Downloads".into(),
                "~/下载".into(),
                "/tmp/agentgate-drop".into(),
            ],
            blocked_ips: vec![],
            allowed_net_rules: vec![],
            blocked_net_rules: vec![],
        }
    }
}

pub fn policy_path(home: &Path) -> PathBuf {
    home.join(".config/agentgate/policy.json")
}

pub fn expand_tilde(home: &Path, raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        home.join(rest)
    } else if raw == "~" {
        home.to_path_buf()
    } else {
        PathBuf::from(raw)
    }
}

pub fn load_policy(home: &Path) -> HipsPolicy {
    let p = policy_path(home);
    if let Ok(raw) = fs::read_to_string(&p)
        && let Ok(parsed) = serde_json::from_str::<HipsPolicy>(&raw)
    {
        return parsed;
    }
    HipsPolicy::default()
}

pub fn save_policy(home: &Path, policy: &HipsPolicy) -> Result<(), String> {
    let p = policy_path(home);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let raw = serde_json::to_string_pretty(policy).map_err(|e| e.to_string())?;
    fs::write(&p, format!("{raw}\n")).map_err(|e| e.to_string())
}

pub fn trust_binary(home: &Path, binary: &str) -> Result<HipsPolicy, String> {
    let clean = Path::new(binary)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(binary)
        .trim()
        .to_string();
    if clean.is_empty() {
        return Err("Binary name cannot be empty".to_string());
    }
    let mut pol = load_policy(home);
    if !pol.trusted_binaries.iter().any(|b| b == &clean) {
        pol.trusted_binaries.push(clean.clone());
    }
    if !pol.trusted_net_binaries.iter().any(|b| b == &clean) {
        pol.trusted_net_binaries.push(clean);
    }
    save_policy(home, &pol)?;
    Ok(pol)
}

pub fn allow_net_rule(home: &Path, binary: &str, target: &str) -> Result<HipsPolicy, String> {
    let clean_bin = binary.trim().to_string();
    if clean_bin.is_empty() {
        return Err("Binary name cannot be empty".to_string());
    }
    let mut pol = load_policy(home);
    let tgt = target.trim().to_string();
    if tgt.is_empty() || tgt == "*" {
        if !pol.trusted_net_binaries.iter().any(|b| b == &clean_bin) {
            pol.trusted_net_binaries.push(clean_bin);
        }
    } else if !pol
        .allowed_net_rules
        .iter()
        .any(|r| r.binary == clean_bin && r.target == tgt)
    {
        pol.allowed_net_rules.push(NetRule {
            binary: clean_bin,
            target: tgt,
            action: "ALLOW".to_string(),
        });
    }
    save_policy(home, &pol)?;
    Ok(pol)
}

pub fn block_ip(home: &Path, ip: &str) -> Result<HipsPolicy, String> {
    let parsed: std::net::Ipv4Addr = ip
        .trim()
        .parse()
        .map_err(|_| format!("Invalid IPv4 address: {ip}"))?;
    if crate::net_monitor::is_local_or_fake_ip(parsed) {
        return Err(format!(
            "Refusing to block loopback, private, CGNAT/Tailscale, or proxy Fake-IP (198.18.0.0/15) address: {parsed}"
        ));
    }
    let s = parsed.to_string();
    let mut pol = load_policy(home);
    if !pol.blocked_ips.iter().any(|x| x == &s) {
        pol.blocked_ips.push(s);
    }
    save_policy(home, &pol)?;
    Ok(pol)
}

pub fn set_mode(home: &Path, mode: &str) -> Result<HipsPolicy, String> {
    let norm = mode.trim().to_lowercase();
    if norm != "enforce" && norm != "monitor" {
        return Err("Mode must be 'enforce' or 'monitor'".to_string());
    }
    let mut pol = load_policy(home);
    pol.enforcement_mode = norm;
    save_policy(home, &pol)?;
    Ok(pol)
}

pub fn run_policy_show(json_out: bool) -> ExitCode {
    let pol = load_policy(&config::home_dir());
    if json_out {
        println!("{}", serde_json::to_string_pretty(&pol).unwrap_or_default());
    } else {
        println!(
            "\n{} AgentGate HIPS Policy | Mode: {} | Auto-Quarantine: {} | Net Prompt: {}",
            "🛡️".bold(),
            pol.enforcement_mode.to_uppercase().cyan().bold(),
            pol.auto_quarantine,
            pol.net_prompt_unknown
        );
        println!(
            "  Protected Vault Paths ({}): {}",
            pol.protected_paths.len(),
            pol.protected_paths.join(", ").dimmed()
        );
        println!(
            "  Trusted Binaries ({}): {}",
            pol.trusted_binaries.len(),
            pol.trusted_binaries.join(", ").dimmed()
        );
        println!(
            "  Trusted Net Binaries ({}): {}",
            pol.trusted_net_binaries.len(),
            pol.trusted_net_binaries.join(", ").dimmed()
        );
        println!(
            "  Watch Dirs ({}): {}",
            pol.watch_dirs.len(),
            pol.watch_dirs.join(", ").dimmed()
        );
        if !pol.blocked_ips.is_empty() {
            println!(
                "  Blocked IPv4 ({}): {}",
                pol.blocked_ips.len(),
                pol.blocked_ips.join(", ").red()
            );
        }
    }
    ExitCode::SUCCESS
}

pub fn run_policy_trust(bin: &str) -> ExitCode {
    match trust_binary(&config::home_dir(), bin) {
        Ok(_) => {
            println!(
                "{} Added '{}' to trusted_binaries & trusted_net_binaries.",
                "OK:".green().bold(),
                bin
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{} {e}", "ERROR:".red().bold());
            ExitCode::from(2)
        }
    }
}

pub fn run_policy_block_ip(ip: &str) -> ExitCode {
    match block_ip(&config::home_dir(), ip) {
        Ok(_) => {
            println!("{} Added '{}' to blocked_ips.", "OK:".green().bold(), ip);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{} {e}", "ERROR:".red().bold());
            ExitCode::from(2)
        }
    }
}

pub fn run_policy_mode(mode: &str) -> ExitCode {
    match set_mode(&config::home_dir(), mode) {
        Ok(p) => {
            println!(
                "{} HIPS enforcement_mode set to '{}'.",
                "OK:".green().bold(),
                p.enforcement_mode
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{} {e}", "ERROR:".red().bold());
            ExitCode::from(2)
        }
    }
}

pub fn run_policy_reset() -> ExitCode {
    let pol = HipsPolicy::default();
    match save_policy(&config::home_dir(), &pol) {
        Ok(()) => {
            println!("{} Reset policy to defaults.", "OK:".green().bold());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{} {e}", "ERROR:".red().bold());
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn policy_expand_persist_and_mutate() {
        let dir = tempdir().unwrap();
        let home = dir.path();
        assert_eq!(expand_tilde(home, "~/.ssh"), home.join(".ssh"));

        let p0 = load_policy(home);
        assert_eq!(p0.enforcement_mode, "enforce");
        assert!(p0.auto_quarantine);
        assert!(!p0.net_prompt_unknown);

        let p1 = trust_binary(home, "/usr/bin/mytool").unwrap();
        assert!(p1.trusted_binaries.contains(&"mytool".to_string()));
        assert!(p1.trusted_net_binaries.contains(&"mytool".to_string()));

        assert!(block_ip(home, "198.18.6.137").is_err());
        assert!(block_ip(home, "127.0.0.1").is_err());
        let p2 = block_ip(home, "198.51.100.42").unwrap();
        assert!(p2.blocked_ips.contains(&"198.51.100.42".to_string()));

        let p3 = allow_net_rule(home, "curl", "203.0.113.5").unwrap();
        assert_eq!(p3.allowed_net_rules.len(), 1);

        let p4 = set_mode(home, "monitor").unwrap();
        assert_eq!(p4.enforcement_mode, "monitor");

        let loaded = load_policy(home);
        assert_eq!(loaded.enforcement_mode, "monitor");
        assert!(loaded.trusted_binaries.contains(&"mytool".to_string()));
        assert!(loaded.blocked_ips.contains(&"198.51.100.42".to_string()));
    }
}
