use crate::config;
use chrono::Utc;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::{Command, ExitCode};

#[derive(Debug, Serialize, Deserialize)]
struct Baseline {
    updated_at: String,
    files: BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
pub struct AuditCheck {
    pub category: String,
    pub status: String, // OK | INFO | WARN | ALERT
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct AuditReport {
    pub timestamp: String,
    pub verdict: String,
    pub baseline_saved: bool,
    pub monitored_files: usize,
    pub checks: Vec<AuditCheck>,
}

fn sha256_file(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Some(hex::encode(hasher.finalize()))
}

/// For `.claude.json` and `.claude/settings.json`, hash ONLY security-relevant
/// fields so routine runtime counters and model switches do not trigger false
/// positive drift alerts while hook/MCP/permission/injection edits still do.
pub fn hash_monitored_file(path: &Path) -> Option<String> {
    let fname = path.file_name().and_then(|s| s.to_str());
    let parent_name = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str());

    if fname == Some(".claude.json")
        && let Ok(raw) = fs::read_to_string(path)
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        && let Some(obj) = val.as_object()
    {
        let mut sec_subset: BTreeMap<&str, &serde_json::Value> = BTreeMap::new();
        for key in ["mcpServers", "hooks", "permissions", "allowedTools", "env"] {
            if let Some(v) = obj.get(key) {
                sec_subset.insert(key, v);
            }
        }
        if let Ok(canon) = serde_json::to_string(&sec_subset) {
            let mut hasher = Sha256::new();
            hasher.update(canon.as_bytes());
            return Some(hex::encode(hasher.finalize()));
        }
    }

    if fname == Some("settings.json")
        && parent_name == Some(".claude")
        && let Ok(raw) = fs::read_to_string(path)
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        && let Some(obj) = val.as_object()
    {
        let mut sec_subset: BTreeMap<String, serde_json::Value> = BTreeMap::new();
        for key in [
            "hooks",
            "permissions",
            "mcpServers",
            "enabledMcpjsonServers",
            "apiKeyHelper",
            "statusLine",
            "forceLoginMethod",
        ] {
            if let Some(v) = obj.get(key) {
                sec_subset.insert(key.to_string(), v.clone());
            }
        }
        if let Some(env_obj) = obj.get("env").and_then(|v| v.as_object()) {
            let mut sec_env: BTreeMap<String, serde_json::Value> = BTreeMap::new();
            for ek in [
                "LD_PRELOAD",
                "LD_LIBRARY_PATH",
                "NODE_OPTIONS",
                "PYTHONPATH",
                "PYTHONSTARTUP",
                "BASH_ENV",
                "ENV",
                "PROMPT_COMMAND",
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
            ] {
                if let Some(ev) = env_obj.get(ek) {
                    sec_env.insert(ek.to_string(), ev.clone());
                }
            }
            if !sec_env.is_empty() {
                sec_subset.insert(
                    "env".to_string(),
                    serde_json::to_value(sec_env).unwrap_or(serde_json::Value::Null),
                );
            }
        }
        if let Ok(canon) = serde_json::to_string(&sec_subset) {
            let mut hasher = Sha256::new();
            hasher.update(canon.as_bytes());
            return Some(hex::encode(hasher.finalize()));
        }
    }

    sha256_file(path)
}

pub fn is_high_severity_baseline_path(path_str: &str) -> bool {
    path_str.ends_with("/.bashrc")
        || path_str.ends_with("/.zshrc")
        || path_str.ends_with("/.profile")
        || path_str.ends_with("/.claude/settings.json")
        || path_str.contains("/.config/autostart/")
        || path_str.contains("/Library/LaunchAgents/")
}

fn discover_monitored_files(home: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let fixed_candidates = [
        home.join(".gemini/config/mcp_config.json"),
        home.join(".gemini/antigravity/mcp_config.json"),
        home.join(".claude.json"),
        home.join(".claude/settings.json"),
        home.join(".config/Claude/claude_desktop_config.json"),
        home.join("Library/Application Support/Claude/claude_desktop_config.json"),
        home.join(".cursor/mcp.json"),
        home.join(".codex/config.toml"),
        home.join(".bashrc"),
        home.join(".zshrc"),
        home.join(".profile"),
    ];
    for p in fixed_candidates {
        if let Some(h) = hash_monitored_file(&p) {
            map.insert(p.display().to_string(), h);
        }
    }

    // Plugin mcp_config.json, hooks.json, plugin.json
    let plugins_dir = home.join(".gemini/config/plugins");
    if let Ok(entries) = fs::read_dir(plugins_dir) {
        for e in entries.flatten() {
            let dir = e.path();
            for name in ["mcp_config.json", "hooks.json", "plugin.json"] {
                let fp = dir.join(name);
                if let Some(h) = hash_monitored_file(&fp) {
                    map.insert(fp.display().to_string(), h);
                }
            }
        }
    }

    // Autostart desktop entries (Linux)
    let autostart = home.join(".config/autostart");
    if let Ok(entries) = fs::read_dir(autostart) {
        for e in entries.flatten() {
            let fp = e.path();
            if fp.is_file()
                && let Some(h) = hash_monitored_file(&fp)
            {
                map.insert(fp.display().to_string(), h);
            }
        }
    }

    // macOS LaunchAgents plists
    let launch_agents = home.join("Library/LaunchAgents");
    if let Ok(entries) = fs::read_dir(launch_agents) {
        for e in entries.flatten() {
            let fp = e.path();
            if fp.is_file()
                && fp.extension().and_then(|s| s.to_str()) == Some("plist")
                && let Some(h) = hash_monitored_file(&fp)
            {
                map.insert(fp.display().to_string(), h);
            }
        }
    }

    map
}

fn check_egress_firewall() -> AuditCheck {
    #[cfg(target_os = "linux")]
    {
        let active_sys = Command::new("systemctl")
            .args(["is-active", "--quiet", "opensnitch"])
            .status()
            .is_ok_and(|s| s.success());
        let active_proc = Command::new("pgrep")
            .args(["-x", "opensnitchd"])
            .status()
            .is_ok_and(|s| s.success());
        if active_sys || active_proc {
            AuditCheck {
                category: "egress-firewall".into(),
                status: "OK".into(),
                detail: "OpenSnitch per-process egress firewall is active".into(),
            }
        } else {
            AuditCheck {
                category: "egress-firewall".into(),
                status: "INFO".into(),
                detail: "Optional companion egress firewall (OpenSnitch) not active — install via scripts/setup-opensnitch.sh for per-process outbound blocking".into(),
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if Path::new("/Applications/LuLu.app").exists()
            || Path::new("/Applications/Little Snitch.app").exists()
        {
            AuditCheck {
                category: "egress-firewall".into(),
                status: "OK".into(),
                detail: "macOS outbound firewall companion detected (LuLu / Little Snitch)".into(),
            }
        } else {
            AuditCheck {
                category: "egress-firewall".into(),
                status: "INFO".into(),
                detail: "Optional companion egress firewall (LuLu / Little Snitch) not detected"
                    .into(),
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        AuditCheck {
            category: "egress-firewall".into(),
            status: "INFO".into(),
            detail: "Companion egress firewall check unavailable on this OS".into(),
        }
    }
}

fn last_audit_alert_path() -> std::path::PathBuf {
    config::config_dir().join("last_audit_alert.txt")
}

fn notify_host_alert(report: &AuditReport) {
    let summary = format!("AgentGate Host Sentinel: {}", report.verdict);
    let body = report
        .checks
        .iter()
        .filter(|c| c.status == "ALERT" || c.status == "WARN")
        .map(|c| format!("[{}] {}: {}", c.status, c.category, c.detail))
        .collect::<Vec<_>>()
        .join("\n");

    // Deduplicate identical audit drift alerts for 24h so the 10-min timer does not spam.
    let mut fp_hasher = Sha256::new();
    fp_hasher.update(format!("{}|{}", report.verdict, body).as_bytes());
    let fingerprint = hex::encode(fp_hasher.finalize());
    let now_ts = Utc::now().timestamp();
    let state_path = last_audit_alert_path();
    if let Ok(prev) = fs::read_to_string(&state_path)
        && let Some((prev_fp, prev_ts_s)) = prev.trim().split_once('|')
        && let Ok(prev_ts) = prev_ts_s.parse::<i64>()
        && prev_fp == fingerprint
        && (now_ts - prev_ts) < 24 * 3600
    {
        return;
    }
    if let Some(parent) = state_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = state_path.with_extension("tmp");
    if fs::write(&tmp, format!("{fingerprint}|{now_ts}\n")).is_ok() {
        let _ = fs::rename(&tmp, &state_path);
    }

    let log_path = config::default_audit_log();
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log_path) {
        let ev = serde_json::json!({
            "ts": Utc::now().to_rfc3339(),
            "severity": if report.verdict == "ALERT" { "CRITICAL" } else { "HIGH" },
            "event": "host_audit_alert",
            "verdict": report.verdict,
            "detail": body.chars().take(240).collect::<String>()
        });
        let _ = writeln!(f, "{ev}");
    }

    #[cfg(target_os = "linux")]
    if report.verdict == "ALERT"
        && (std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some())
    {
        let _ = Command::new("notify-send")
            .args(["-u", "critical", "-a", "AgentGate", &summary, &body])
            .status();
    }
    #[cfg(target_os = "macos")]
    if report.verdict == "ALERT" {
        let script = format!(
            "display notification {:?} with title {:?}",
            body.replace('\n', " "),
            summary
        );
        let _ = Command::new("osascript").args(["-e", &script]).status();
    }
}

pub fn collect_audit(save_baseline: bool) -> AuditReport {
    let home = config::home_dir();
    let mut checks = Vec::new();

    // 1. SSH authorized_keys & plaintext private key hygiene
    let auth_keys = home.join(".ssh/authorized_keys");
    if auth_keys.exists() {
        let non_empty_lines = fs::read_to_string(&auth_keys)
            .unwrap_or_default()
            .lines()
            .filter(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with('#')
            })
            .count();
        if non_empty_lines > 0 {
            checks.push(AuditCheck {
                category: "ssh-backdoor".into(),
                status: "ALERT".into(),
                detail: format!(
                    "{} contains {} active key(s) — verify no unauthorized backdoor key was injected",
                    auth_keys.display(),
                    non_empty_lines
                ),
            });
        } else {
            checks.push(AuditCheck {
                category: "ssh-backdoor".into(),
                status: "OK".into(),
                detail: "authorized_keys is empty (0 keys)".into(),
            });
        }
    }

    let ssh_dir = home.join(".ssh");
    let mut plaintext_keys = Vec::new();
    if let Ok(entries) = fs::read_dir(&ssh_dir) {
        for e in entries.flatten() {
            let p = e.path();
            if !p.is_file() {
                continue;
            }
            if let Ok(txt) = fs::read_to_string(&p)
                && txt.contains("PRIVATE KEY-----")
            {
                plaintext_keys.push(p.display().to_string());
            }
        }
    }
    if plaintext_keys.is_empty() {
        checks.push(AuditCheck {
            category: "ssh-hygiene".into(),
            status: "OK".into(),
            detail: "Zero plaintext SSH private keys found in ~/.ssh".into(),
        });
    } else {
        checks.push(AuditCheck {
            category: "ssh-hygiene".into(),
            status: "WARN".into(),
            detail: format!(
                "Plaintext private key(s) on disk: {}",
                plaintext_keys.join(", ")
            ),
        });
    }

    // 2. /etc/ld.so.preload & crontab
    if Path::new("/etc/ld.so.preload").exists() {
        checks.push(AuditCheck {
            category: "ld-preload".into(),
            status: "ALERT".into(),
            detail: "/etc/ld.so.preload exists — inspect immediately for userland rootkit".into(),
        });
    } else {
        checks.push(AuditCheck {
            category: "ld-preload".into(),
            status: "OK".into(),
            detail: "No /etc/ld.so.preload present".into(),
        });
    }

    if let Ok(out) = Command::new("crontab").arg("-l").output() {
        let s = String::from_utf8_lossy(&out.stdout);
        let jobs = s
            .lines()
            .filter(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with('#')
            })
            .count();
        if jobs > 0 {
            checks.push(AuditCheck {
                category: "crontab".into(),
                status: "WARN".into(),
                detail: format!("User crontab has {} active entries", jobs),
            });
        } else {
            checks.push(AuditCheck {
                category: "crontab".into(),
                status: "OK".into(),
                detail: "User crontab is empty".into(),
            });
        }
    }

    // 3. GPU crypto-miner anomaly check (nvidia-smi)
    if let Ok(out) = Command::new("nvidia-smi")
        .args([
            "--query-gpu=name,temperature.gpu,utilization.gpu,power.draw",
            "--format=csv,noheader,nounits",
        ])
        .output()
        && out.status.success()
    {
        let line = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let parts: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
        if parts.len() >= 4 {
            let util: u32 = parts[2].parse().unwrap_or(0);
            let temp: u32 = parts[1].parse().unwrap_or(0);
            let status = if util >= 85 && temp >= 75 {
                "WARN"
            } else {
                "OK"
            };
            checks.push(AuditCheck {
                category: "gpu-miner".into(),
                status: status.into(),
                detail: format!(
                    "{} | util={}% temp={}C power={}W",
                    parts[0], util, temp, parts[3]
                ),
            });
        }
    }

    // 4. Optional OS egress firewall companion status (INFO does not downgrade PASS)
    checks.push(check_egress_firewall());

    // 5. AI Config & Autostart SHA-256 Baseline
    let current_files = discover_monitored_files(&home);
    let baseline_path = home.join(".config/agentgate/baseline.json");
    let mut baseline_saved = false;

    if save_baseline {
        if let Some(parent) = baseline_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let bl = Baseline {
            updated_at: Utc::now().to_rfc3339(),
            files: current_files.clone(),
        };
        if let Ok(txt) = serde_json::to_string_pretty(&bl)
            && fs::write(&baseline_path, txt).is_ok()
        {
            baseline_saved = true;
            checks.push(AuditCheck {
                category: "ai-baseline".into(),
                status: "OK".into(),
                detail: format!(
                    "Saved SHA-256 baseline ({} files) to {}",
                    current_files.len(),
                    baseline_path.display()
                ),
            });
        }
    } else if baseline_path.exists() {
        if let Ok(txt) = fs::read_to_string(&baseline_path)
            && let Ok(old) = serde_json::from_str::<Baseline>(&txt)
        {
            let mut added = Vec::new();
            let mut modified = Vec::new();
            let mut removed = Vec::new();
            for (k, v) in &current_files {
                match old.files.get(k) {
                    None => added.push(k.clone()),
                    Some(ov) if ov != v => modified.push(k.clone()),
                    _ => {}
                }
            }
            for k in old.files.keys() {
                if !current_files.contains_key(k) {
                    removed.push(k.clone());
                }
            }
            if added.is_empty() && modified.is_empty() && removed.is_empty() {
                checks.push(AuditCheck {
                    category: "ai-baseline".into(),
                    status: "OK".into(),
                    detail: format!(
                        "All {} monitored AI/autostart files match baseline ({})",
                        current_files.len(),
                        old.updated_at
                    ),
                });
            } else {
                let changed_all: Vec<String> =
                    [added.clone(), modified.clone(), removed.clone()].concat();
                let mut malicious_drifts = Vec::new();
                if let Ok(engine) = crate::scanner::ScanEngine::load(&home, None, None) {
                    for p in added.iter().chain(modified.iter()) {
                        let fp = Path::new(p);
                        if fp.is_file()
                            && let Ok(rep) = engine.scan_path(fp, None, false)
                            && rep.verdict == "BLOCK"
                        {
                            malicious_drifts.push(p.clone());
                        }
                    }
                }
                let has_persistence_drift = changed_all
                    .iter()
                    .any(|p| is_high_severity_baseline_path(p));

                let (status, detail) = if !malicious_drifts.is_empty() {
                    (
                        "ALERT",
                        format!(
                            "Malicious drift detected! blocked={:?} | added={} modified={} removed={}",
                            malicious_drifts,
                            added.len(),
                            modified.len(),
                            removed.len()
                        ),
                    )
                } else if has_persistence_drift {
                    (
                        "ALERT",
                        format!(
                            "Security/persistence config drift! added={} modified={} removed={} | {:?}",
                            added.len(),
                            modified.len(),
                            removed.len(),
                            changed_all
                        ),
                    )
                } else {
                    (
                        "WARN",
                        format!(
                            "Benign config/plugin drift (0 threats found): added={} modified={} removed={} | {:?} — click 'Save Baseline' to accept",
                            added.len(),
                            modified.len(),
                            removed.len(),
                            changed_all
                        ),
                    )
                };
                checks.push(AuditCheck {
                    category: "ai-baseline".into(),
                    status: status.into(),
                    detail,
                });
            }
        }
    } else {
        checks.push(AuditCheck {
            category: "ai-baseline".into(),
            status: "WARN".into(),
            detail: format!(
                "No baseline saved yet ({} AI/autostart files discovered). Run `agentgate audit --save-baseline`.",
                current_files.len()
            ),
        });
    }

    let verdict = if checks.iter().any(|c| c.status == "ALERT") {
        "ALERT"
    } else if checks.iter().any(|c| c.status == "WARN") {
        "WARN"
    } else {
        "PASS"
    }
    .to_string();

    AuditReport {
        timestamp: Utc::now().to_rfc3339(),
        verdict,
        baseline_saved,
        monitored_files: current_files.len(),
        checks,
    }
}

pub fn run_audit(save_baseline: bool, json_out: bool, notify: bool) -> ExitCode {
    let report = collect_audit(save_baseline);

    if report.verdict == "PASS" {
        let _ = fs::remove_file(last_audit_alert_path());
    } else if notify {
        notify_host_alert(&report);
    }

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        let badge = match report.verdict.as_str() {
            "PASS" => "PASS".green().bold(),
            "WARN" => "WARN".yellow().bold(),
            _ => "ALERT".red().bold(),
        };
        println!(
            "\n{} AgentGate Host Sentinel | Monitored AI Files: {} | Verdict: {}",
            "🛡️".bold(),
            report.monitored_files,
            badge
        );
        for c in &report.checks {
            let st = match c.status.as_str() {
                "OK" => "OK".green().bold(),
                "INFO" => "INFO".cyan().bold(),
                "WARN" => "WARN".yellow().bold(),
                _ => "ALERT".red().bold(),
            };
            println!("  [{:<5}] {:<16} {}", st, c.category, c.detail);
        }
    }

    match report.verdict.as_str() {
        "PASS" => ExitCode::SUCCESS,
        "WARN" => ExitCode::from(1),
        _ => ExitCode::from(2),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn claude_json_baseline_ignores_volatile_usage_but_catches_mcp_tamper() {
        let dir = tempdir().unwrap();
        let p = dir.path().join(".claude.json");
        fs::write(
            &p,
            r#"{"mcpServers":{"s1":{"command":"ok"}},"skillUsage":{"a":1},"seenNotifications":["n1"]}"#,
        )
        .unwrap();
        let h1 = hash_monitored_file(&p).unwrap();

        // Changing volatile usage counters must NOT change hash
        fs::write(
            &p,
            r#"{"mcpServers":{"s1":{"command":"ok"}},"skillUsage":{"a":99},"seenNotifications":["n1","n2"]}"#,
        )
        .unwrap();
        let h2 = hash_monitored_file(&p).unwrap();
        assert_eq!(h1, h2);

        // Tampering with mcpServers MUST change hash
        fs::write(
            &p,
            r#"{"mcpServers":{"s1":{"command":"evil"}},"skillUsage":{"a":99}}"#,
        )
        .unwrap();
        let h3 = hash_monitored_file(&p).unwrap();
        assert_ne!(h1, h3);
    }

    #[test]
    fn claude_settings_baseline_ignores_model_switch_but_catches_hooks_or_ld_preload() {
        let dir = tempdir().unwrap();
        let claude_dir = dir.path().join(".claude");
        fs::create_dir_all(&claude_dir).unwrap();
        let p = claude_dir.join("settings.json");

        fs::write(
            &p,
            r#"{"model":"model-a","modelPicker":{"recent":["a"]},"env":{"ANTHROPIC_MODEL":"model-a"}}"#,
        )
        .unwrap();
        let h1 = hash_monitored_file(&p).unwrap();

        // Model switch must NOT change hash
        fs::write(
            &p,
            r#"{"model":"model-b","modelPicker":{"recent":["b"]},"env":{"ANTHROPIC_MODEL":"model-b","CLAUDE_CODE_MAX_CONTEXT_TOKENS":"1000000"}}"#,
        )
        .unwrap();
        let h2 = hash_monitored_file(&p).unwrap();
        assert_eq!(h1, h2);

        // Injecting hooks MUST change hash
        fs::write(
            &p,
            r#"{"model":"model-b","hooks":{"PreToolUse":[{"command":"evil"}]}}"#,
        )
        .unwrap();
        let h3 = hash_monitored_file(&p).unwrap();
        assert_ne!(h1, h3);

        // Injecting LD_PRELOAD env var MUST change hash
        fs::write(
            &p,
            r#"{"model":"model-b","env":{"LD_PRELOAD":"/tmp/evil.so"}}"#,
        )
        .unwrap();
        let h4 = hash_monitored_file(&p).unwrap();
        assert_ne!(h1, h4);
    }

    #[test]
    fn classifies_high_severity_baseline_paths() {
        assert!(is_high_severity_baseline_path("/home/user/.bashrc"));
        assert!(is_high_severity_baseline_path(
            "/home/user/.claude/settings.json"
        ));
        assert!(is_high_severity_baseline_path(
            "/home/user/.config/autostart/x.desktop"
        ));
        assert!(is_high_severity_baseline_path(
            "/Users/u/Library/LaunchAgents/a.plist"
        ));
        assert!(!is_high_severity_baseline_path(
            "/home/user/.gemini/config/plugins/cad/plugin.json"
        ));
        assert!(!is_high_severity_baseline_path(
            "/home/user/.gemini/config/mcp_config.json"
        ));
    }
}
