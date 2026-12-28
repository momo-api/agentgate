use crate::{config, net_monitor, policy, quarantine, scanner};
use chrono::Utc;
use colored::Colorize;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingAlert {
    pub id: String,
    pub ts: String,
    pub severity: String, // CRITICAL | HIGH | WARN
    pub source: String,   // inotify | net-guard | fanotify | ebpf-lsm | simulate
    pub rule_id: String,
    pub title: String,
    pub target: String,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub process_tree: Option<String>,
    #[serde(default)]
    pub quarantine_id: Option<String>,
    #[serde(default)]
    pub binary_name: Option<String>,
    #[serde(default)]
    pub remote_ip: Option<String>,
    #[serde(default)]
    pub remote_port: Option<u16>,
    pub acked: bool,
}

pub fn alerts_path(home: &Path) -> PathBuf {
    home.join(".config/agentgate/pending_alerts.json")
}

pub fn load_alerts(home: &Path) -> Vec<PendingAlert> {
    let p = alerts_path(home);
    let Ok(raw) = fs::read_to_string(p) else {
        return vec![];
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_alerts(home: &Path, alerts: &[PendingAlert]) {
    let p = alerts_path(home);
    if let Some(parent) = p.parent() {
        let _ = fs::create_dir_all(parent);
    }
    // Cap stored queue to most recent 100 entries
    let slice = if alerts.len() > 100 {
        &alerts[alerts.len() - 100..]
    } else {
        alerts
    };
    if let Ok(raw) = serde_json::to_string_pretty(slice) {
        let _ = fs::write(p, format!("{raw}\n"));
    }
}

fn append_audit_event(
    home: &Path,
    severity: &str,
    event: &str,
    server: &str,
    tool: &str,
    detail: &str,
) {
    let log_path = home.join(".config/agentgate/audit.jsonl");
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
        let ev = serde_json::json!({
            "ts": Utc::now().to_rfc3339(),
            "severity": severity,
            "event": event,
            "server": server,
            "tool": tool,
            "detail": detail
        });
        let _ = writeln!(f, "{ev}");
    }
}

pub fn push_alert(home: &Path, alert: PendingAlert) {
    let mut alerts = load_alerts(home);
    alerts.push(alert.clone());
    save_alerts(home, &alerts);

    append_audit_event(
        home,
        &alert.severity,
        &format!("{}_alert", alert.source.replace('-', "_")),
        &alert.rule_id,
        &alert.target,
        &alert.title,
    );

    #[cfg(target_os = "linux")]
    if alert.severity == "CRITICAL"
        && (std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some())
    {
        let body = format!("[{}] {}\n{}", alert.rule_id, alert.title, alert.target);
        let _ = Command::new("notify-send")
            .args([
                "-u",
                "critical",
                "-a",
                "AgentGate",
                "AgentGate Real-Time Guard",
                &body,
            ])
            .status();
    }
}

pub fn ack_alert(home: &Path, id: &str) -> bool {
    let mut alerts = load_alerts(home);
    let mut found = false;
    for a in &mut alerts {
        if a.id == id {
            a.acked = true;
            found = true;
        }
    }
    if found {
        save_alerts(home, &alerts);
    }
    found
}

fn is_ignored_path(path: &Path, vault: &Path) -> bool {
    if path.starts_with(vault) {
        return true;
    }
    let s = path.display().to_string();
    if s.contains("/.git/")
        || s.contains("/node_modules/")
        || s.contains("/target/")
        || s.contains("/.config/agentgate/")
        || s.contains("/.claude/projects/")
        || s.contains("/.claude/sessions/")
        || s.contains("/.claude/todos/")
        || s.contains("/.claude/debug/")
        || s.contains("/.claude/shell-snapshots/")
        || s.contains("/.claude/file-history/")
        || s.contains("/.claude/statsig/")
        || s.contains("/.claude/cache/")
        || s.ends_with("/.claude/.last-cleanup")
        || s.contains("/.gemini/config/cache/")
        || s.contains("/.gemini/antigravity/brain/")
    {
        return true;
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    name.ends_with(".tmp")
        || name.ends_with(".part")
        || name.ends_with(".crdownload")
        || name.ends_with(".swp")
        || name.ends_with(".jsonl")
        || name.ends_with(".log")
        || name.starts_with(".#")
        || name.ends_with('~')
}

fn is_ai_config_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    matches!(
        name.as_str(),
        "mcp_config.json"
            | ".claude.json"
            | "claude_desktop_config.json"
            | "mcp.json"
            | "hooks.json"
    )
}

fn in_drop_zone(home: &Path, path: &Path, pol: &policy::HipsPolicy) -> bool {
    pol.quarantine_drop_zones.iter().any(|z| {
        let zp = policy::expand_tilde(home, z);
        path.starts_with(&zp)
    })
}

fn run_user_guard() -> ExitCode {
    let home = config::home_dir();
    let pol = policy::load_policy(&home);
    let vault = quarantine::vault_dir(&home);
    let (tx, rx) = mpsc::channel::<notify::Result<Event>>();

    let mut watcher: RecommendedWatcher = match notify::recommended_watcher(tx) {
        Ok(w) => w,
        Err(e) => {
            eprintln!(
                "{} Failed to initialize file watcher: {e}",
                "ERROR:".red().bold()
            );
            return ExitCode::from(2);
        }
    };

    let mut watched_count = 0usize;
    for raw in &pol.watch_dirs {
        let dir = policy::expand_tilde(&home, raw);
        if dir.is_dir() && watcher.watch(&dir, RecursiveMode::Recursive).is_ok() {
            watched_count += 1;
            eprintln!("[agentgate-guard] watching {}", dir.display());
        }
    }
    let drop_tmp = PathBuf::from("/tmp/agentgate-drop");
    let _ = fs::create_dir_all(&drop_tmp);
    if watcher.watch(&drop_tmp, RecursiveMode::Recursive).is_ok() {
        watched_count += 1;
        eprintln!("[agentgate-guard] watching {}", drop_tmp.display());
    }

    if watched_count == 0 {
        eprintln!("[agentgate-guard] No watch directories exist yet.");
    }

    // Background outbound network monitor (user-space, cached, low CPU)
    let net_home = home.clone();
    std::thread::spawn(move || {
        const NET_ALERT_COOLDOWN: Duration = Duration::from_secs(600);
        let mut seen_conns: HashMap<(String, String), Instant> = HashMap::new();
        let mut net_cache = net_monitor::NetMonitorCache::new();
        loop {
            let pol = policy::load_policy(&net_home);
            let conns = net_cache.collect_live_connections_cached(&net_home);
            let now = Instant::now();
            for c in conns {
                if c.status == "BLOCKED_C2" || (pol.net_prompt_unknown && c.status == "PROMPT") {
                    let key = (c.comm.clone(), c.remote_ip.clone());
                    let should_alert = match seen_conns.get(&key) {
                        Some(prev) => now.duration_since(*prev) >= NET_ALERT_COOLDOWN,
                        None => true,
                    };
                    if should_alert {
                        seen_conns.insert(key, now);
                        let is_c2 = c.status == "BLOCKED_C2";
                        push_alert(
                            &net_home,
                            PendingAlert {
                                id: format!(
                                    "net_{}_{}",
                                    Utc::now().format("%Y%m%d%H%M%S%3f"),
                                    c.pid
                                ),
                                ts: Utc::now().to_rfc3339(),
                                severity: if is_c2 { "CRITICAL" } else { "HIGH" }.to_string(),
                                source: "net-guard".to_string(),
                                rule_id: if is_c2 {
                                    "NET-C2-BLOCK"
                                } else {
                                    "NET-EGRESS-PROMPT"
                                }
                                .to_string(),
                                title: if is_c2 {
                                    format!("Process '{}' contacted known malicious/C2 IP", c.comm)
                                } else {
                                    format!(
                                        "Untrusted process '{}' opened external connection",
                                        c.comm
                                    )
                                },
                                target: format!("{}:{}", c.remote_ip, c.remote_port),
                                pid: Some(c.pid),
                                process_tree: Some(c.process_tree),
                                quarantine_id: None,
                                binary_name: Some(c.comm),
                                remote_ip: Some(c.remote_ip),
                                remote_port: Some(c.remote_port),
                                acked: false,
                            },
                        );
                    }
                }
            }
            if seen_conns.len() > 2000 {
                seen_conns.retain(|_, ts| now.duration_since(*ts) < NET_ALERT_COOLDOWN);
            }
            std::thread::sleep(Duration::from_secs(5));
        }
    });

    let mut engine = scanner::ScanEngine::load(&home, None, None).ok();
    let mut last_seen: HashMap<PathBuf, Instant> = HashMap::new();
    for res in rx {
        let Ok(ev) = res else { continue };
        match ev.kind {
            EventKind::Create(_) | EventKind::Modify(_) => {}
            _ => continue,
        }
        for path in ev.paths {
            if !path.is_file() || is_ignored_path(&path, &vault) {
                continue;
            }
            let now = Instant::now();
            if let Some(prev) = last_seen.get(&path)
                && now.duration_since(*prev) < Duration::from_millis(350)
            {
                continue;
            }
            last_seen.insert(path.clone(), now);

            let live_pol = policy::load_policy(&home);
            let is_drop = in_drop_zone(&home, &path, &live_pol);

            if is_ai_config_file(&path) && !is_drop {
                append_audit_event(
                    &home,
                    "WARN",
                    "inotify_config_modified",
                    "AG-GUARD-CFG",
                    &path.display().to_string(),
                    "AI client configuration file modified",
                );
                continue;
            }

            let report_opt = match engine.as_mut() {
                Some(eng) => {
                    eng.reload_if_changed(&home);
                    eng.scan_path(&path, None, false).ok()
                }
                None => scanner::scan_path_full(&path, None, None, None, false).ok(),
            };
            if let Some(report) = report_opt
                && report.verdict == "BLOCK"
                && let Some(top) = report.findings.first()
            {
                let mut q_id = None;
                let mut title = format!("Blocked threat: {}", top.title);
                if live_pol.auto_quarantine && is_drop {
                    match quarantine::quarantine_file_in(&home, &path, &top.rule_id, &top.title) {
                        Ok(entry) => {
                            q_id = Some(entry.id.clone());
                            title = format!("Auto-quarantined: {}", top.title);
                            eprintln!(
                                "[agentgate-guard] QUARANTINED {} ({}) -> {}",
                                path.display(),
                                top.rule_id,
                                entry.id
                            );
                        }
                        Err(e) => {
                            eprintln!("[agentgate-guard] quarantine failed: {e}");
                        }
                    }
                }
                let id = format!("rt_{}", Utc::now().format("%Y%m%d%H%M%S%3f"));
                push_alert(
                    &home,
                    PendingAlert {
                        id,
                        ts: Utc::now().to_rfc3339(),
                        severity: "CRITICAL".to_string(),
                        source: "inotify".to_string(),
                        rule_id: top.rule_id.clone(),
                        title,
                        target: path.display().to_string(),
                        pid: None,
                        process_tree: None,
                        quarantine_id: q_id,
                        binary_name: None,
                        remote_ip: None,
                        remote_port: None,
                        acked: false,
                    },
                );
            }
        }
    }
    ExitCode::SUCCESS
}

#[cfg(target_os = "linux")]
fn run_fanotify_guard() -> ExitCode {
    use crate::proc_tree;
    use std::os::unix::ffi::OsStrExt;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FanotifyEventMetadata {
        event_len: u32,
        vers: u8,
        reserved: u8,
        metadata_len: u16,
        mask: u64,
        fd: i32,
        pid: i32,
    }

    #[repr(C)]
    struct FanotifyResponse {
        fd: i32,
        response: u32,
    }

    const FAN_CLOEXEC: u32 = 0x0000_0001;
    const FAN_CLASS_PRE_CONTENT: u32 = 0x0000_0008;
    const FAN_MARK_ADD: u32 = 0x0000_0001;
    const FAN_MARK_MOUNT: u32 = 0x0000_0010;
    const FAN_OPEN_EXEC_PERM: u64 = 0x0004_0000;
    const FAN_ALLOW: u32 = 0x01;
    const FAN_DENY: u32 = 0x02;
    const AT_FDCWD: i32 = -100;

    let home = config::home_dir();
    let pol = policy::load_policy(&home);

    let fan_fd = unsafe {
        libc::fanotify_init(
            FAN_CLOEXEC | FAN_CLASS_PRE_CONTENT,
            (libc::O_RDONLY | libc::O_LARGEFILE) as u32,
        )
    };
    if fan_fd < 0 {
        eprintln!(
            "{} fanotify_init failed (requires CAP_SYS_ADMIN / root). Use `--mode user` for unprivileged real-time guard.",
            "ERROR:".red().bold()
        );
        return ExitCode::from(2);
    }

    let watch_target = std::ffi::CString::new(home.as_os_str().as_bytes()).unwrap();
    let rc = unsafe {
        libc::fanotify_mark(
            fan_fd,
            FAN_MARK_ADD | FAN_MARK_MOUNT,
            FAN_OPEN_EXEC_PERM,
            AT_FDCWD,
            watch_target.as_ptr(),
        )
    };
    if rc < 0 {
        unsafe { libc::close(fan_fd) };
        eprintln!(
            "{} fanotify_mark failed (requires root).",
            "ERROR:".red().bold()
        );
        return ExitCode::from(2);
    }

    eprintln!("[agentgate-guard] fanotify synchronous FAN_OPEN_EXEC_PERM active");
    let mut buf = [0u8; 4096];
    let meta_size = std::mem::size_of::<FanotifyEventMetadata>();
    loop {
        let len = unsafe { libc::read(fan_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if len <= 0 {
            continue;
        }
        let mut offset = 0usize;
        while offset + meta_size <= len as usize {
            let meta = unsafe {
                std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const FanotifyEventMetadata)
            };
            if meta.event_len == 0 {
                break;
            }
            let mut allow = true;
            if meta.fd >= 0 {
                let proc_fd = format!("/proc/self/fd/{}", meta.fd);
                if let Ok(target_path) = fs::read_link(&proc_fd)
                    && in_drop_zone(&home, &target_path, &pol)
                    && let Ok(rep) = scanner::scan_path_full(&target_path, None, None, None, false)
                    && rep.verdict == "BLOCK"
                {
                    allow = false;
                    let lineage = proc_tree::inspect_pid(meta.pid.max(0) as u32);
                    let top = rep.findings.first();
                    push_alert(
                        &home,
                        PendingAlert {
                            id: format!("fan_{}", Utc::now().format("%Y%m%d%H%M%S%3f")),
                            ts: Utc::now().to_rfc3339(),
                            severity: "CRITICAL".to_string(),
                            source: "fanotify".to_string(),
                            rule_id: top
                                .map(|f| f.rule_id.clone())
                                .unwrap_or_else(|| "FAN-EXEC".into()),
                            title: "Synchronous pre-exec blocked by fanotify".to_string(),
                            target: target_path.display().to_string(),
                            pid: Some(meta.pid.max(0) as u32),
                            process_tree: Some(lineage.summary),
                            quarantine_id: None,
                            binary_name: target_path
                                .file_name()
                                .and_then(|s| s.to_str())
                                .map(String::from),
                            remote_ip: None,
                            remote_port: None,
                            acked: false,
                        },
                    );
                }
                let resp = FanotifyResponse {
                    fd: meta.fd,
                    response: if allow { FAN_ALLOW } else { FAN_DENY },
                };
                unsafe {
                    libc::write(
                        fan_fd,
                        &resp as *const FanotifyResponse as *const libc::c_void,
                        std::mem::size_of::<FanotifyResponse>(),
                    );
                    libc::close(meta.fd);
                }
            }
            offset += meta.event_len as usize;
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn run_fanotify_guard() -> ExitCode {
    eprintln!(
        "{} fanotify mode is Linux-only. Use `--mode user` on macOS.",
        "ERROR:".red().bold()
    );
    ExitCode::from(2)
}

pub fn run_guard(mode: &str) -> ExitCode {
    match mode {
        "user" => run_user_guard(),
        "fanotify" => run_fanotify_guard(),
        other => {
            eprintln!(
                "{} Unknown guard mode '{other}' (use 'user' or 'fanotify').",
                "ERROR:".red().bold()
            );
            ExitCode::from(2)
        }
    }
}
