#[cfg(target_os = "linux")]
use crate::proc_tree;
use crate::{config, feeds, policy};
use chrono::Utc;
use colored::Colorize;
use serde::Serialize;
#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[allow(dead_code)]
const SUSPICIOUS_NET_COMMS: &[&str] = &[
    "curl", "wget", "nc", "ncat", "netcat", "socat", "bash", "sh", "zsh", "dash", "perl", "php",
];

const PROTECTED_KILL_COMMS: &[&str] = &[
    "systemd",
    "gnome-shell",
    "Xwayland",
    "Xorg",
    "agentgate",
    "sshd",
    "dbus-daemon",
    "NetworkManager",
];

#[derive(Debug, Clone, Serialize)]
pub struct LiveConnection {
    pub pid: u32,
    pub comm: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub state: String,
    pub status: String, // BLOCKED_C2 | PROMPT | ALLOWED | OBSERVED
    pub ai_origin: Option<String>,
    pub process_tree: String,
}

pub fn is_local_or_fake_ip(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_benchmark_fake_ip = o[0] == 198 && (o[1] == 18 || o[1] == 19); // RFC 2544 / Clash Fake-IP
    let is_cgnat_tailscale = o[0] == 100 && (o[1] & 0xc0) == 64; // RFC 6598 CGNAT / Tailscale
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || is_benchmark_fake_ip
        || is_cgnat_tailscale
}

#[allow(dead_code)]
pub fn decode_proc_ipv4(hex_addr: &str) -> Option<(Ipv4Addr, u16)> {
    let (ip_hex, port_hex) = hex_addr.split_once(':')?;
    if ip_hex.len() != 8 {
        return None;
    }
    let raw = u32::from_str_radix(ip_hex, 16).ok()?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    // /proc/net/tcp stores IPv4 in little-endian host byte order on x86_64/arm64
    let b = raw.to_le_bytes();
    Some((Ipv4Addr::new(b[0], b[1], b[2], b[3]), port))
}

#[cfg(target_os = "linux")]
fn build_inode_pid_map() -> HashMap<u64, (u32, String)> {
    let mut map = HashMap::new();
    let Ok(proc_entries) = fs::read_dir("/proc") else {
        return map;
    };
    for pe in proc_entries.flatten() {
        let name = pe.file_name();
        let Some(pid_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let fd_dir = pe.path().join("fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };
        let comm = fs::read_to_string(pe.path().join("comm"))
            .unwrap_or_default()
            .trim()
            .to_string();
        for fe in fds.flatten() {
            if let Ok(link) = fs::read_link(fe.path()) {
                let s = link.to_string_lossy();
                if let Some(rest) = s.strip_prefix("socket:[")
                    && let Some(ino_str) = rest.strip_suffix(']')
                    && let Ok(ino) = ino_str.parse::<u64>()
                {
                    map.insert(ino, (pid, comm.clone()));
                }
            }
        }
    }
    map
}

pub fn snapshot_path(home: &Path) -> PathBuf {
    home.join(".config/agentgate/live_net.json")
}

#[cfg(target_os = "linux")]
pub fn collect_live_connections(home: &Path) -> Vec<LiveConnection> {
    let pol = policy::load_policy(home);
    let malicious_ips = feeds::load_malicious_ips(home);
    let manual_blocked: HashSet<String> = pol.blocked_ips.iter().cloned().collect();
    let trusted_net: HashSet<&str> = pol
        .trusted_net_binaries
        .iter()
        .map(String::as_str)
        .collect();
    let inode_map = build_inode_pid_map();
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    if let Ok(raw) = fs::read_to_string("/proc/net/tcp") {
        for line in raw.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            let st_code = cols[3];
            let state = match st_code {
                "01" => "ESTABLISHED",
                "02" => "SYN_SENT",
                _ => continue,
            };
            let Some((ip, port)) = decode_proc_ipv4(cols[2]) else {
                continue;
            };
            if ip.is_loopback() || ip.is_unspecified() || port == 0 {
                continue;
            }
            let Ok(inode) = cols[9].parse::<u64>() else {
                continue;
            };
            let Some((pid, comm)) = inode_map.get(&inode) else {
                continue;
            };
            let ip_str = ip.to_string();
            if !seen.insert((*pid, ip_str.clone(), port)) {
                continue;
            }

            let lineage = proc_tree::inspect_pid(*pid);
            let is_local_fake = is_local_or_fake_ip(ip);
            let is_c2 =
                !is_local_fake && (malicious_ips.contains(&ip) || manual_blocked.contains(&ip_str));
            let explicitly_allowed = pol
                .allowed_net_rules
                .iter()
                .any(|r| r.binary == *comm && r.target == ip_str);
            let is_trusted_bin = trusted_net.contains(comm.as_str());
            let is_suspicious_script = SUSPICIOUS_NET_COMMS.iter().any(|s| s == comm);

            let status = if is_c2 {
                "BLOCKED_C2"
            } else if is_local_fake || explicitly_allowed || is_trusted_bin {
                "ALLOWED"
            } else if is_suspicious_script {
                "PROMPT"
            } else {
                "OBSERVED"
            }
            .to_string();

            out.push(LiveConnection {
                pid: *pid,
                comm: comm.clone(),
                remote_ip: ip_str,
                remote_port: port,
                state: state.to_string(),
                status,
                ai_origin: lineage.ai_origin,
                process_tree: lineage.summary,
            });
        }
    }

    out.sort_by(|a, b| {
        let rank = |s: &str| match s {
            "BLOCKED_C2" => 0,
            "PROMPT" => 1,
            "OBSERVED" => 2,
            _ => 3,
        };
        rank(&a.status)
            .cmp(&rank(&b.status))
            .then(a.comm.cmp(&b.comm))
    });

    if let Ok(txt) = serde_json::to_string_pretty(&out) {
        let p = snapshot_path(home);
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(p, format!("{txt}\n"));
    }
    out
}

#[cfg(not(target_os = "linux"))]
pub fn collect_live_connections(_home: &Path) -> Vec<LiveConnection> {
    vec![]
}

pub fn is_safe_to_kill(pid: u32, comm: &str) -> Result<(), String> {
    if pid <= 1 || pid == std::process::id() {
        return Err(format!("Refusing to terminate protected PID {pid}"));
    }
    if PROTECTED_KILL_COMMS
        .iter()
        .any(|p| p.eq_ignore_ascii_case(comm))
    {
        return Err(format!(
            "Refusing to terminate protected system process '{comm}'"
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn kill_user_pid(home: &Path, pid: u32) -> Result<String, String> {
    let comm = fs::read_to_string(format!("/proc/{pid}/comm"))
        .unwrap_or_default()
        .trim()
        .to_string();
    is_safe_to_kill(pid, &comm)?;

    let rc = unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    if rc != 0 {
        return Err(format!("Failed to signal PID {pid} ({comm})"));
    }
    std::thread::sleep(std::time::Duration::from_millis(250));
    if Path::new(&format!("/proc/{pid}")).exists() {
        unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    }

    let log_path = home.join(".config/agentgate/audit.jsonl");
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
        let ev = serde_json::json!({
            "ts": Utc::now().to_rfc3339(),
            "severity": "CRITICAL",
            "event": "net_process_killed",
            "server": comm,
            "tool": format!("pid:{pid}"),
            "detail": "Terminated via AgentGate network control"
        });
        let _ = writeln!(f, "{ev}");
    }
    Ok(format!("Terminated PID {pid} ({comm})"))
}

#[cfg(not(target_os = "linux"))]
pub fn kill_user_pid(_home: &Path, _pid: u32) -> Result<String, String> {
    Err("Process kill API is currently Linux-only.".to_string())
}

pub fn run_net_list(json_out: bool) -> ExitCode {
    let conns = collect_live_connections(&config::home_dir());
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&conns).unwrap_or_default()
        );
    } else {
        println!(
            "\n{} AgentGate Live Outbound Connections ({}):",
            "🛡️".bold(),
            conns.len()
        );
        for c in &conns {
            let badge = match c.status.as_str() {
                "BLOCKED_C2" => "BLOCKED_C2".red().bold(),
                "PROMPT" => "PROMPT".yellow().bold(),
                "ALLOWED" => "ALLOWED".green().bold(),
                _ => "OBSERVED".cyan().bold(),
            };
            let orig = c.ai_origin.as_deref().unwrap_or("-");
            println!(
                "  [{:<10}] {:<16} pid={:<7} -> {:<22} ai={}",
                badge,
                c.comm,
                c.pid,
                format!("{}:{}", c.remote_ip, c.remote_port),
                orig
            );
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_proc_net_tcp_hex_and_guards_system_pids() {
        // 0100007F:0050 -> 127.0.0.1:80
        let (ip, port) = decode_proc_ipv4("0100007F:0050").unwrap();
        assert_eq!(ip, Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(port, 80);

        // 01010101:01BB -> 1.1.1.1:443
        let (ip2, port2) = decode_proc_ipv4("01010101:01BB").unwrap();
        assert_eq!(ip2, Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(port2, 443);

        assert!(is_safe_to_kill(1, "systemd").is_err());
        assert!(is_safe_to_kill(99999, "gnome-shell").is_err());
        assert!(is_safe_to_kill(99999, "agentgate").is_err());
        assert!(is_safe_to_kill(99999, "suspicious_bin").is_ok());
    }

    #[test]
    fn classifies_local_cgnat_and_proxy_fake_ips() {
        assert!(is_local_or_fake_ip(Ipv4Addr::new(198, 18, 6, 137)));
        assert!(is_local_or_fake_ip(Ipv4Addr::new(198, 19, 255, 1)));
        assert!(is_local_or_fake_ip(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(is_local_or_fake_ip(Ipv4Addr::new(100, 100, 100, 100)));
        assert!(is_local_or_fake_ip(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(is_local_or_fake_ip(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(is_local_or_fake_ip(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(!is_local_or_fake_ip(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!is_local_or_fake_ip(Ipv4Addr::new(198, 51, 100, 42)));
    }
}
