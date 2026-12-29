#[cfg(target_os = "linux")]
use crate::feeds;
#[cfg(target_os = "linux")]
use crate::proc_tree;
use crate::{config, policy};
#[cfg(target_os = "linux")]
use chrono::Utc;
use colored::Colorize;
use serde::Serialize;
#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::collections::HashSet;
#[cfg(target_os = "linux")]
use std::fs::{self, OpenOptions};
#[cfg(target_os = "linux")]
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
#[cfg(target_os = "linux")]
use std::time::SystemTime;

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
fn build_inode_pid_map_filtered(needed: &HashSet<u64>) -> HashMap<u64, (u32, String)> {
    let mut map = HashMap::new();
    if needed.is_empty() {
        return map;
    }
    let Ok(proc_entries) = fs::read_dir("/proc") else {
        return map;
    };
    for pe in proc_entries.flatten() {
        if map.len() >= needed.len() {
            break;
        }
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
        let mut comm_opt: Option<String> = None;
        for fe in fds.flatten() {
            if let Ok(link) = fs::read_link(fe.path()) {
                let s = link.to_string_lossy();
                if let Some(rest) = s.strip_prefix("socket:[")
                    && let Some(ino_str) = rest.strip_suffix(']')
                    && let Ok(ino) = ino_str.parse::<u64>()
                    && needed.contains(&ino)
                {
                    let comm = comm_opt.get_or_insert_with(|| {
                        fs::read_to_string(pe.path().join("comm"))
                            .unwrap_or_default()
                            .trim()
                            .to_string()
                    });
                    map.insert(ino, (pid, comm.clone()));
                }
            }
        }
    }
    map
}

#[allow(dead_code)]
pub fn snapshot_path(home: &Path) -> PathBuf {
    home.join(".config/agentgate/live_net.json")
}

#[cfg(target_os = "linux")]
fn file_mtime(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct NetMonitorCache {
    policy: policy::HipsPolicy,
    #[cfg(target_os = "linux")]
    policy_mtime: Option<SystemTime>,
    malicious_ips: HashSet<Ipv4Addr>,
    #[cfg(target_os = "linux")]
    ip_feed_mtime: Option<SystemTime>,
    #[cfg(target_os = "linux")]
    inode_cache: HashMap<u64, (u32, String)>,
    #[cfg(target_os = "linux")]
    lineage_cache: HashMap<u32, (String, proc_tree::ProcessLineage)>,
    last_snapshot_json: String,
}

impl Default for NetMonitorCache {
    fn default() -> Self {
        Self::new()
    }
}

impl NetMonitorCache {
    pub fn new() -> Self {
        Self {
            policy: policy::HipsPolicy::default(),
            #[cfg(target_os = "linux")]
            policy_mtime: None,
            malicious_ips: HashSet::new(),
            #[cfg(target_os = "linux")]
            ip_feed_mtime: None,
            #[cfg(target_os = "linux")]
            inode_cache: HashMap::new(),
            #[cfg(target_os = "linux")]
            lineage_cache: HashMap::new(),
            last_snapshot_json: String::new(),
        }
    }

    #[cfg(target_os = "linux")]
    fn refresh_sources(&mut self, home: &Path) {
        let pol_path = policy::policy_path(home);
        let pol_m = file_mtime(&pol_path);
        if pol_m != self.policy_mtime {
            self.policy = policy::load_policy(home);
            self.policy_mtime = pol_m;
        }
        let ip_path = feeds::ip_feed_path(home);
        let ip_m = file_mtime(&ip_path);
        if ip_m != self.ip_feed_mtime {
            self.malicious_ips = feeds::load_malicious_ips(home);
            self.ip_feed_mtime = ip_m;
        }
    }

    #[cfg(target_os = "linux")]
    pub fn collect_live_connections_cached(&mut self, home: &Path) -> Vec<LiveConnection> {
        self.refresh_sources(home);
        let manual_blocked: HashSet<String> = self.policy.blocked_ips.iter().cloned().collect();
        let trusted_net: HashSet<&str> = self
            .policy
            .trusted_net_binaries
            .iter()
            .map(String::as_str)
            .collect();

        let mut raw_entries: Vec<(Ipv4Addr, u16, &'static str, u64)> = Vec::new();
        let mut needed_inodes: HashSet<u64> = HashSet::new();
        if let Ok(raw) = fs::read_to_string("/proc/net/tcp") {
            for line in raw.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 10 {
                    continue;
                }
                let state = match cols[3] {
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
                needed_inodes.insert(inode);
                raw_entries.push((ip, port, state, inode));
            }
        }

        let mut out = Vec::new();
        if !raw_entries.is_empty() {
            self.inode_cache
                .retain(|ino, _| needed_inodes.contains(ino));
            let missing: HashSet<u64> = needed_inodes
                .iter()
                .copied()
                .filter(|ino| !self.inode_cache.contains_key(ino))
                .collect();
            if !missing.is_empty() {
                self.inode_cache
                    .extend(build_inode_pid_map_filtered(&missing));
            }
            let mut seen = HashSet::new();
            let mut active_pids = HashSet::new();
            for (ip, port, state, inode) in raw_entries {
                let Some((pid, comm)) = self.inode_cache.get(&inode) else {
                    continue;
                };
                active_pids.insert(*pid);
                let ip_str = ip.to_string();
                if !seen.insert((*pid, ip_str.clone(), port)) {
                    continue;
                }

                let lineage = match self.lineage_cache.get(pid) {
                    Some((cached_comm, lin)) if cached_comm == comm => lin.clone(),
                    _ => {
                        let lin = proc_tree::inspect_pid(*pid);
                        self.lineage_cache.insert(*pid, (comm.clone(), lin.clone()));
                        lin
                    }
                };
                let is_local_fake = is_local_or_fake_ip(ip);
                let is_c2 = !is_local_fake
                    && (self.malicious_ips.contains(&ip) || manual_blocked.contains(&ip_str));
                let explicitly_allowed = self
                    .policy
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
            self.lineage_cache
                .retain(|pid, _| active_pids.contains(pid));
        } else {
            self.lineage_cache.clear();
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

        if let Ok(txt) = serde_json::to_string_pretty(&out)
            && txt != self.last_snapshot_json
        {
            let p = snapshot_path(home);
            if let Some(parent) = p.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(p, format!("{txt}\n"));
            self.last_snapshot_json = txt;
        }
        out
    }

    #[cfg(not(target_os = "linux"))]
    pub fn collect_live_connections_cached(&mut self, _home: &Path) -> Vec<LiveConnection> {
        vec![]
    }
}

pub fn collect_live_connections(home: &Path) -> Vec<LiveConnection> {
    NetMonitorCache::new().collect_live_connections_cached(home)
}

#[allow(dead_code)]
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
