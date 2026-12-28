use crate::config;
use chrono::Utc;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;
use yara_x::Compiler;

const HASH_FEED_URL: &str =
    "https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/hash-iocs.txt";
const IP_FEEDS: &[(&str, &str)] = &[
    (
        "emergingthreats",
        "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
    ),
    (
        "ipsum-lvl4",
        "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/4.txt",
    ),
    (
        "feodotracker",
        "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
    ),
];
const COMMUNITY_YARA_URLS: &[(&str, &str)] = &[
    (
        "neo23x0_backdoor_ssh_py.yar",
        "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/apt_backdoor_ssh_python.yar",
    ),
    (
        "neo23x0_gen_loaders.yar",
        "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_loaders.yar",
    ),
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FeedStatus {
    pub updated_at: String,
    pub sha256_count: usize,
    pub malicious_ip_count: usize,
    pub community_yara_files: usize,
    pub clamav_installed: bool,
    #[serde(default)]
    pub auto_sync_active: bool,
    pub sources: Vec<String>,
}

pub fn feeds_dir(home: &Path) -> PathBuf {
    home.join(".config/agentgate/feeds")
}

pub fn hash_feed_path(home: &Path) -> PathBuf {
    feeds_dir(home).join("malware_sha256.txt")
}

pub fn ip_feed_path(home: &Path) -> PathBuf {
    feeds_dir(home).join("malicious_ips.txt")
}

pub fn meta_path(home: &Path) -> PathBuf {
    feeds_dir(home).join("meta.json")
}

pub fn auto_sync_enabled() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("systemctl")
            .args(["--user", "is-active", "agentgate-feeds.timer"])
            .output()
            .ok()
            .is_some_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "active")
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("launchctl")
            .args(["list"])
            .output()
            .ok()
            .is_some_and(|o| String::from_utf8_lossy(&o.stdout).contains("io.agentgate.feeds"))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        false
    }
}

pub fn clamav_available() -> bool {
    std::process::Command::new("which")
        .arg("clamscan")
        .output()
        .is_ok_and(|o| o.status.success())
        || std::process::Command::new("which")
            .arg("clamdscan")
            .output()
            .is_ok_and(|o| o.status.success())
}

pub fn parse_sha256_feed(raw: &str) -> Vec<(String, String)> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let (hash_part, label) = t
            .split_once(';')
            .or_else(|| t.split_once(','))
            .map(|(h, d)| (h.trim(), d.trim()))
            .unwrap_or((t, "Threat-Intel IOC"));
        let h_low = hash_part.to_lowercase();
        if h_low.len() == 64
            && h_low.bytes().all(|b| b.is_ascii_hexdigit())
            && seen.insert(h_low.clone())
        {
            let safe_label = label.replace('\n', " ").chars().take(120).collect();
            out.push((h_low, safe_label));
        }
    }
    out
}

pub fn parse_ipv4_feed(raw: &str) -> Vec<Ipv4Addr> {
    let mut out = BTreeSet::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let tok = t.split_whitespace().next().unwrap_or("");
        if let Ok(ip) = tok.parse::<Ipv4Addr>()
            && !ip.is_loopback()
            && !ip.is_unspecified()
            && !ip.is_private()
        {
            out.insert(ip);
        }
    }
    out.into_iter().collect()
}

pub struct HashDb {
    map: HashMap<String, String>,
}

impl HashDb {
    pub fn load(home: &Path) -> Self {
        let mut map = HashMap::new();
        let p = hash_feed_path(home);
        if let Ok(raw) = fs::read_to_string(p) {
            for (h, label) in parse_sha256_feed(&raw) {
                map.insert(h, label);
            }
        }
        Self { map }
    }

    pub fn lookup(&self, sha256_hex: &str) -> Option<&str> {
        self.map.get(&sha256_hex.to_lowercase()).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }
}

pub fn load_malicious_ips(home: &Path) -> HashSet<Ipv4Addr> {
    let mut set = HashSet::new();
    let p = ip_feed_path(home);
    if let Ok(raw) = fs::read_to_string(p) {
        for ip in parse_ipv4_feed(&raw) {
            set.insert(ip);
        }
    }
    set
}

pub fn collect_feed_status(home: &Path) -> FeedStatus {
    let mut st = fs::read_to_string(meta_path(home))
        .ok()
        .and_then(|s| serde_json::from_str::<FeedStatus>(&s).ok())
        .unwrap_or_default();
    st.clamav_installed = clamav_available();
    st.auto_sync_active = auto_sync_enabled();
    if st.sha256_count == 0 && hash_feed_path(home).exists() {
        st.sha256_count = HashDb::load(home).len();
    }
    if st.malicious_ip_count == 0 && ip_feed_path(home).exists() {
        st.malicious_ip_count = load_malicious_ips(home).len();
    }
    st
}

fn atomic_write(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, content).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

pub fn update_feeds(home: &Path) -> Result<FeedStatus, String> {
    let dir = feeds_dir(home);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let yara_dir = home.join(".config/agentgate/yara");
    fs::create_dir_all(&yara_dir).map_err(|e| e.to_string())?;

    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(15))
        .build();

    let mut sources = Vec::new();
    let mut sha256_count = 0usize;
    let mut ip_set = BTreeSet::new();
    let mut yara_saved = 0usize;

    // 1. Malware SHA-256 hashes (text IOC list only, never malware samples)
    if let Ok(resp) = agent.get(HASH_FEED_URL).call()
        && let Ok(body) = resp.into_string()
    {
        let parsed = parse_sha256_feed(&body);
        if !parsed.is_empty() {
            let mut txt = String::from("# AgentGate Malware SHA-256 Threat-Intel Feed\n");
            for (h, label) in &parsed {
                txt.push_str(&format!("{h};{label}\n"));
            }
            atomic_write(&hash_feed_path(home), &txt)?;
            sha256_count = parsed.len();
            sources.push(format!("neo23x0-hash-iocs ({sha256_count})"));
        }
    }

    // 2. Live C2 & compromised IPv4 feeds
    for (name, url) in IP_FEEDS {
        if let Ok(resp) = agent.get(url).call()
            && let Ok(body) = resp.into_string()
        {
            let ips = parse_ipv4_feed(&body);
            if !ips.is_empty() {
                sources.push(format!("{name} ({})", ips.len()));
                for ip in ips {
                    ip_set.insert(ip);
                }
            }
        }
    }
    if !ip_set.is_empty() {
        let mut txt = String::from("# AgentGate Malicious/C2 IPv4 Blocklist Feed\n");
        for ip in &ip_set {
            txt.push_str(&format!("{ip}\n"));
        }
        atomic_write(&ip_feed_path(home), &txt)?;
    }

    // 3. Community YARA rules — compile-verify each with yara-x before saving!
    for (fname, url) in COMMUNITY_YARA_URLS {
        if let Ok(resp) = agent.get(url).call()
            && let Ok(body) = resp.into_string()
        {
            let mut compiler = Compiler::new();
            if compiler.add_source(body.as_str()).is_ok() {
                let _ = compiler.build();
                let dest = yara_dir.join(fname);
                if atomic_write(&dest, &body).is_ok() {
                    yara_saved += 1;
                    sources.push(format!("yara:{fname}"));
                }
            }
        }
    }

    let status = FeedStatus {
        updated_at: Utc::now().to_rfc3339(),
        sha256_count: if sha256_count > 0 {
            sha256_count
        } else {
            HashDb::load(home).len()
        },
        malicious_ip_count: if !ip_set.is_empty() {
            ip_set.len()
        } else {
            load_malicious_ips(home).len()
        },
        community_yara_files: yara_saved,
        clamav_installed: clamav_available(),
        auto_sync_active: auto_sync_enabled(),
        sources,
    };

    if status.sha256_count == 0 && status.malicious_ip_count == 0 {
        return Err("All threat-intel feeds failed to update (check network/proxy).".to_string());
    }

    let meta_json = serde_json::to_string_pretty(&status).map_err(|e| e.to_string())?;
    atomic_write(&meta_path(home), &format!("{meta_json}\n"))?;
    Ok(status)
}

pub fn run_feed_update(json_out: bool) -> ExitCode {
    match update_feeds(&config::home_dir()) {
        Ok(st) => {
            if json_out {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
            } else {
                println!(
                    "{} Updated threat-intel feeds | SHA-256: {} | C2 IPs: {} | Community YARA: {}",
                    "OK:".green().bold(),
                    st.sha256_count,
                    st.malicious_ip_count,
                    st.community_yara_files
                );
                for s in &st.sources {
                    println!("  - {s}");
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{} {e}", "ERROR:".red().bold());
            ExitCode::from(2)
        }
    }
}

pub fn run_feed_status(json_out: bool) -> ExitCode {
    let st = collect_feed_status(&config::home_dir());
    if json_out {
        println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
    } else {
        println!(
            "\n{} AgentGate Threat-Intel Feeds | SHA-256: {} | C2 IPs: {} | Community YARA: {} | ClamAV: {}",
            "🛡️".bold(),
            st.sha256_count,
            st.malicious_ip_count,
            st.community_yara_files,
            st.clamav_installed
        );
        if !st.updated_at.is_empty() {
            println!("  Updated At: {}", st.updated_at);
        }
        if !st.sources.is_empty() {
            println!("  Sources   : {}", st.sources.join(", "));
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sha256_and_ipv4_feeds_cleanly() {
        let h_raw = format!(
            "# comment\n{}\n{}\n",
            "a".repeat(64) + ";Sample Malware",
            "not-a-hash;bad"
        );
        let hs = parse_sha256_feed(&h_raw);
        assert_eq!(hs.len(), 1);
        assert_eq!(hs[0].1, "Sample Malware");

        let ip_raw =
            "# header\n198.51.100.10\n198.51.100.10\n127.0.0.1\n192.168.1.5\nbad_ip\n203.0.113.7\n";
        let ips = parse_ipv4_feed(ip_raw);
        assert_eq!(ips.len(), 2);
        assert!(ips.contains(&Ipv4Addr::new(198, 51, 100, 10)));
        assert!(ips.contains(&Ipv4Addr::new(203, 0, 113, 7)));
    }
}
