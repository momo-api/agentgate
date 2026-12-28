use crate::config;
use colored::Colorize;
use serde::Serialize;
#[cfg(target_os = "linux")]
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;
use std::process::ExitCode;

#[derive(Debug, Clone, Serialize)]
pub struct ShieldStatus {
    pub os: String,
    pub kernel: String,
    pub bpf_lsm_enabled: bool,
    pub btf_present: bool,
    pub bpf_obj_path: String,
    pub bpf_obj_ready: bool,
    pub shield_service_active: bool,
    pub guard_service_active: bool,
    pub tray_service_active: bool,
    pub enforcement_mode: String,
    pub auto_quarantine: bool,
    pub active_summary: String,
}

pub fn default_bpf_obj_path() -> PathBuf {
    let sys_path = PathBuf::from("/usr/local/share/agentgate/agentgate_lsm.bpf.o");
    if sys_path.exists() {
        return sys_path;
    }
    config::home_dir().join(".local/share/agentgate/agentgate_lsm.bpf.o")
}

#[cfg(target_os = "linux")]
pub fn collect_shield_status(custom_obj: Option<&Path>) -> ShieldStatus {
    let home = config::home_dir();
    let pol = crate::policy::load_policy(&home);
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_default()
        .trim()
        .to_string();
    let lsm = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    let bpf_lsm_enabled = lsm.split(',').any(|x| x.trim() == "bpf");
    let btf_present = Path::new("/sys/kernel/btf/vmlinux").exists();
    let obj_path = custom_obj
        .map(PathBuf::from)
        .unwrap_or_else(default_bpf_obj_path);
    let bpf_obj_ready = obj_path.exists();

    let shield_service_active = Command::new("systemctl")
        .args(["is-active", "--quiet", "agentgate-shield.service"])
        .status()
        .is_ok_and(|s| s.success());
    let guard_service_active = Command::new("systemctl")
        .args(["--user", "is-active", "--quiet", "agentgate-guard.service"])
        .status()
        .is_ok_and(|s| s.success());
    let tray_service_active = Command::new("systemctl")
        .args(["--user", "is-active", "--quiet", "agentgate-tray.service"])
        .status()
        .is_ok_and(|s| s.success());

    let active_summary = if shield_service_active {
        "KERNEL_ENFORCING"
    } else if guard_service_active {
        "USER_GUARD_ACTIVE"
    } else if bpf_lsm_enabled && btf_present && bpf_obj_ready {
        "READY_TO_ENABLE"
    } else {
        "STANDBY"
    }
    .to_string();

    ShieldStatus {
        os: "linux".to_string(),
        kernel,
        bpf_lsm_enabled,
        btf_present,
        bpf_obj_path: obj_path.display().to_string(),
        bpf_obj_ready,
        shield_service_active,
        guard_service_active,
        tray_service_active,
        enforcement_mode: pol.enforcement_mode,
        auto_quarantine: pol.auto_quarantine,
        active_summary,
    }
}

#[cfg(not(target_os = "linux"))]
pub fn collect_shield_status(custom_obj: Option<&Path>) -> ShieldStatus {
    let pol = crate::policy::load_policy(&config::home_dir());
    let obj_path = custom_obj
        .map(PathBuf::from)
        .unwrap_or_else(default_bpf_obj_path);
    ShieldStatus {
        os: std::env::consts::OS.to_string(),
        kernel: "non-linux".to_string(),
        bpf_lsm_enabled: false,
        btf_present: false,
        bpf_obj_path: obj_path.display().to_string(),
        bpf_obj_ready: false,
        shield_service_active: false,
        guard_service_active: false,
        tray_service_active: false,
        enforcement_mode: pol.enforcement_mode,
        auto_quarantine: pol.auto_quarantine,
        active_summary: "ENDPOINT_SECURITY_PLANNED".to_string(),
    }
}

pub fn print_shield_status(custom_obj: Option<&Path>, json_out: bool) -> ExitCode {
    let st = collect_shield_status(custom_obj);
    if json_out {
        println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
    } else {
        println!(
            "\n{} AgentGate Kernel & Real-Time Shield | Status: {}",
            "🛡️".bold(),
            st.active_summary.cyan().bold()
        );
        println!("  OS / Kernel        : {} / {}", st.os, st.kernel);
        println!("  BPF LSM Enabled    : {}", st.bpf_lsm_enabled);
        println!("  BTF vmlinux        : {}", st.btf_present);
        println!(
            "  eBPF Object Ready  : {} ({})",
            st.bpf_obj_ready, st.bpf_obj_path
        );
        println!("  Kernel Shield Svc  : {}", st.shield_service_active);
        println!("  User Guard Svc     : {}", st.guard_service_active);
        println!("  Desktop Tray Svc   : {}", st.tray_service_active);
        println!(
            "  HIPS Policy Mode   : {} (auto_quarantine={})",
            st.enforcement_mode, st.auto_quarantine
        );
    }
    ExitCode::SUCCESS
}

/// Expand configured `protected_paths` into ONLY truly sensitive credential files.
/// Never returns directory inodes (e.g. `~/.ssh`) or public/non-secret metadata
/// (`known_hosts`, `*.pub`, `~/.ssh/config`, `~/.aws/config`, `~/.gnupg/pubring.*`),
/// so benign tools like `curl`, `ls`, or `ssh` are not falsely blocked.
#[allow(dead_code)]
pub fn collect_vault_file_targets(home: &Path, protected_paths: &[String]) -> Vec<PathBuf> {
    let mut targets = Vec::new();
    for raw in protected_paths {
        if let Some(dir_raw) = raw.strip_suffix("/*.kdbx") {
            let dir = crate::policy::expand_tilde(home, dir_raw);
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for e in entries.flatten() {
                    let fp = e.path();
                    if fp.is_file()
                        && fp
                            .extension()
                            .and_then(|s| s.to_str())
                            .is_some_and(|x| x.eq_ignore_ascii_case("kdbx"))
                    {
                        targets.push(fp);
                    }
                }
            }
            continue;
        }

        let p = crate::policy::expand_tilde(home, raw);
        let norm = raw.trim_end_matches('/');
        if norm == "~/.ssh" {
            if let Ok(entries) = std::fs::read_dir(&p) {
                for e in entries.flatten() {
                    let fp = e.path();
                    if !fp.is_file() {
                        continue;
                    }
                    let name = fp
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_lowercase();
                    if name.ends_with(".pub")
                        || name == "known_hosts"
                        || name == "known_hosts.old"
                        || name.contains("known_hosts")
                        || name == "config"
                        || name == "environment"
                    {
                        continue;
                    }
                    targets.push(fp);
                }
            }
        } else if norm == "~/.aws" {
            if let Ok(entries) = std::fs::read_dir(&p) {
                for e in entries.flatten() {
                    let fp = e.path();
                    if !fp.is_file() {
                        continue;
                    }
                    let name = fp
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_lowercase();
                    if name == "config" {
                        continue;
                    }
                    targets.push(fp);
                }
            }
        } else if norm == "~/.kube" {
            if let Ok(entries) = std::fs::read_dir(&p) {
                for e in entries.flatten() {
                    let fp = e.path();
                    if !fp.is_file() {
                        continue;
                    }
                    let name = fp
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_lowercase();
                    if name == "config" || name.ends_with(".key") || name.ends_with(".pem") {
                        targets.push(fp);
                    }
                }
            }
        } else if norm == "~/.gnupg" {
            let secring = p.join("secring.gpg");
            if secring.is_file() {
                targets.push(secring);
            }
            let priv_dir = p.join("private-keys-v1.d");
            if let Ok(entries) = std::fs::read_dir(&priv_dir) {
                for e in entries.flatten() {
                    let fp = e.path();
                    if fp.is_file() {
                        targets.push(fp);
                    }
                }
            }
        } else if p.is_file() {
            targets.push(p);
        }
    }
    targets
}

#[cfg(target_os = "linux")]
pub fn run_shield_daemon(bpf_obj: Option<&Path>, mode_override: Option<&str>) -> ExitCode {
    use crate::{guard, policy, proc_tree};
    use aya::maps::{Array, HashMap, RingBuf};
    use aya::programs::Lsm;
    use aya::{Btf, Ebpf};
    use chrono::Utc;
    use std::net::Ipv4Addr;
    use std::os::unix::fs::MetadataExt;
    use std::time::{Duration, Instant};

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ShieldEvent {
        ts_ns: u64,
        pid: u32,
        ppid: u32,
        uid: u32,
        event_type: u32,
        target_ino: u64,
        dst_ip: u32,
        dst_port: u16,
        blocked: u8,
        _pad: u8,
        comm: [u8; 16],
    }

    let home = config::home_dir();
    let obj_path = bpf_obj
        .map(PathBuf::from)
        .unwrap_or_else(default_bpf_obj_path);
    if !obj_path.exists() {
        eprintln!(
            "{} eBPF object not found at {}. Compile with `bash bpf/build_bpf.sh`.",
            "ERROR:".red().bold(),
            obj_path.display()
        );
        return ExitCode::from(2);
    }

    let btf = match Btf::from_sys_fs() {
        Ok(b) => b,
        Err(e) => {
            eprintln!(
                "{} Failed to load kernel BTF (/sys/kernel/btf/vmlinux): {e}",
                "ERROR:".red().bold()
            );
            return ExitCode::from(2);
        }
    };

    let mut bpf = match Ebpf::load_file(&obj_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!(
                "{} Failed to load eBPF LSM object (requires root / CAP_BPF + CAP_PERFMON): {e}",
                "ERROR:".red().bold()
            );
            return ExitCode::from(2);
        }
    };

    for (prog_name, hook) in [
        ("agentgate_file_open", "file_open"),
        ("agentgate_bprm_check", "bprm_check_security"),
        ("agentgate_socket_connect", "socket_connect"),
    ] {
        let Some(prog) = bpf.program_mut(prog_name) else {
            eprintln!("{} Missing BPF program {prog_name}", "ERROR:".red().bold());
            return ExitCode::from(2);
        };
        let lsm: &mut Lsm = match prog.try_into() {
            Ok(l) => l,
            Err(e) => {
                eprintln!(
                    "{} {prog_name} is not an LSM program: {e}",
                    "ERROR:".red().bold()
                );
                return ExitCode::from(2);
            }
        };
        if let Err(e) = lsm.load(hook, &btf) {
            eprintln!(
                "{} Failed to load LSM hook {hook}: {e}",
                "ERROR:".red().bold()
            );
            return ExitCode::from(2);
        }
        if let Err(e) = lsm.attach() {
            eprintln!(
                "{} Failed to attach LSM hook {hook}: {e}",
                "ERROR:".red().bold()
            );
            return ExitCode::from(2);
        }
        eprintln!("[agentgate-shield] attached lsm/{hook}");
    }

    let mut inode_paths: std::collections::HashMap<u64, String> = std::collections::HashMap::new();
    let mut last_pol_mtime: Option<std::time::SystemTime> = None;
    let mut last_ip_mtime: Option<std::time::SystemTime> = None;
    let ui_port = config::load_config().ui_port.unwrap_or(17654);
    let ingest_url = format!("http://127.0.0.1:{ui_port}/api/alerts/ingest");
    let http_agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(2))
        .build();

    let file_mtime = |p: &Path| fs::metadata(p).ok().and_then(|m| m.modified().ok());

    let mut sync_policy = |bpf: &mut Ebpf,
                           inode_paths: &mut std::collections::HashMap<u64, String>,
                           force: bool| {
        let pol_path = policy::policy_path(&home);
        let ip_path = crate::feeds::ip_feed_path(&home);
        let cur_pol_m = file_mtime(&pol_path);
        let cur_ip_m = file_mtime(&ip_path);
        let pol_changed = force || cur_pol_m != last_pol_mtime;
        let ip_changed = force || cur_ip_m != last_ip_mtime;
        if !pol_changed && !ip_changed {
            return;
        }
        last_pol_mtime = cur_pol_m;
        last_ip_mtime = cur_ip_m;

        let pol = policy::load_policy(&home);
        if pol_changed {
            let enforce_val: u32 = match mode_override.unwrap_or(&pol.enforcement_mode) {
                "enforce" => 1,
                _ => 0,
            };
            if let Some(m) = bpf.map_mut("CONFIG_MAP")
                && let Ok(mut arr) = Array::<_, u32>::try_from(m)
            {
                let _ = arr.set(0, &enforce_val, 0);
            }

            if let Some(m) = bpf.map_mut("TRUSTED_COMMS")
                && let Ok(mut map) = HashMap::<_, [u8; 16], u32>::try_from(m)
            {
                for name in &pol.trusted_binaries {
                    let mut key = [0u8; 16];
                    let bytes = name.as_bytes();
                    let n = bytes.len().min(15);
                    key[..n].copy_from_slice(&bytes[..n]);
                    let _ = map.insert(&key, &1u32, 0);
                }
            }

            if let Some(m) = bpf.map_mut("PROTECTED_INODES")
                && let Ok(mut map) = HashMap::<_, u64, u32>::try_from(m)
            {
                let mut new_inodes: std::collections::HashMap<u64, String> =
                    std::collections::HashMap::new();
                for fp in collect_vault_file_targets(&home, &pol.protected_paths) {
                    if let Ok(meta) = fs::metadata(&fp) {
                        new_inodes.insert(meta.ino(), fp.display().to_string());
                    }
                }
                for old_ino in inode_paths.keys() {
                    if !new_inodes.contains_key(old_ino) {
                        let _ = map.remove(old_ino);
                    }
                }
                for ino in new_inodes.keys() {
                    let _ = map.insert(ino, &1u32, 0);
                }
                *inode_paths = new_inodes;
                eprintln!(
                    "[agentgate-shield] synced {} protected vault inodes & {} trusted comms",
                    inode_paths.len(),
                    pol.trusted_binaries.len()
                );
            }
        }

        if let Some(m) = bpf.map_mut("BLOCKED_IPV4")
            && let Ok(mut map) = HashMap::<_, u32, u32>::try_from(m)
        {
            let mut loaded = 0usize;
            for ip_s in &pol.blocked_ips {
                if let Ok(ip) = ip_s.parse::<Ipv4Addr>() {
                    let ip_be = u32::from_ne_bytes(ip.octets());
                    if map.insert(&ip_be, &1u32, 0).is_ok() {
                        loaded += 1;
                    }
                }
            }
            for ip in crate::feeds::load_malicious_ips(&home) {
                if loaded >= 30_000 {
                    break;
                }
                let ip_be = u32::from_ne_bytes(ip.octets());
                if map.insert(&ip_be, &1u32, 0).is_ok() {
                    loaded += 1;
                }
            }
            eprintln!(
                "[agentgate-shield] loaded {loaded} denylisted C2/malicious IPv4 entries into eBPF"
            );
        }
    };

    sync_policy(&mut bpf, &mut inode_paths, true);
    eprintln!(
        "[agentgate-shield] CO-RE eBPF LSM kernel shield ACTIVE (mode={})",
        mode_override.unwrap_or("policy")
    );

    let mut dedup: std::collections::HashMap<(u32, String, String), Instant> =
        std::collections::HashMap::new();
    let mut last_sync = Instant::now();
    loop {
        if let Some(m) = bpf.map_mut("EVENTS")
            && let Ok(mut rb) = RingBuf::try_from(m)
        {
            while let Some(item) = rb.next() {
                if item.len() >= std::mem::size_of::<ShieldEvent>() {
                    let ev =
                        unsafe { std::ptr::read_unaligned(item.as_ptr() as *const ShieldEvent) };
                    let comm_end = ev.comm.iter().position(|&b| b == 0).unwrap_or(16);
                    let comm = String::from_utf8_lossy(&ev.comm[..comm_end]).to_string();
                    let path_label = inode_paths
                        .get(&ev.target_ino)
                        .cloned()
                        .unwrap_or_else(|| format!("inode:{}", ev.target_ino));
                    let (rule_id, title, target) = match ev.event_type {
                        1 => (
                            "EBPF-VAULT",
                            if ev.blocked != 0 {
                                "Kernel blocked unauthorized credential vault read"
                            } else {
                                "Monitored credential vault read"
                            }
                            .to_string(),
                            format!("{path_label} by {comm}"),
                        ),
                        2 => (
                            "EBPF-EXEC",
                            "Kernel blocked execution of flagged inode".to_string(),
                            format!("{path_label} by {comm}"),
                        ),
                        _ => {
                            let ip = Ipv4Addr::from(ev.dst_ip.to_ne_bytes());
                            (
                                "EBPF-NET",
                                "Kernel blocked outbound connect to denylisted IP".to_string(),
                                format!("{ip}:{} by {comm}", ev.dst_port),
                            )
                        }
                    };
                    let now = Instant::now();
                    let key = (ev.event_type, comm.clone(), target.clone());
                    if let Some(prev) = dedup.get(&key)
                        && now.duration_since(*prev) < Duration::from_secs(10)
                    {
                        continue;
                    }
                    dedup.insert(key, now);
                    if dedup.len() > 2000 {
                        dedup.retain(|_, t| now.duration_since(*t) < Duration::from_secs(10));
                    }

                    eprintln!(
                        "[agentgate-shield] {} [{}] {} | target={} | pid={} comm={}",
                        if ev.blocked != 0 { "BLOCK" } else { "OBSERVE" },
                        rule_id,
                        title,
                        target,
                        ev.pid,
                        comm
                    );

                    let lineage = proc_tree::inspect_pid(ev.pid);
                    let alert = guard::PendingAlert {
                        id: format!("bpf_{}_{}", Utc::now().format("%Y%m%d%H%M%S%3f"), ev.pid),
                        ts: Utc::now().to_rfc3339(),
                        severity: if ev.blocked != 0 { "CRITICAL" } else { "HIGH" }.to_string(),
                        source: "ebpf-lsm".to_string(),
                        rule_id: rule_id.to_string(),
                        title,
                        target,
                        pid: Some(ev.pid),
                        process_tree: Some(lineage.summary),
                        quarantine_id: None,
                        binary_name: Some(comm),
                        remote_ip: if ev.event_type == 3 {
                            Some(Ipv4Addr::from(ev.dst_ip.to_ne_bytes()).to_string())
                        } else {
                            None
                        },
                        remote_port: if ev.event_type == 3 {
                            Some(ev.dst_port)
                        } else {
                            None
                        },
                        acked: false,
                    };
                    if http_agent.post(&ingest_url).send_json(&alert).is_err() {
                        guard::push_alert(&home, alert);
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(120));
        if last_sync.elapsed() > Duration::from_secs(5) {
            sync_policy(&mut bpf, &mut inode_paths, false);
            last_sync = Instant::now();
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn run_shield_daemon(_bpf_obj: Option<&Path>, _mode_override: Option<&str>) -> ExitCode {
    eprintln!(
        "{} CO-RE eBPF LSM shield is Linux-only. macOS uses EndpointSecurity (planned).",
        "ERROR:".red().bold()
    );
    ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn vault_targets_protect_secrets_and_skip_public_ssh_files() {
        let dir = tempdir().unwrap();
        let home = dir.path();

        let ssh = home.join(".ssh");
        fs::create_dir_all(&ssh).unwrap();
        for f in [
            "known_hosts",
            "example-known_hosts",
            "example.pub",
            "config",
            "id_ed25519",
            "authorized_keys",
        ] {
            fs::write(ssh.join(f), "x").unwrap();
        }

        let aws = home.join(".aws");
        fs::create_dir_all(&aws).unwrap();
        fs::write(aws.join("config"), "x").unwrap();
        fs::write(aws.join("credentials"), "x").unwrap();

        let kube = home.join(".kube");
        fs::create_dir_all(&kube).unwrap();
        fs::write(kube.join("config"), "x").unwrap();

        let gnupg = home.join(".gnupg");
        let gnupg_priv = gnupg.join("private-keys-v1.d");
        fs::create_dir_all(&gnupg_priv).unwrap();
        fs::write(gnupg.join("pubring.kbx"), "x").unwrap();
        fs::write(gnupg_priv.join("abc.key"), "x").unwrap();

        let chrome = home.join(".config/google-chrome/Default");
        fs::create_dir_all(&chrome).unwrap();
        fs::write(chrome.join("Login Data"), "x").unwrap();

        let docs = home.join("文档");
        fs::create_dir_all(&docs).unwrap();
        fs::write(docs.join("vault.kdbx"), "x").unwrap();

        let protected = vec![
            "~/.ssh".into(),
            "~/.aws".into(),
            "~/.kube".into(),
            "~/.gnupg".into(),
            "~/.config/google-chrome/Default/Login Data".into(),
            "~/文档/*.kdbx".into(),
        ];
        let got = collect_vault_file_targets(home, &protected);

        // Must skip directories & public/metadata files
        for skip in [
            ssh.clone(),
            ssh.join("known_hosts"),
            ssh.join("example-known_hosts"),
            ssh.join("example.pub"),
            ssh.join("config"),
            aws.join("config"),
            gnupg.join("pubring.kbx"),
        ] {
            assert!(!got.contains(&skip), "should not lock {}", skip.display());
        }

        // Must protect actual secrets
        for keep in [
            ssh.join("id_ed25519"),
            ssh.join("authorized_keys"),
            aws.join("credentials"),
            kube.join("config"),
            gnupg_priv.join("abc.key"),
            chrome.join("Login Data"),
            docs.join("vault.kdbx"),
        ] {
            assert!(got.contains(&keep), "must lock {}", keep.display());
        }
    }
}
