use crate::config;
use chrono::{DateTime, Utc};
use colored::Colorize;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;

const REPO_API_LATEST: &str = "https://api.github.com/repos/momo-api/agentgate/releases/latest";
const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const CACHE_TTL_SECS: i64 = 6 * 3600;
const MAX_ARCHIVE_BYTES: u64 = 100 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateStatus {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub asset_name: String,
    pub asset_url: String,
    pub checksums_url: String,
    pub checked_at: String,
    #[serde(default)]
    pub error: Option<String>,
}

pub fn cache_path(home: &Path) -> PathBuf {
    home.join(".config/agentgate/update_check.json")
}

pub fn parse_semver(v: &str) -> Option<(u64, u64, u64)> {
    let clean = v.trim().trim_start_matches(['v', 'V']);
    let core = clean.split('-').next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

pub fn target_triple() -> Option<&'static str> {
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some("x86_64-unknown-linux-gnu")
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Some("aarch64-apple-darwin")
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        Some("x86_64-apple-darwin")
    } else {
        None
    }
}

pub fn parse_sha256sum_for_asset(sums_txt: &str, asset_name: &str) -> Option<String> {
    for line in sums_txt.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let mut iter = t.splitn(2, char::is_whitespace);
        let hash = iter.next()?.trim().to_lowercase();
        let rest = iter.next()?.trim().trim_start_matches('*');
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let base = Path::new(rest)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(rest);
        if rest == asset_name || base == asset_name {
            return Some(hash);
        }
    }
    None
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn atomic_write(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, content).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

fn save_cache(home: &Path, st: &UpdateStatus) {
    if let Ok(raw) = serde_json::to_string_pretty(st) {
        let _ = atomic_write(&cache_path(home), &format!("{raw}\n"));
    }
}

fn append_update_audit(home: &Path, detail: &str) {
    let log_path = home.join(".config/agentgate/audit.jsonl");
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
        let ev = serde_json::json!({
            "ts": Utc::now().to_rfc3339(),
            "severity": "INFO",
            "event": "self_update",
            "server": "github-releases",
            "tool": "agentgate",
            "detail": detail
        });
        let _ = writeln!(f, "{ev}");
    }
}

fn err_status(err: String) -> UpdateStatus {
    UpdateStatus {
        current_version: CURRENT_VERSION.to_string(),
        latest_version: CURRENT_VERSION.to_string(),
        update_available: false,
        release_url: String::new(),
        asset_name: String::new(),
        asset_url: String::new(),
        checksums_url: String::new(),
        checked_at: Utc::now().to_rfc3339(),
        error: Some(err),
    }
}

pub fn check_for_updates(home: &Path, force: bool) -> UpdateStatus {
    if !force
        && let Ok(raw) = fs::read_to_string(cache_path(home))
        && let Ok(cached) = serde_json::from_str::<UpdateStatus>(&raw)
        && cached.current_version == CURRENT_VERSION
        && cached.error.is_none()
        && let Ok(ts) = DateTime::parse_from_rfc3339(&cached.checked_at)
        && (Utc::now() - ts.with_timezone(&Utc)).num_seconds() < CACHE_TTL_SECS
    {
        return cached;
    }

    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(10))
        .build();
    let resp = match agent
        .get(REPO_API_LATEST)
        .set("User-Agent", &format!("agentgate/{CURRENT_VERSION}"))
        .set("Accept", "application/vnd.github+json")
        .call()
    {
        Ok(r) => r,
        Err(e) => return err_status(format!("Failed to check GitHub releases: {e}")),
    };

    let body: Value = match resp.into_json() {
        Ok(v) => v,
        Err(e) => return err_status(format!("Invalid GitHub release JSON: {e}")),
    };

    let tag = body
        .get("tag_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if tag.is_empty() {
        return err_status("Latest release missing tag_name".to_string());
    }
    let latest_clean = tag.trim_start_matches(['v', 'V']).to_string();
    let release_url = body
        .get("html_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let expected_asset = target_triple()
        .map(|t| format!("agentgate-{tag}-{t}.tar.gz"))
        .unwrap_or_default();
    let mut asset_name = String::new();
    let mut asset_url = String::new();
    let mut checksums_url = String::new();

    if let Some(assets) = body.get("assets").and_then(Value::as_array) {
        for a in assets {
            let name = a.get("name").and_then(Value::as_str).unwrap_or("");
            let url = a
                .get("browser_download_url")
                .and_then(Value::as_str)
                .unwrap_or("");
            if !expected_asset.is_empty() && name == expected_asset {
                asset_name = name.to_string();
                asset_url = url.to_string();
            } else if name == "SHA256SUMS.txt" {
                checksums_url = url.to_string();
            }
        }
    }

    let status = UpdateStatus {
        current_version: CURRENT_VERSION.to_string(),
        latest_version: latest_clean.clone(),
        update_available: is_newer_version(CURRENT_VERSION, &latest_clean),
        release_url,
        asset_name,
        asset_url,
        checksums_url,
        checked_at: Utc::now().to_rfc3339(),
        error: None,
    };
    save_cache(home, &status);
    status
}

#[cfg(unix)]
fn set_executable(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path).map_err(|e| e.to_string())?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).map_err(|e| e.to_string())
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) -> Result<(), String> {
    Ok(())
}

fn atomic_install_file(src: &Path, dst: &Path) -> Result<(), String> {
    let parent = dst
        .parent()
        .ok_or_else(|| format!("Invalid destination path: {}", dst.display()))?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let fname = dst
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("agentgate");
    let staged = parent.join(format!(".{fname}.new.{}", std::process::id()));
    fs::copy(src, &staged).map_err(|e| e.to_string())?;
    set_executable(&staged)?;
    fs::rename(&staged, dst).map_err(|e| {
        let _ = fs::remove_file(&staged);
        e.to_string()
    })
}

fn restart_services(home: &Path, defer_restart: bool) {
    #[cfg(target_os = "linux")]
    {
        let _ = home;
        if defer_restart {
            use std::process::Stdio;
            let _ = Command::new("sh")
                .args([
                    "-c",
                    "sleep 1 && systemctl --user restart agentgate-ui.service agentgate-guard.service agentgate-tray.service",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        } else {
            let _ = Command::new("systemctl")
                .args([
                    "--user",
                    "restart",
                    "agentgate-ui.service",
                    "agentgate-guard.service",
                    "agentgate-tray.service",
                ])
                .status();
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = defer_restart;
        let dir = home.join("Library/LaunchAgents");
        for name in ["io.agentgate.ui.plist", "io.agentgate.audit.plist"] {
            let p = dir.join(name);
            if p.exists() {
                let _ = Command::new("launchctl").args(["unload"]).arg(&p).status();
                let _ = Command::new("launchctl")
                    .args(["load", "-w"])
                    .arg(&p)
                    .status();
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (home, defer_restart);
    }
}

pub fn perform_self_update(
    home: &Path,
    force: bool,
    defer_restart: bool,
) -> Result<String, String> {
    let st = check_for_updates(home, true);
    if let Some(err) = st.error {
        return Err(err);
    }
    if !st.update_available && !force {
        return Ok(format!("Already up to date (v{})", st.current_version));
    }
    if st.asset_url.is_empty() || st.asset_name.is_empty() {
        return Err(format!(
            "No release binary asset found for platform target ({:?})",
            target_triple()
        ));
    }
    if st.checksums_url.is_empty() {
        return Err(
            "Release is missing SHA256SUMS.txt; aborting update (fail-closed).".to_string(),
        );
    }

    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(60))
        .build();
    let sums_txt = agent
        .get(&st.checksums_url)
        .set("User-Agent", &format!("agentgate/{CURRENT_VERSION}"))
        .call()
        .map_err(|e| format!("Failed to download SHA256SUMS.txt: {e}"))?
        .into_string()
        .map_err(|e| format!("Failed to read SHA256SUMS.txt: {e}"))?;

    let expected_sha = parse_sha256sum_for_asset(&sums_txt, &st.asset_name)
        .ok_or_else(|| format!("Asset '{}' not listed in SHA256SUMS.txt", st.asset_name))?;

    let tar_resp = agent
        .get(&st.asset_url)
        .set("User-Agent", &format!("agentgate/{CURRENT_VERSION}"))
        .call()
        .map_err(|e| format!("Failed to download {}: {e}", st.asset_name))?;
    let mut tar_bytes = Vec::new();
    tar_resp
        .into_reader()
        .take(MAX_ARCHIVE_BYTES)
        .read_to_end(&mut tar_bytes)
        .map_err(|e| format!("Failed to read release archive: {e}"))?;

    let actual_sha = sha256_bytes(&tar_bytes);
    if actual_sha != expected_sha {
        return Err(format!(
            "SHA-256 verification failed for {}: expected {expected_sha}, got {actual_sha}",
            st.asset_name
        ));
    }

    let tmp_dir = std::env::temp_dir().join(format!("agentgate-update-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).map_err(|e| e.to_string())?;

    let result = (|| -> Result<(), String> {
        let tar_path = tmp_dir.join(&st.asset_name);
        fs::write(&tar_path, &tar_bytes).map_err(|e| e.to_string())?;

        let tar_ok = Command::new("tar")
            .args(["-xzf"])
            .arg(&tar_path)
            .arg("-C")
            .arg(&tmp_dir)
            .status()
            .map_err(|e| format!("Failed to run tar: {e}"))?
            .success();
        if !tar_ok {
            return Err("Failed to extract release archive".to_string());
        }

        let pkg_dir = tmp_dir.join(st.asset_name.trim_end_matches(".tar.gz"));
        let new_bin = pkg_dir.join("agentgate");
        if !new_bin.is_file() {
            return Err(format!(
                "Extracted archive missing binary: {}",
                new_bin.display()
            ));
        }
        set_executable(&new_bin)?;

        let smoke_ok = Command::new(&new_bin)
            .arg("--version")
            .status()
            .map_err(|e| format!("New binary smoke test failed to spawn: {e}"))?
            .success();
        if !smoke_ok {
            return Err("New binary failed --version smoke test; aborting install.".to_string());
        }

        let target_exe =
            std::env::current_exe().unwrap_or_else(|_| home.join(".local/bin/agentgate"));
        atomic_install_file(&new_bin, &target_exe)?;

        let new_tray = pkg_dir.join("scripts/agentgate-tray.py");
        let dst_tray = home.join(".local/bin/agentgate-tray");
        if new_tray.is_file() && dst_tray.exists() {
            let _ = atomic_install_file(&new_tray, &dst_tray);
        }
        Ok(())
    })();

    let _ = fs::remove_dir_all(&tmp_dir);
    result?;

    let msg = format!(
        "Updated AgentGate v{} -> v{} (SHA-256 verified)",
        st.current_version, st.latest_version
    );
    let updated_cache = UpdateStatus {
        current_version: st.latest_version.clone(),
        update_available: false,
        checked_at: Utc::now().to_rfc3339(),
        ..st
    };
    save_cache(home, &updated_cache);
    append_update_audit(home, &msg);
    restart_services(home, defer_restart);
    Ok(msg)
}

pub fn run_update(check_only: bool, force: bool, json_out: bool) -> ExitCode {
    let home = config::home_dir();
    if check_only {
        let st = check_for_updates(&home, true);
        if json_out {
            println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
        } else if let Some(err) = &st.error {
            eprintln!("{} {err}", "ERROR:".red().bold());
        } else if st.update_available {
            println!(
                "{} Update available: v{} -> v{} ({})",
                "UPDATE:".green().bold(),
                st.current_version,
                st.latest_version,
                st.release_url
            );
        } else {
            println!(
                "{} AgentGate v{} is up to date (latest: v{}).",
                "OK:".green().bold(),
                st.current_version,
                st.latest_version
            );
        }
        return if st.error.is_some() {
            ExitCode::from(2)
        } else {
            ExitCode::SUCCESS
        };
    }

    match perform_self_update(&home, force, false) {
        Ok(msg) => {
            if json_out {
                println!("{}", serde_json::json!({"ok": true, "message": msg}));
            } else {
                println!("{} {msg}", "OK:".green().bold());
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            if json_out {
                println!("{}", serde_json::json!({"ok": false, "error": e}));
            } else {
                eprintln!("{} {e}", "ERROR:".red().bold());
            }
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_works() {
        assert_eq!(parse_semver("1.1.1"), Some((1, 1, 1)));
        assert_eq!(parse_semver("v1.2.0"), Some((1, 2, 0)));
        assert_eq!(parse_semver("v1.2.0-rc1"), Some((1, 2, 0)));
        assert!(is_newer_version("1.1.1", "1.2.0"));
        assert!(is_newer_version("1.1.1", "v1.2.0"));
        assert!(!is_newer_version("1.2.0", "1.2.0"));
        assert!(!is_newer_version("1.2.0", "1.1.0"));
        assert!(!is_newer_version("1.2.0", "invalid"));
    }

    #[test]
    fn parses_sha256sums_and_hashes_bytes() {
        let sum_a = "a".repeat(64);
        let sum_b = "b".repeat(64);
        let txt = format!(
            "# comment\n{sum_a}  agentgate-v1.2.0-x86_64-unknown-linux-gnu.tar.gz\n{sum_b} *dist/agentgate-v1.2.0-aarch64-apple-darwin.tar.gz\n"
        );
        assert_eq!(
            parse_sha256sum_for_asset(&txt, "agentgate-v1.2.0-x86_64-unknown-linux-gnu.tar.gz")
                .as_deref(),
            Some(sum_a.as_str())
        );
        assert_eq!(
            parse_sha256sum_for_asset(&txt, "agentgate-v1.2.0-aarch64-apple-darwin.tar.gz")
                .as_deref(),
            Some(sum_b.as_str())
        );
        assert_eq!(parse_sha256sum_for_asset(&txt, "missing.tar.gz"), None);
        assert_eq!(
            sha256_bytes(b"agentgate"),
            "f65a36938ea9327fb85468ac0356866ed9f41e39e7b8d5900a3753bf077f452b"
        );
    }
}
