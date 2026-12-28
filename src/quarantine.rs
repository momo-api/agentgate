use crate::config;
use chrono::Utc;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const XOR_KEY: u8 = 0xA5;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub reason: String,
    pub rule_id: String,
    pub quarantined_at: String,
    pub original_mode: u32,
    pub status: String, // QUARANTINED | RESTORED | DELETED
}

pub fn vault_dir(home: &Path) -> PathBuf {
    home.join(".local/share/agentgate/quarantine")
}

fn index_path(home: &Path) -> PathBuf {
    vault_dir(home).join("index.json")
}

fn load_index(home: &Path) -> Vec<QuarantineEntry> {
    let p = index_path(home);
    let Ok(raw) = fs::read_to_string(p) else {
        return vec![];
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_index(home: &Path, entries: &[QuarantineEntry]) -> Result<(), String> {
    let dir = vault_dir(home);
    ensure_vault_dir(&dir)?;
    let raw = serde_json::to_string_pretty(entries).map_err(|e| e.to_string())?;
    fs::write(index_path(home), format!("{raw}\n")).map_err(|e| e.to_string())
}

fn ensure_vault_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("create vault dir {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn xor_transform(data: &[u8]) -> Vec<u8> {
    data.iter().map(|b| b ^ XOR_KEY).collect()
}

fn append_audit_event(home: &Path, event: serde_json::Value) {
    let log_path = home.join(".config/agentgate/audit.jsonl");
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
        let _ = writeln!(f, "{event}");
    }
}

pub fn quarantine_file_in(
    home: &Path,
    path: &Path,
    rule_id: &str,
    reason: &str,
) -> Result<QuarantineEntry, String> {
    if !path.is_file() {
        return Err(format!("Target is not a regular file: {}", path.display()));
    }
    let dir = vault_dir(home);
    ensure_vault_dir(&dir)?;

    let abs = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if abs.starts_with(&dir) {
        return Err("File is already inside the quarantine vault".to_string());
    }

    let bytes = fs::read(&abs).map_err(|e| format!("read {}: {e}", abs.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let sha256 = hex::encode(hasher.finalize());
    let size_bytes = bytes.len() as u64;

    #[cfg(unix)]
    let original_mode = {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(&abs)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0o644)
    };
    #[cfg(not(unix))]
    let original_mode = 0o644u32;

    let ts = Utc::now();
    let short_hash = &sha256[..8.min(sha256.len())];
    let id = format!("{}_{}", ts.format("%Y%m%d%H%M%S%3f"), short_hash);
    let qbin = dir.join(format!("{id}.qbin"));

    let neutralized = xor_transform(&bytes);
    fs::write(&qbin, &neutralized).map_err(|e| format!("write {}: {e}", qbin.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&qbin, fs::Permissions::from_mode(0o400));
    }

    fs::remove_file(&abs).map_err(|e| {
        let _ = fs::remove_file(&qbin);
        format!("remove original {}: {e}", abs.display())
    })?;

    let entry = QuarantineEntry {
        id: id.clone(),
        original_path: abs.display().to_string(),
        sha256,
        size_bytes,
        reason: reason.to_string(),
        rule_id: rule_id.to_string(),
        quarantined_at: ts.to_rfc3339(),
        original_mode,
        status: "QUARANTINED".to_string(),
    };

    let mut entries = load_index(home);
    entries.push(entry.clone());
    save_index(home, &entries)?;

    append_audit_event(
        home,
        serde_json::json!({
            "ts": entry.quarantined_at,
            "severity": "CRITICAL",
            "event": "file_quarantined",
            "server": rule_id,
            "tool": entry.original_path,
            "detail": format!("id={id} reason={reason}")
        }),
    );

    Ok(entry)
}

pub fn quarantine_file(
    path: &Path,
    rule_id: &str,
    reason: &str,
) -> Result<QuarantineEntry, String> {
    quarantine_file_in(&config::home_dir(), path, rule_id, reason)
}

pub fn list_quarantine(home: &Path) -> Vec<QuarantineEntry> {
    let mut entries = load_index(home);
    entries.reverse();
    entries
}

pub fn restore_entry(home: &Path, id: &str) -> Result<QuarantineEntry, String> {
    let mut entries = load_index(home);
    let pos = entries
        .iter()
        .position(|e| e.id == id)
        .ok_or_else(|| format!("Quarantine entry not found: {id}"))?;
    if entries[pos].status != "QUARANTINED" {
        return Err(format!("Entry {id} is already {}", entries[pos].status));
    }

    let qbin = vault_dir(home).join(format!("{id}.qbin"));
    let enc = fs::read(&qbin).map_err(|e| format!("read {}: {e}", qbin.display()))?;
    let restored = xor_transform(&enc);
    let orig_path = PathBuf::from(&entries[pos].original_path);
    if let Some(parent) = orig_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(&orig_path, &restored)
        .map_err(|e| format!("restore to {}: {e}", orig_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(
            &orig_path,
            fs::Permissions::from_mode(entries[pos].original_mode),
        );
        let _ = fs::set_permissions(&qbin, fs::Permissions::from_mode(0o600));
    }
    let _ = fs::remove_file(&qbin);

    entries[pos].status = "RESTORED".to_string();
    let out = entries[pos].clone();
    save_index(home, &entries)?;

    append_audit_event(
        home,
        serde_json::json!({
            "ts": Utc::now().to_rfc3339(),
            "severity": "INFO",
            "event": "quarantine_restored",
            "tool": out.original_path,
            "detail": format!("id={id}")
        }),
    );

    Ok(out)
}

pub fn delete_entry(home: &Path, id: &str) -> Result<QuarantineEntry, String> {
    let mut entries = load_index(home);
    let pos = entries
        .iter()
        .position(|e| e.id == id)
        .ok_or_else(|| format!("Quarantine entry not found: {id}"))?;

    let qbin = vault_dir(home).join(format!("{id}.qbin"));
    if qbin.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&qbin, fs::Permissions::from_mode(0o600));
        }
        if let Ok(meta) = fs::metadata(&qbin) {
            let zeros = vec![0u8; (meta.len() as usize).min(1024 * 1024)];
            let _ = fs::write(&qbin, zeros);
        }
        let _ = fs::remove_file(&qbin);
    }

    entries[pos].status = "DELETED".to_string();
    let out = entries[pos].clone();
    save_index(home, &entries)?;
    Ok(out)
}

pub fn run_quarantine_list(json_out: bool) -> ExitCode {
    let entries = list_quarantine(&config::home_dir());
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&entries).unwrap_or_default()
        );
    } else {
        println!(
            "\n{} AgentGate Quarantine Vault ({} item(s)):",
            "🛡️".bold(),
            entries.len()
        );
        for e in &entries {
            let badge = match e.status.as_str() {
                "QUARANTINED" => "QUARANTINED".red().bold(),
                "RESTORED" => "RESTORED".yellow().bold(),
                _ => "DELETED".dimmed(),
            };
            println!(
                "  [{:<11}] {} | {} | {} ({} B)",
                badge, e.id, e.rule_id, e.original_path, e.size_bytes
            );
        }
    }
    ExitCode::SUCCESS
}

pub fn run_quarantine_add(path: &Path, rule_id: &str, reason: &str) -> ExitCode {
    match quarantine_file(path, rule_id, reason) {
        Ok(e) => {
            println!(
                "{} Quarantined {} -> id={} (sha256={}...)",
                "OK:".green().bold(),
                e.original_path,
                e.id,
                &e.sha256[..12]
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{} {err}", "ERROR:".red().bold());
            ExitCode::from(2)
        }
    }
}

pub fn run_quarantine_restore(id: &str) -> ExitCode {
    match restore_entry(&config::home_dir(), id) {
        Ok(e) => {
            println!(
                "{} Restored {} -> {}",
                "OK:".green().bold(),
                e.id,
                e.original_path
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{} {err}", "ERROR:".red().bold());
            ExitCode::from(2)
        }
    }
}

pub fn run_quarantine_delete(id: &str) -> ExitCode {
    match delete_entry(&config::home_dir(), id) {
        Ok(e) => {
            println!(
                "{} Permanently deleted quarantined item {}",
                "OK:".green().bold(),
                e.id
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{} {err}", "ERROR:".red().bold());
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn quarantine_neutralize_restore_and_delete_round_trip() {
        let dir = tempdir().unwrap();
        let home = dir.path();
        let sample = home.join("drop/suspicious.txt");
        fs::create_dir_all(sample.parent().unwrap()).unwrap();
        let payload = b"SIMULATED_QUARANTINE_PAYLOAD_BYTES_12345";
        fs::write(&sample, payload).unwrap();

        let entry = quarantine_file_in(home, &sample, "AG-TEST", "unit test").unwrap();
        assert!(!sample.exists(), "original file must be removed");

        let qbin = vault_dir(home).join(format!("{}.qbin", entry.id));
        let stored = fs::read(&qbin).unwrap();
        assert_ne!(stored, payload, "stored .qbin must be XOR-neutralized");
        assert!(!stored.windows(9).any(|w| w == b"SIMULATED"));

        let restored = restore_entry(home, &entry.id).unwrap();
        assert_eq!(restored.status, "RESTORED");
        assert_eq!(fs::read(&sample).unwrap(), payload);
        assert!(!qbin.exists());

        // Delete marks entry DELETED even after restore
        let deleted = delete_entry(home, &entry.id).unwrap();
        assert_eq!(deleted.status, "DELETED");
    }
}
