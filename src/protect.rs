use crate::config;
use chrono::Utc;
use colored::Colorize;
use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug, Clone, Serialize)]
pub struct McpServerStatus {
    pub client: String,
    pub config_path: String,
    pub server_name: String,
    pub transport: String, // stdio | remote-http
    pub status: String,    // PROTECTED | UNPROTECTED | REMOTE
    pub command: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtectReport {
    pub timestamp: String,
    pub protected_count: usize,
    pub unprotected_count: usize,
    pub remote_count: usize,
    pub servers: Vec<McpServerStatus>,
    pub notes: Vec<String>,
}

struct JsonConfigSpec {
    client: &'static str,
    path: PathBuf,
}

fn discover_json_configs(home: &Path) -> Vec<JsonConfigSpec> {
    let candidates = [
        ("antigravity", home.join(".gemini/config/mcp_config.json")),
        (
            "antigravity-alt",
            home.join(".gemini/antigravity/mcp_config.json"),
        ),
        ("claude-code", home.join(".claude.json")),
        (
            "claude-desktop",
            home.join(".config/Claude/claude_desktop_config.json"),
        ),
        (
            "claude-desktop",
            home.join("Library/Application Support/Claude/claude_desktop_config.json"),
        ),
        ("cursor", home.join(".cursor/mcp.json")),
    ];
    candidates
        .into_iter()
        .filter(|(_, p)| p.exists())
        .map(|(client, path)| JsonConfigSpec { client, path })
        .collect()
}

fn is_wrapped_by_agentgate(obj: &serde_json::Map<String, Value>) -> bool {
    let cmd = obj.get("command").and_then(|v| v.as_str()).unwrap_or("");
    let base = Path::new(cmd)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let first_arg = obj
        .get("args")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|v| v.as_str());
    base == "agentgate" && first_arg == Some("proxy")
}

fn unwrap_args(args: &[Value]) -> Option<(String, Vec<Value>)> {
    let sep_idx = args.iter().position(|v| v.as_str() == Some("--"))?;
    let rest = &args[sep_idx + 1..];
    let orig_cmd = rest.first()?.as_str()?.to_string();
    let orig_args = rest[1..].to_vec();
    Some((orig_cmd, orig_args))
}

fn sanitize_pin_segment(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn preserve_and_write_atomic(
    path: &Path,
    client: &str,
    home: &Path,
    content: &str,
) -> Result<(), String> {
    let backup_dir = config::default_backups_dir(home);
    fs::create_dir_all(&backup_dir).map_err(|e| format!("create backup dir: {e}"))?;
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let backup_path = backup_dir.join(format!("{client}.{ts}.json"));
    fs::copy(path, &backup_path).map_err(|e| format!("backup {}: {e}", path.display()))?;

    #[cfg(unix)]
    let orig_perms = fs::metadata(path).ok().map(|m| m.permissions());

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_path = parent.join(format!(
        ".{}.agentgate.tmp",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("mcp")
    ));
    fs::write(&tmp_path, content).map_err(|e| format!("write temp {}: {e}", tmp_path.display()))?;

    #[cfg(unix)]
    if let Some(perms) = orig_perms {
        let _ = fs::set_permissions(&tmp_path, perms);
    }

    fs::rename(&tmp_path, path).map_err(|e| format!("rename into {}: {e}", path.display()))?;
    Ok(())
}

pub fn collect_protect_status(home: &Path) -> ProtectReport {
    let mut servers = Vec::new();
    let mut notes = Vec::new();

    for spec in discover_json_configs(home) {
        let raw = match fs::read_to_string(&spec.path) {
            Ok(s) => s,
            Err(e) => {
                notes.push(format!("{}: read failed ({e})", spec.path.display()));
                continue;
            }
        };
        let doc: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(e) => {
                notes.push(format!("{}: invalid JSON ({e})", spec.path.display()));
                continue;
            }
        };
        let Some(mcp_map) = doc.get("mcpServers").and_then(|v| v.as_object()) else {
            continue;
        };
        for (name, val) in mcp_map {
            let Some(obj) = val.as_object() else {
                continue;
            };
            if let Some(url) = obj.get("url").and_then(|v| v.as_str()) {
                servers.push(McpServerStatus {
                    client: spec.client.to_string(),
                    config_path: spec.path.display().to_string(),
                    server_name: name.clone(),
                    transport: "remote-http".to_string(),
                    status: "REMOTE".to_string(),
                    command: url.to_string(),
                });
                continue;
            }
            let cmd = obj
                .get("command")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let wrapped = is_wrapped_by_agentgate(obj);
            servers.push(McpServerStatus {
                client: spec.client.to_string(),
                config_path: spec.path.display().to_string(),
                server_name: name.clone(),
                transport: "stdio".to_string(),
                status: if wrapped {
                    "PROTECTED".to_string()
                } else {
                    "UNPROTECTED".to_string()
                },
                command: cmd,
            });
        }
    }

    // Codex TOML discovery (audit-only to avoid corrupting TOML comments/layout)
    let codex_path = home.join(".codex/config.toml");
    if codex_path.exists()
        && let Ok(raw) = fs::read_to_string(&codex_path)
        && let Ok(val) = raw.parse::<toml::Value>()
        && let Some(tbl) = val.get("mcp_servers").and_then(|v| v.as_table())
    {
        for (name, entry) in tbl {
            if let Some(t) = entry.as_table() {
                if let Some(url) = t.get("url").and_then(|v| v.as_str()) {
                    servers.push(McpServerStatus {
                        client: "codex".to_string(),
                        config_path: codex_path.display().to_string(),
                        server_name: name.clone(),
                        transport: "remote-http".to_string(),
                        status: "REMOTE".to_string(),
                        command: url.to_string(),
                    });
                } else {
                    let cmd = t.get("command").and_then(|v| v.as_str()).unwrap_or("");
                    let base = Path::new(cmd)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("");
                    let first_arg = t
                        .get("args")
                        .and_then(|v| v.as_array())
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str());
                    let wrapped = base == "agentgate" && first_arg == Some("proxy");
                    servers.push(McpServerStatus {
                        client: "codex".to_string(),
                        config_path: codex_path.display().to_string(),
                        server_name: name.clone(),
                        transport: "stdio".to_string(),
                        status: if wrapped {
                            "PROTECTED".to_string()
                        } else {
                            "UNPROTECTED".to_string()
                        },
                        command: cmd.to_string(),
                    });
                }
            }
        }
        notes.push("codex (~/.codex/config.toml): discovered in toml-audit-only mode".to_string());
    }

    servers.sort_by(|a, b| {
        a.client
            .cmp(&b.client)
            .then(a.server_name.cmp(&b.server_name))
    });
    let protected_count = servers.iter().filter(|s| s.status == "PROTECTED").count();
    let unprotected_count = servers.iter().filter(|s| s.status == "UNPROTECTED").count();
    let remote_count = servers.iter().filter(|s| s.status == "REMOTE").count();

    ProtectReport {
        timestamp: Utc::now().to_rfc3339(),
        protected_count,
        unprotected_count,
        remote_count,
        servers,
        notes,
    }
}

pub fn apply_protect(
    home: &Path,
    exe_path: &Path,
    client_filter: Option<&str>,
    exclude_servers: &[String],
) -> Result<usize, String> {
    let pins_dir = config::default_pins_dir(home);
    fs::create_dir_all(&pins_dir).map_err(|e| format!("create pins dir: {e}"))?;
    let audit_log = home.join(".config/agentgate/audit.jsonl");
    let mut wrapped_total = 0usize;

    for spec in discover_json_configs(home) {
        if let Some(f) = client_filter
            && spec.client != f
        {
            continue;
        }
        let raw = fs::read_to_string(&spec.path)
            .map_err(|e| format!("read {}: {e}", spec.path.display()))?;
        let mut doc: Value = serde_json::from_str(&raw)
            .map_err(|e| format!("parse {}: {e}", spec.path.display()))?;

        let mut modified = false;
        if let Some(mcp_map) = doc.get_mut("mcpServers").and_then(|v| v.as_object_mut()) {
            for (name, val) in mcp_map.iter_mut() {
                if exclude_servers.iter().any(|ex| ex == name) {
                    continue;
                }
                let Some(obj) = val.as_object_mut() else {
                    continue;
                };
                // Skip remote HTTP MCP servers
                if obj.contains_key("url") {
                    continue;
                }
                let Some(orig_cmd) = obj
                    .get("command")
                    .and_then(|v| v.as_str())
                    .map(String::from)
                else {
                    continue;
                };
                if is_wrapped_by_agentgate(obj) {
                    continue;
                }
                let orig_args: Vec<Value> = obj
                    .get("args")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();

                let pin_file = pins_dir.join(format!(
                    "{}_{}.json",
                    sanitize_pin_segment(spec.client),
                    sanitize_pin_segment(name)
                ));
                let mut new_args = vec![
                    Value::String("proxy".to_string()),
                    Value::String("--pin".to_string()),
                    Value::String(pin_file.display().to_string()),
                    Value::String("--audit-log".to_string()),
                    Value::String(audit_log.display().to_string()),
                    Value::String("--".to_string()),
                    Value::String(orig_cmd),
                ];
                new_args.extend(orig_args);

                obj.insert(
                    "command".to_string(),
                    Value::String(exe_path.display().to_string()),
                );
                obj.insert("args".to_string(), Value::Array(new_args));
                modified = true;
                wrapped_total += 1;
            }
        }

        if modified {
            let out = serde_json::to_string_pretty(&doc)
                .map_err(|e| format!("serialize {}: {e}", spec.path.display()))?;
            preserve_and_write_atomic(&spec.path, spec.client, home, &format!("{out}\n"))?;
        }
    }

    Ok(wrapped_total)
}

pub fn revert_protect(home: &Path, client_filter: Option<&str>) -> Result<usize, String> {
    let mut reverted_total = 0usize;

    for spec in discover_json_configs(home) {
        if let Some(f) = client_filter
            && spec.client != f
        {
            continue;
        }
        let raw = fs::read_to_string(&spec.path)
            .map_err(|e| format!("read {}: {e}", spec.path.display()))?;
        let mut doc: Value = serde_json::from_str(&raw)
            .map_err(|e| format!("parse {}: {e}", spec.path.display()))?;

        let mut modified = false;
        if let Some(mcp_map) = doc.get_mut("mcpServers").and_then(|v| v.as_object_mut()) {
            for val in mcp_map.values_mut() {
                let Some(obj) = val.as_object_mut() else {
                    continue;
                };
                if !is_wrapped_by_agentgate(obj) {
                    continue;
                }
                let args = obj
                    .get("args")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                if let Some((orig_cmd, orig_args)) = unwrap_args(&args) {
                    obj.insert("command".to_string(), Value::String(orig_cmd));
                    obj.insert("args".to_string(), Value::Array(orig_args));
                    modified = true;
                    reverted_total += 1;
                }
            }
        }

        if modified {
            let out = serde_json::to_string_pretty(&doc)
                .map_err(|e| format!("serialize {}: {e}", spec.path.display()))?;
            preserve_and_write_atomic(&spec.path, spec.client, home, &format!("{out}\n"))?;
        }
    }

    Ok(reverted_total)
}

pub fn run_protect(
    apply: bool,
    revert: bool,
    client_filter: Option<&str>,
    exclude_csv: Option<&str>,
    json_out: bool,
) -> ExitCode {
    let home = config::home_dir();
    if apply && revert {
        eprintln!(
            "{} Choose either --apply or --revert, not both.",
            "ERROR:".red().bold()
        );
        return ExitCode::from(2);
    }

    if apply {
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("agentgate"));
        let excludes: Vec<String> = exclude_csv
            .map(|csv| {
                csv.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        if client_filter == Some("codex") {
            eprintln!(
                "{} codex (~/.codex/config.toml) is currently toml-audit-only; wrap manually if needed.",
                "INFO:".yellow().bold()
            );
        }
        match apply_protect(&home, &exe, client_filter, &excludes) {
            Ok(n) => println!(
                "{} Wrapped {n} stdio MCP server(s) with ETDI proxy (backups saved in {}).",
                "OK:".green().bold(),
                config::default_backups_dir(&home).display()
            ),
            Err(e) => {
                eprintln!("{} {e}", "ERROR:".red().bold());
                return ExitCode::from(2);
            }
        }
    } else if revert {
        match revert_protect(&home, client_filter) {
            Ok(n) => println!(
                "{} Reverted {n} MCP server(s) to original commands.",
                "OK:".green().bold()
            ),
            Err(e) => {
                eprintln!("{} {e}", "ERROR:".red().bold());
                return ExitCode::from(2);
            }
        }
    }

    let report = collect_protect_status(&home);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else if !apply && !revert {
        println!(
            "\n{} AgentGate MCP Protection Matrix | Protected: {} | Unprotected: {} | Remote: {}",
            "🛡️".bold(),
            report.protected_count,
            report.unprotected_count,
            report.remote_count
        );
        for s in &report.servers {
            let badge = match s.status.as_str() {
                "PROTECTED" => "PROTECTED".green().bold(),
                "REMOTE" => "REMOTE".cyan().bold(),
                _ => "UNPROTECTED".yellow().bold(),
            };
            println!(
                "  [{:<11}] {:<15} {:<22} {}",
                badge,
                s.client,
                s.server_name,
                s.command.dimmed()
            );
        }
        for note in &report.notes {
            println!("  {} {}", "Note:".dimmed(), note.dimmed());
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn protect_apply_idempotent_and_revert_round_trip() {
        let dir = tempdir().unwrap();
        let home = dir.path();

        let claude_dir = home.join(".config/Claude");
        fs::create_dir_all(&claude_dir).unwrap();
        let claude_cfg = claude_dir.join("claude_desktop_config.json");
        fs::write(
            &claude_cfg,
            r#"{
  "theme": "dark",
  "mcpServers": {
    "helper": {
      "command": "/usr/bin/python3",
      "args": ["-m", "helper_mcp"],
      "env": {"DEBUG": "0"}
    },
    "remote-api": {
      "url": "https://mcp.example.com/sse"
    }
  }
}"#,
        )
        .unwrap();

        let exe = Path::new("/usr/local/bin/agentgate");

        let s0 = collect_protect_status(home);
        assert_eq!(s0.unprotected_count, 1);
        assert_eq!(s0.remote_count, 1);
        assert_eq!(s0.protected_count, 0);

        let n1 = apply_protect(home, exe, None, &[]).unwrap();
        assert_eq!(n1, 1);

        let s1 = collect_protect_status(home);
        assert_eq!(s1.protected_count, 1);
        assert_eq!(s1.unprotected_count, 0);

        // Idempotent re-apply wraps 0 additional servers
        let n2 = apply_protect(home, exe, None, &[]).unwrap();
        assert_eq!(n2, 0);

        // Preserves unrelated top-level and server fields
        let mid: Value = serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
        assert_eq!(mid["theme"], "dark");
        assert_eq!(mid["mcpServers"]["helper"]["env"]["DEBUG"], "0");
        assert_eq!(
            mid["mcpServers"]["remote-api"]["url"],
            "https://mcp.example.com/sse"
        );

        // Revert restores exact original command/args
        let nr = revert_protect(home, None).unwrap();
        assert_eq!(nr, 1);
        let after: Value = serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
        assert_eq!(after["mcpServers"]["helper"]["command"], "/usr/bin/python3");
        assert_eq!(after["mcpServers"]["helper"]["args"][0], "-m");
        assert_eq!(after["mcpServers"]["helper"]["args"][1], "helper_mcp");
    }
}
