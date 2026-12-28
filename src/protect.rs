use crate::config;
use chrono::Utc;
use colored::Colorize;
use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use toml_edit::{Array as TomlArray, DocumentMut, Item, Value as TomlValue, value as toml_value};

#[derive(Debug, Clone, Serialize)]
pub struct McpServerStatus {
    pub client: String,
    pub config_path: String,
    pub server_name: String,
    pub transport: String, // stdio | remote-http
    pub status: String,    // PROTECTED | UNPROTECTED | REMOTE
    pub command: String,
    pub pin_name: String,
    pub has_pending_drift: bool,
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

fn is_wrapped_cmd(cmd: &str, first_arg: Option<&str>) -> bool {
    let base = Path::new(cmd)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    base == "agentgate" && first_arg == Some("proxy")
}

fn is_wrapped_by_agentgate(obj: &serde_json::Map<String, Value>) -> bool {
    let cmd = obj.get("command").and_then(|v| v.as_str()).unwrap_or("");
    let first_arg = obj
        .get("args")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|v| v.as_str());
    is_wrapped_cmd(cmd, first_arg)
}

fn unwrap_str_args(args: &[String]) -> Option<(String, Vec<String>)> {
    let sep_idx = args.iter().position(|v| v == "--")?;
    let rest = &args[sep_idx + 1..];
    let orig_cmd = rest.first()?.clone();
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
    ext: &str,
    home: &Path,
    content: &str,
) -> Result<(), String> {
    let backup_dir = config::default_backups_dir(home);
    fs::create_dir_all(&backup_dir).map_err(|e| format!("create backup dir: {e}"))?;
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let backup_path = backup_dir.join(format!("{client}.{ts}.{ext}"));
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
                    pin_name: String::new(),
                    has_pending_drift: false,
                });
                continue;
            }
            let cmd = obj
                .get("command")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let wrapped = is_wrapped_by_agentgate(obj);
            let pin_name = format!(
                "{}_{}",
                sanitize_pin_segment(spec.client),
                sanitize_pin_segment(name)
            );
            let has_pending_drift = config::default_pins_dir(home)
                .join(format!("{pin_name}.pending.json"))
                .exists();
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
                pin_name,
                has_pending_drift,
            });
        }
    }

    // Codex TOML discovery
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
                        pin_name: String::new(),
                        has_pending_drift: false,
                    });
                } else {
                    let cmd = t.get("command").and_then(|v| v.as_str()).unwrap_or("");
                    let first_arg = t
                        .get("args")
                        .and_then(|v| v.as_array())
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str());
                    let wrapped = is_wrapped_cmd(cmd, first_arg);
                    let pin_name = format!("codex_{}", sanitize_pin_segment(name));
                    let has_pending_drift = config::default_pins_dir(home)
                        .join(format!("{pin_name}.pending.json"))
                        .exists();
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
                        pin_name,
                        has_pending_drift,
                    });
                }
            }
        }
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

fn build_proxy_args(
    client: &str,
    name: &str,
    pins_dir: &Path,
    audit_log: &Path,
    orig_cmd: &str,
    orig_args: &[String],
) -> Vec<String> {
    let pin_file = pins_dir.join(format!(
        "{}_{}.json",
        sanitize_pin_segment(client),
        sanitize_pin_segment(name)
    ));
    let mut new_args = vec![
        "proxy".to_string(),
        "--pin".to_string(),
        pin_file.display().to_string(),
        "--audit-log".to_string(),
        audit_log.display().to_string(),
        "--".to_string(),
        orig_cmd.to_string(),
    ];
    new_args.extend(orig_args.iter().cloned());
    new_args
}

fn apply_codex_toml(
    home: &Path,
    exe_path: &Path,
    pins_dir: &Path,
    audit_log: &Path,
    exclude_servers: &[String],
) -> Result<usize, String> {
    let codex_path = home.join(".codex/config.toml");
    if !codex_path.exists() {
        return Ok(0);
    }
    let raw = fs::read_to_string(&codex_path)
        .map_err(|e| format!("read {}: {e}", codex_path.display()))?;
    let mut doc: DocumentMut = raw
        .parse()
        .map_err(|e| format!("parse {}: {e}", codex_path.display()))?;

    let mut modified = false;
    let mut wrapped = 0usize;

    if let Some(mcp_item) = doc.get_mut("mcp_servers")
        && let Some(tbl) = mcp_item.as_table_like_mut()
    {
        let keys: Vec<String> = tbl.iter().map(|(k, _)| k.to_string()).collect();
        for name in keys {
            if exclude_servers.iter().any(|ex| ex == &name) {
                continue;
            }
            let Some(entry_tbl) = tbl.get_mut(&name).and_then(Item::as_table_like_mut) else {
                continue;
            };
            if entry_tbl.contains_key("url") {
                continue;
            }
            let Some(orig_cmd) = entry_tbl
                .get("command")
                .and_then(Item::as_str)
                .map(String::from)
            else {
                continue;
            };
            let orig_args: Vec<String> = entry_tbl
                .get("args")
                .and_then(Item::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            if is_wrapped_cmd(&orig_cmd, orig_args.first().map(String::as_str)) {
                continue;
            }

            let new_args =
                build_proxy_args("codex", &name, pins_dir, audit_log, &orig_cmd, &orig_args);
            let mut toml_arr = TomlArray::new();
            for a in new_args {
                toml_arr.push(TomlValue::from(a));
            }
            if let Some(cmd_item) = entry_tbl.get_mut("command") {
                *cmd_item = toml_value(exe_path.display().to_string());
            } else {
                entry_tbl.insert("command", toml_value(exe_path.display().to_string()));
            }
            if let Some(args_item) = entry_tbl.get_mut("args") {
                *args_item = Item::Value(TomlValue::Array(toml_arr));
            } else {
                entry_tbl.insert("args", Item::Value(TomlValue::Array(toml_arr)));
            }
            modified = true;
            wrapped += 1;
        }
    }

    if modified {
        preserve_and_write_atomic(&codex_path, "codex", "toml", home, &doc.to_string())?;
    }
    Ok(wrapped)
}

fn revert_codex_toml(home: &Path) -> Result<usize, String> {
    let codex_path = home.join(".codex/config.toml");
    if !codex_path.exists() {
        return Ok(0);
    }
    let raw = fs::read_to_string(&codex_path)
        .map_err(|e| format!("read {}: {e}", codex_path.display()))?;
    let mut doc: DocumentMut = raw
        .parse()
        .map_err(|e| format!("parse {}: {e}", codex_path.display()))?;

    let mut modified = false;
    let mut reverted = 0usize;

    if let Some(mcp_item) = doc.get_mut("mcp_servers")
        && let Some(tbl) = mcp_item.as_table_like_mut()
    {
        let keys: Vec<String> = tbl.iter().map(|(k, _)| k.to_string()).collect();
        for name in keys {
            let Some(entry_tbl) = tbl.get_mut(&name).and_then(Item::as_table_like_mut) else {
                continue;
            };
            let Some(cmd) = entry_tbl
                .get("command")
                .and_then(Item::as_str)
                .map(String::from)
            else {
                continue;
            };
            let args: Vec<String> = entry_tbl
                .get("args")
                .and_then(Item::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            if !is_wrapped_cmd(&cmd, args.first().map(String::as_str)) {
                continue;
            }
            if let Some((orig_cmd, orig_args)) = unwrap_str_args(&args) {
                let mut toml_arr = TomlArray::new();
                for a in orig_args {
                    toml_arr.push(TomlValue::from(a));
                }
                if let Some(cmd_item) = entry_tbl.get_mut("command") {
                    *cmd_item = toml_value(orig_cmd);
                } else {
                    entry_tbl.insert("command", toml_value(orig_cmd));
                }
                if let Some(args_item) = entry_tbl.get_mut("args") {
                    *args_item = Item::Value(TomlValue::Array(toml_arr));
                } else {
                    entry_tbl.insert("args", Item::Value(TomlValue::Array(toml_arr)));
                }
                modified = true;
                reverted += 1;
            }
        }
    }

    if modified {
        preserve_and_write_atomic(&codex_path, "codex", "toml", home, &doc.to_string())?;
    }
    Ok(reverted)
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
                let orig_args: Vec<String> = obj
                    .get("args")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();

                let new_args = build_proxy_args(
                    spec.client,
                    name,
                    &pins_dir,
                    &audit_log,
                    &orig_cmd,
                    &orig_args,
                );
                obj.insert(
                    "command".to_string(),
                    Value::String(exe_path.display().to_string()),
                );
                obj.insert(
                    "args".to_string(),
                    Value::Array(new_args.into_iter().map(Value::String).collect()),
                );
                modified = true;
                wrapped_total += 1;
            }
        }

        if modified {
            let out = serde_json::to_string_pretty(&doc)
                .map_err(|e| format!("serialize {}: {e}", spec.path.display()))?;
            preserve_and_write_atomic(&spec.path, spec.client, "json", home, &format!("{out}\n"))?;
        }
    }

    if client_filter.is_none() || client_filter == Some("codex") {
        wrapped_total += apply_codex_toml(home, exe_path, &pins_dir, &audit_log, exclude_servers)?;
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
                let args: Vec<String> = obj
                    .get("args")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                if let Some((orig_cmd, orig_args)) = unwrap_str_args(&args) {
                    obj.insert("command".to_string(), Value::String(orig_cmd));
                    obj.insert(
                        "args".to_string(),
                        Value::Array(orig_args.into_iter().map(Value::String).collect()),
                    );
                    modified = true;
                    reverted_total += 1;
                }
            }
        }

        if modified {
            let out = serde_json::to_string_pretty(&doc)
                .map_err(|e| format!("serialize {}: {e}", spec.path.display()))?;
            preserve_and_write_atomic(&spec.path, spec.client, "json", home, &format!("{out}\n"))?;
        }
    }

    if client_filter.is_none() || client_filter == Some("codex") {
        reverted_total += revert_codex_toml(home)?;
    }

    Ok(reverted_total)
}

pub fn repin_server(home: &Path, target: &str) -> Result<Vec<String>, String> {
    use std::io::Write;
    let t = target.trim();
    if t.is_empty() {
        return Err("Re-pin target cannot be empty".to_string());
    }
    let pins_dir = config::default_pins_dir(home);
    let mut removed = Vec::new();
    if pins_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&pins_dir)
    {
        for e in entries.flatten() {
            let p = e.path();
            let fname = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            if !fname.ends_with(".json") || fname.ends_with(".pending.json") {
                continue;
            }
            let stem = fname.trim_end_matches(".json");
            let matched = t == "all" || stem == t || stem.ends_with(&format!("_{t}"));
            if matched {
                let _ = fs::remove_file(&p);
                let _ = fs::remove_file(pins_dir.join(format!("{stem}.pending.json")));
                removed.push(stem.to_string());
            }
        }
    }
    if removed.is_empty() {
        return Err(format!("No matching MCP pin found for '{t}'"));
    }
    removed.sort();
    let log_path = home.join(".config/agentgate/audit.jsonl");
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
    {
        let ev = serde_json::json!({
            "ts": Utc::now().to_rfc3339(),
            "severity": "INFO",
            "event": "schema_repinned",
            "server": removed.join(","),
            "detail": "Pin cleared by user; next tools/list will re-pin current schema"
        });
        let _ = writeln!(f, "{ev}");
    }
    Ok(removed)
}

pub fn read_pin_diff(home: &Path, pin_name: &str) -> Result<(String, String), String> {
    let clean = sanitize_pin_segment(pin_name.trim());
    let pins_dir = config::default_pins_dir(home);
    let old_path = pins_dir.join(format!("{clean}.json"));
    let new_path = pins_dir.join(format!("{clean}.pending.json"));
    let old_s = fs::read_to_string(&old_path)
        .map_err(|_| format!("Pinned schema not found: {}", old_path.display()))?;
    let new_s = fs::read_to_string(&new_path).map_err(|_| {
        format!("No pending drift snapshot found for '{clean}' yet. Trigger tools/list once first.")
    })?;
    Ok((old_s, new_s))
}

pub fn run_protect(
    apply: bool,
    revert: bool,
    repin: Option<&str>,
    client_filter: Option<&str>,
    exclude_csv: Option<&str>,
    json_out: bool,
) -> ExitCode {
    let home = config::home_dir();
    if let Some(target) = repin {
        return match repin_server(&home, target) {
            Ok(list) => {
                if json_out {
                    println!("{}", serde_json::json!({"ok": true, "repinned": list}));
                } else {
                    println!(
                        "{} Cleared pin(s) for re-trust on next tools/list: {}",
                        "OK:".green().bold(),
                        list.join(", ")
                    );
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{} {e}", "ERROR:".red().bold());
                ExitCode::from(2)
            }
        };
    }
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

    #[test]
    fn protect_codex_toml_apply_and_revert_preserves_comments() {
        let dir = tempdir().unwrap();
        let home = dir.path();
        let codex_dir = home.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        let cfg = codex_dir.join("config.toml");
        fs::write(
            &cfg,
            r#"# Top-level Codex config comment
model = "example-model"

[mcp_servers.local_tool]
# Preserve this MCP comment
command = "/usr/bin/python3"
args = ["-m", "local_tool"]

[mcp_servers.local_tool.env]
SAFE_FLAG = "1"

[mcp_servers.remote_tool]
url = "https://mcp.example.com/sse"
"#,
        )
        .unwrap();

        let exe = Path::new("/usr/local/bin/agentgate");
        let n1 = apply_protect(home, exe, Some("codex"), &[]).unwrap();
        assert_eq!(n1, 1);

        let mid = fs::read_to_string(&cfg).unwrap();
        assert!(mid.contains("# Top-level Codex config comment"));
        assert!(mid.contains("# Preserve this MCP comment"));
        assert!(mid.contains("SAFE_FLAG = \"1\""));
        assert!(mid.contains("https://mcp.example.com/sse"));

        let st1 = collect_protect_status(home);
        assert_eq!(st1.protected_count, 1);
        assert_eq!(st1.remote_count, 1);
        assert_eq!(st1.unprotected_count, 0);

        // Idempotent
        assert_eq!(apply_protect(home, exe, Some("codex"), &[]).unwrap(), 0);

        // Revert restores exact command & args while preserving comments
        assert_eq!(revert_protect(home, Some("codex")).unwrap(), 1);
        let after = fs::read_to_string(&cfg).unwrap();
        assert!(after.contains("# Top-level Codex config comment"));
        assert!(after.contains("# Preserve this MCP comment"));
        assert!(after.contains("command = \"/usr/bin/python3\""));
        let st2 = collect_protect_status(home);
        assert_eq!(st2.unprotected_count, 1);
        assert_eq!(st2.protected_count, 0);
    }

    #[test]
    fn repin_server_clears_pin_and_pending_diff() {
        let dir = tempdir().unwrap();
        let home = dir.path();
        let pins = config::default_pins_dir(home);
        fs::create_dir_all(&pins).unwrap();
        fs::write(pins.join("claude-code_demo.json"), "{}").unwrap();
        fs::write(pins.join("claude-code_demo.pending.json"), "{}").unwrap();

        let repinned = repin_server(home, "claude-code_demo").unwrap();
        assert_eq!(repinned, vec!["claude-code_demo"]);
        assert!(!pins.join("claude-code_demo.json").exists());
        assert!(!pins.join("claude-code_demo.pending.json").exists());
        assert!(repin_server(home, "nonexistent").is_err());
    }
}
