use crate::{
    ai_judge, audit, config, ebpf_shield, feeds, guard, net_monitor, policy, protect, quarantine,
    rules, scanner, update, yara_engine,
};
use chrono::Utc;
use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

static ACTIVE_CONNS: AtomicUsize = AtomicUsize::new(0);
const MAX_CONCURRENT_CONNS: usize = 24;

const INDEX_HTML: &str = include_str!("../web/index.html");

fn write_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let bytes = body.as_bytes();
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        bytes.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(bytes);
    let _ = stream.flush();
}

fn read_recent_events(limit: usize) -> Vec<Value> {
    let path = config::default_audit_log();
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(_) => return vec![],
    };
    raw.lines()
        .rev()
        .filter_map(|l| {
            let t = l.trim();
            if t.is_empty() {
                None
            } else {
                serde_json::from_str::<Value>(t).ok()
            }
        })
        .take(limit)
        .collect()
}

fn json_ok(stream: &mut TcpStream, body: &str) {
    write_response(stream, "200 OK", "application/json", body);
}

fn handle_client(mut stream: TcpStream) {
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });

    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        write_response(
            &mut stream,
            "400 Bad Request",
            "application/json",
            r#"{"error":"Malformed request"}"#,
        );
        return;
    }
    let (method, path) = (parts[0], parts[1].split('?').next().unwrap_or(parts[1]));

    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = v.trim().parse::<usize>().unwrap_or(0).min(64 * 1024);
        }
    }

    let mut body_buf = vec![0u8; content_length];
    if content_length > 0 && reader.read_exact(&mut body_buf).is_err() {
        write_response(
            &mut stream,
            "400 Bad Request",
            "application/json",
            r#"{"error":"Incomplete request body"}"#,
        );
        return;
    }

    let home = config::home_dir();
    match (method, path) {
        ("GET", "/") => write_response(
            &mut stream,
            "200 OK",
            "text/html; charset=utf-8",
            &INDEX_HTML.replace("__VERSION__", env!("CARGO_PKG_VERSION")),
        ),
        ("GET", "/api/update") => {
            let force = parts[1].contains("force=1");
            json_ok(
                &mut stream,
                &serde_json::to_string(&update::check_for_updates(&home, force))
                    .unwrap_or_else(|_| "{}".into()),
            );
        }
        ("POST", "/api/update/apply") => match update::perform_self_update(&home, false, true) {
            Ok(msg) => json_ok(
                &mut stream,
                &serde_json::json!({"ok": true, "message": msg}).to_string(),
            ),
            Err(e) => write_response(
                &mut stream,
                "400 Bad Request",
                "application/json",
                &serde_json::json!({"error": e}).to_string(),
            ),
        },
        ("GET", "/api/audit") => json_ok(
            &mut stream,
            &serde_json::to_string(&audit::collect_audit(false)).unwrap_or_else(|_| "{}".into()),
        ),
        ("POST", "/api/baseline") => json_ok(
            &mut stream,
            &serde_json::to_string(&audit::collect_audit(true)).unwrap_or_else(|_| "{}".into()),
        ),
        ("GET", "/api/feeds") => json_ok(
            &mut stream,
            &serde_json::to_string(&feeds::collect_feed_status(&home))
                .unwrap_or_else(|_| "{}".into()),
        ),
        ("POST", "/api/feeds/update") => match feeds::update_feeds(&home) {
            Ok(st) => json_ok(
                &mut stream,
                &serde_json::to_string(&st).unwrap_or_else(|_| "{}".into()),
            ),
            Err(e) => write_response(
                &mut stream,
                "502 Bad Gateway",
                "application/json",
                &serde_json::json!({"error": e}).to_string(),
            ),
        },
        ("GET", "/api/net") => json_ok(
            &mut stream,
            &serde_json::to_string(&net_monitor::collect_live_connections(&home))
                .unwrap_or_else(|_| "[]".into()),
        ),
        ("POST", "/api/net/allow") => {
            let v = serde_json::from_slice::<Value>(&body_buf).unwrap_or(Value::Null);
            let bin = v.get("binary").and_then(|x| x.as_str()).unwrap_or("");
            let tgt = v.get("target").and_then(|x| x.as_str()).unwrap_or("*");
            match policy::allow_net_rule(&home, bin, tgt) {
                Ok(p) => json_ok(
                    &mut stream,
                    &serde_json::to_string(&p).unwrap_or_else(|_| "{}".into()),
                ),
                Err(e) => write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    &serde_json::json!({"error": e}).to_string(),
                ),
            }
        }
        ("POST", "/api/net/block") => {
            let ip = serde_json::from_slice::<Value>(&body_buf)
                .ok()
                .and_then(|v| v.get("ip").and_then(|s| s.as_str()).map(String::from))
                .unwrap_or_default();
            match policy::block_ip(&home, &ip) {
                Ok(p) => json_ok(
                    &mut stream,
                    &serde_json::to_string(&p).unwrap_or_else(|_| "{}".into()),
                ),
                Err(e) => write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    &serde_json::json!({"error": e}).to_string(),
                ),
            }
        }
        ("POST", "/api/net/kill") => {
            let pid = serde_json::from_slice::<Value>(&body_buf)
                .ok()
                .and_then(|v| v.get("pid").and_then(|x| x.as_u64()))
                .unwrap_or(0) as u32;
            match net_monitor::kill_user_pid(&home, pid) {
                Ok(msg) => json_ok(
                    &mut stream,
                    &serde_json::json!({"ok": true, "detail": msg}).to_string(),
                ),
                Err(e) => write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    &serde_json::json!({"error": e}).to_string(),
                ),
            }
        }
        ("GET", "/api/shield") => json_ok(
            &mut stream,
            &serde_json::to_string(&ebpf_shield::collect_shield_status(None))
                .unwrap_or_else(|_| "{}".into()),
        ),
        ("GET", "/api/protect") => json_ok(
            &mut stream,
            &serde_json::to_string(&protect::collect_protect_status(&home))
                .unwrap_or_else(|_| "{}".into()),
        ),
        ("POST", "/api/protect/repin") => {
            let pin = serde_json::from_slice::<Value>(&body_buf)
                .ok()
                .and_then(|v| v.get("pin").and_then(|s| s.as_str()).map(String::from))
                .unwrap_or_default();
            match protect::repin_server(&home, &pin) {
                Ok(list) => json_ok(
                    &mut stream,
                    &serde_json::json!({"ok": true, "repinned": list}).to_string(),
                ),
                Err(e) => write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    &serde_json::json!({"error": e}).to_string(),
                ),
            }
        }
        ("POST", "/api/protect/audit-diff") => {
            let pin = serde_json::from_slice::<Value>(&body_buf)
                .ok()
                .and_then(|v| v.get("pin").and_then(|s| s.as_str()).map(String::from))
                .unwrap_or_default();
            match protect::read_pin_diff(&home, &pin) {
                Ok((old_s, new_s)) => {
                    let ai_cfg = config::resolve_ai_config(None, None, None);
                    match ai_judge::judge_schema_diff(&ai_cfg, &home, &pin, &old_s, &new_s) {
                        Ok(res) => json_ok(
                            &mut stream,
                            &serde_json::to_string(&res).unwrap_or_else(|_| "{}".into()),
                        ),
                        Err(e) => write_response(
                            &mut stream,
                            "502 Bad Gateway",
                            "application/json",
                            &serde_json::json!({"error": e}).to_string(),
                        ),
                    }
                }
                Err(e) => write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    &serde_json::json!({"error": e}).to_string(),
                ),
            }
        }
        ("GET", "/api/quarantine") => json_ok(
            &mut stream,
            &serde_json::to_string(&quarantine::list_quarantine(&home))
                .unwrap_or_else(|_| "[]".into()),
        ),
        ("POST", "/api/quarantine/restore") => {
            let id = serde_json::from_slice::<Value>(&body_buf)
                .ok()
                .and_then(|v| v.get("id").and_then(|s| s.as_str()).map(String::from))
                .unwrap_or_default();
            match quarantine::restore_entry(&home, &id) {
                Ok(e) => json_ok(
                    &mut stream,
                    &serde_json::to_string(&e).unwrap_or_else(|_| "{}".into()),
                ),
                Err(e) => write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    &serde_json::json!({"error": e}).to_string(),
                ),
            }
        }
        ("POST", "/api/quarantine/delete") => {
            let id = serde_json::from_slice::<Value>(&body_buf)
                .ok()
                .and_then(|v| v.get("id").and_then(|s| s.as_str()).map(String::from))
                .unwrap_or_default();
            match quarantine::delete_entry(&home, &id) {
                Ok(e) => json_ok(
                    &mut stream,
                    &serde_json::to_string(&e).unwrap_or_else(|_| "{}".into()),
                ),
                Err(e) => write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    &serde_json::json!({"error": e}).to_string(),
                ),
            }
        }
        ("GET", "/api/policy") => json_ok(
            &mut stream,
            &serde_json::to_string(&policy::load_policy(&home)).unwrap_or_else(|_| "{}".into()),
        ),
        ("POST", "/api/policy") => {
            let mut pol = policy::load_policy(&home);
            if let Ok(v) = serde_json::from_slice::<Value>(&body_buf) {
                if let Some(m) = v.get("enforcement_mode").and_then(|x| x.as_str())
                    && (m == "enforce" || m == "monitor")
                {
                    pol.enforcement_mode = m.to_string();
                }
                if let Some(aq) = v.get("auto_quarantine").and_then(|x| x.as_bool()) {
                    pol.auto_quarantine = aq;
                }
                if let Some(ag) = v.get("ai_guard_drop_zones").and_then(|x| x.as_bool()) {
                    pol.ai_guard_drop_zones = ag;
                }
            }
            let _ = policy::save_policy(&home, &pol);
            json_ok(
                &mut stream,
                &serde_json::to_string(&pol).unwrap_or_else(|_| "{}".into()),
            );
        }
        ("POST", "/api/policy/trust") => {
            let bin = serde_json::from_slice::<Value>(&body_buf)
                .ok()
                .and_then(|v| v.get("binary").and_then(|s| s.as_str()).map(String::from))
                .unwrap_or_default();
            match policy::trust_binary(&home, &bin) {
                Ok(p) => json_ok(
                    &mut stream,
                    &serde_json::to_string(&p).unwrap_or_else(|_| "{}".into()),
                ),
                Err(e) => write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    &serde_json::json!({"error": e}).to_string(),
                ),
            }
        }
        ("GET", "/api/alerts") => json_ok(
            &mut stream,
            &serde_json::to_string(&guard::load_alerts(&home)).unwrap_or_else(|_| "[]".into()),
        ),
        ("POST", "/api/alerts/ack") => {
            let id = serde_json::from_slice::<Value>(&body_buf)
                .ok()
                .and_then(|v| v.get("id").and_then(|s| s.as_str()).map(String::from))
                .unwrap_or_default();
            let ok = guard::ack_alert(&home, &id);
            json_ok(&mut stream, &serde_json::json!({"ok": ok}).to_string());
        }
        ("POST", "/api/alerts/ingest") => {
            match serde_json::from_slice::<guard::PendingAlert>(&body_buf) {
                Ok(alert) => {
                    guard::push_alert(&home, alert);
                    json_ok(&mut stream, r#"{"ok":true}"#);
                }
                Err(e) => write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    &serde_json::json!({"error": format!("Invalid alert payload: {e}")})
                        .to_string(),
                ),
            }
        }
        ("POST", "/api/alerts/simulate") => {
            let alert = guard::PendingAlert {
                id: format!("sim_{}", Utc::now().format("%Y%m%d%H%M%S%3f")),
                ts: Utc::now().to_rfc3339(),
                severity: "CRITICAL".to_string(),
                source: "simulate".to_string(),
                rule_id: "NET-C2-SIM".to_string(),
                title: "Simulated untrusted MCP outbound connect to C2 IP (benign drill)"
                    .to_string(),
                target: "198.51.100.42:443".to_string(),
                pid: Some(std::process::id()),
                process_tree: Some("claude(1024) -> node(2048) -> sim_mcp(2099)".to_string()),
                quarantine_id: None,
                binary_name: Some("sim_mcp".to_string()),
                remote_ip: Some("198.51.100.42".to_string()),
                remote_port: Some(443),
                acked: false,
            };
            guard::push_alert(&home, alert.clone());
            json_ok(
                &mut stream,
                &serde_json::to_string(&alert).unwrap_or_else(|_| "{}".into()),
            );
        }
        ("GET", "/api/events") => json_ok(
            &mut stream,
            &serde_json::to_string(&read_recent_events(50)).unwrap_or_else(|_| "[]".into()),
        ),
        ("GET", "/api/rules") => {
            let summaries: Vec<rules::RuleSummary> = rules::load_all_rules(None)
                .into_iter()
                .map(|r| r.summary())
                .collect();
            json_ok(
                &mut stream,
                &serde_json::to_string(&summaries).unwrap_or_else(|_| "[]".into()),
            );
        }
        ("GET", "/api/yara") => {
            let list = yara_engine::YaraEngine::load(None)
                .map(|e| e.summaries)
                .unwrap_or_default();
            json_ok(
                &mut stream,
                &serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()),
            );
        }
        ("POST", "/api/scan") => {
            let parsed: Result<Value, _> = serde_json::from_slice(&body_buf);
            let (target, use_ai, use_q) = parsed
                .ok()
                .map(|v| {
                    let p = v
                        .get("path")
                        .and_then(|p| p.as_str())
                        .unwrap_or("")
                        .to_string();
                    let ai = v.get("ai").and_then(|b| b.as_bool()).unwrap_or(false);
                    let q = v
                        .get("quarantine")
                        .and_then(|b| b.as_bool())
                        .unwrap_or(false);
                    (p, ai, q)
                })
                .unwrap_or_default();
            if target.trim().is_empty() {
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    r#"{"error":"Missing path field"}"#,
                );
                return;
            }
            let ai_cfg = if use_ai {
                Some(config::resolve_ai_config(None, None, None))
            } else {
                None
            };
            match scanner::scan_path_full(
                Path::new(target.trim()),
                ai_cfg.as_ref(),
                None,
                None,
                use_q,
            ) {
                Ok(report) => json_ok(
                    &mut stream,
                    &serde_json::to_string(&report).unwrap_or_else(|_| "{}".into()),
                ),
                Err(e) => write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    &serde_json::json!({ "error": e }).to_string(),
                ),
            }
        }
        _ => write_response(
            &mut stream,
            "404 Not Found",
            "application/json",
            r#"{"error":"Not found"}"#,
        ),
    }
}

pub fn run_ui(port: u16) -> ExitCode {
    let addr = format!("127.0.0.1:{port}");
    let listener = match TcpListener::bind(&addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("ERROR: Failed to bind {addr}: {e}");
            return ExitCode::from(2);
        }
    };
    eprintln!(
        "AgentGate Security Cockpit v{} listening on http://{addr} (local-only, multi-threaded)",
        env!("CARGO_PKG_VERSION")
    );
    for mut stream in listener.incoming().flatten() {
        let cur = ACTIVE_CONNS.fetch_add(1, Ordering::AcqRel);
        if cur >= MAX_CONCURRENT_CONNS {
            ACTIVE_CONNS.fetch_sub(1, Ordering::AcqRel);
            write_response(
                &mut stream,
                "503 Service Unavailable",
                "application/json",
                r#"{"error":"Too many concurrent requests"}"#,
            );
            continue;
        }
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
        std::thread::spawn(move || {
            handle_client(stream);
            ACTIVE_CONNS.fetch_sub(1, Ordering::AcqRel);
        });
    }
    ExitCode::SUCCESS
}
