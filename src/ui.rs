use crate::{audit, config, protect, rules, scanner};
use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::ExitCode;

const INDEX_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AgentGate Security Cockpit v0.3</title>
<style>
  :root{--bg:#0a0f16;--card:#121a24;--sub:#0d141d;--border:#233142;--text:#e8eef6;--muted:#8ba0b8;--ok:#22c55e;--info:#38bdf8;--warn:#f59e0b;--alert:#ef4444;--accent:#3b82f6}
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
  .wrap{max-width:1100px;margin:0 auto;padding:24px}
  header{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:20px}
  h1{font-size:21px;margin:0;display:flex;align-items:center;gap:10px;letter-spacing:-.2px}
  .ver{font-size:11px;color:var(--muted);background:#1b2635;padding:2px 8px;border-radius:6px;border:1px solid var(--border)}
  .badge{padding:3px 10px;border-radius:999px;font-weight:700;font-size:11px;letter-spacing:.4px;display:inline-block}
  .PASS,.OK,.PROTECTED{background:#14532d;color:#86efac}
  .INFO,.REMOTE{background:#0c4a6e;color:#7dd3fc}
  .WARN,.UNPROTECTED,.HIGH{background:#78350f;color:#fde68a}
  .ALERT,.BLOCK,.CRITICAL{background:#7f1d1d;color:#fca5a5}
  .MEDIUM{background:#3f3f46;color:#e4e4e7}
  .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin-bottom:16px}
  .kpi{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:14px 16px}
  .kpi-label{font-size:12px;color:var(--muted);margin-bottom:4px}
  .kpi-val{font-size:24px;font-weight:700;letter-spacing:-.4px}
  .card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:16px;margin-bottom:16px}
  .card-head{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:12px;flex-wrap:wrap}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(265px,1fr));gap:12px}
  .check{background:var(--sub);border:1px solid var(--border);border-radius:10px;padding:12px}
  .check-top{display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;font-weight:600}
  .muted{color:var(--muted);font-size:12px;word-break:break-word}
  button{background:var(--accent);color:#fff;border:0;border-radius:8px;padding:7px 13px;font-weight:600;cursor:pointer;font-size:13px}
  button.sec{background:#1b2635;border:1px solid var(--border);color:var(--text)}
  button:hover{filter:brightness(1.1)}
  .row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
  input[type=text]{flex:1;min-width:240px;background:var(--sub);border:1px solid var(--border);color:var(--text);padding:8px 12px;border-radius:8px}
  label.chk{display:flex;align-items:center;gap:6px;font-size:12px;color:var(--muted);cursor:pointer;user-select:none}
  .finding{border-left:3px solid var(--alert);padding:8px 12px;margin:8px 0;background:var(--sub);border-radius:0 8px 8px 0}
  .finding.MEDIUM{border-left-color:var(--warn)}
  pre{background:#080c12;padding:9px;border-radius:6px;overflow:auto;font-size:12px;margin:6px 0 0;border:1px solid #1a2533}
  table{width:100%;border-collapse:collapse;font-size:13px}
  th,td{padding:8px 10px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top}
  th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.4px}
  details summary{cursor:pointer;font-weight:600;list-style:none}
  details summary::-webkit-details-marker{display:none}
  .mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>AgentGate Security Cockpit <span class="ver">v0.3.0</span> <span id="verdict" class="badge">...</span></h1>
    <div class="row">
      <button class="sec" onclick="toggleLang()" id="langBtn">中文</button>
      <button class="sec" onclick="refreshAll()" data-i18n="reAudit">Re-Audit</button>
      <button onclick="runAudit(true)" data-i18n="saveBaseline">Save Baseline</button>
    </div>
  </header>

  <div class="kpis">
    <div class="kpi"><div class="kpi-label" data-i18n="kpiVerdict">Host Verdict</div><div class="kpi-val" id="kpiVerdict">...</div></div>
    <div class="kpi"><div class="kpi-label" data-i18n="kpiRules">Active Rules</div><div class="kpi-val" id="kpiRules">0</div></div>
    <div class="kpi"><div class="kpi-label" data-i18n="kpiMcp">Protected MCPs</div><div class="kpi-val" id="kpiMcp">0 / 0</div></div>
    <div class="kpi"><div class="kpi-label" data-i18n="kpiEvents">Blocked / Alerts</div><div class="kpi-val" id="kpiEvents">0</div></div>
  </div>

  <div class="card">
    <div class="card-head">
      <strong data-i18n="hostTitle">Host Sentinel (L4)</strong>
      <span id="meta" class="muted">Loading...</span>
    </div>
    <div id="checks" class="grid"></div>
  </div>

  <div class="card">
    <div class="card-head">
      <strong data-i18n="scanTitle">Pre-Install Gate Scanner (L1)</strong>
    </div>
    <div class="row">
      <input id="scanPath" type="text" placeholder="/path/to/skill-or-mcp-repo" />
      <label class="chk"><input id="scanAi" type="checkbox" /> <span data-i18n="aiToggle">AI Semantic Audit</span></label>
      <button onclick="runScan()" data-i18n="scanBtn">Scan Path</button>
    </div>
    <div id="scanOut" style="margin-top:12px"></div>
  </div>

  <div class="card">
    <div class="card-head">
      <strong data-i18n="mcpTitle">MCP Protection Matrix (L2)</strong>
      <span id="mcpMeta" class="muted"></span>
    </div>
    <div style="overflow:auto">
      <table>
        <thead><tr><th data-i18n="thClient">Client</th><th data-i18n="thServer">Server</th><th data-i18n="thTransport">Transport</th><th data-i18n="thStatus">Status</th><th data-i18n="thCmd">Command / URL</th></tr></thead>
        <tbody id="mcpRows"></tbody>
      </table>
    </div>
  </div>

  <div class="card">
    <div class="card-head">
      <strong data-i18n="eventsTitle">Interception Timeline (L2 / L4)</strong>
      <button class="sec" onclick="loadEvents()" data-i18n="refreshBtn">Refresh</button>
    </div>
    <div id="eventList" class="muted">No events recorded yet.</div>
  </div>

  <div class="card">
    <details id="rulesDetails">
      <summary><span data-i18n="rulesTitle">Active Threat Rules</span> <span id="rulesBadge" class="muted"></span></summary>
      <div style="overflow:auto;margin-top:12px">
        <table>
          <thead><tr><th>ID</th><th>OWASP</th><th data-i18n="thSev">Severity</th><th data-i18n="thSrc">Source</th><th data-i18n="thDesc">Description</th></tr></thead>
          <tbody id="rulesRows"></tbody>
        </table>
      </div>
    </details>
  </div>
</div>
<script>
const I18N = {
  en: {
    reAudit: 'Re-Audit', saveBaseline: 'Save Baseline',
    kpiVerdict: 'Host Verdict', kpiRules: 'Active Rules', kpiMcp: 'Protected MCPs', kpiEvents: 'Blocked / Alerts',
    hostTitle: 'Host Sentinel (L4)', scanTitle: 'Pre-Install Gate Scanner (L1)',
    aiToggle: 'AI Semantic Audit', scanBtn: 'Scan Path',
    mcpTitle: 'MCP Protection Matrix (L2)', thClient: 'Client', thServer: 'Server',
    thTransport: 'Transport', thStatus: 'Status', thCmd: 'Command / URL',
    eventsTitle: 'Interception Timeline (L2 / L4)', refreshBtn: 'Refresh',
    rulesTitle: 'Active Threat Rules', thSev: 'Severity', thSrc: 'Source', thDesc: 'Description',
    noEvents: 'No events recorded yet.', enterPath: 'Enter a local directory or file path.', scanning: 'Scanning...'
  },
  zh: {
    reAudit: '重新巡检', saveBaseline: '更新基线',
    kpiVerdict: '宿主机状态', kpiRules: '生效规则数', kpiMcp: '已保护 MCP', kpiEvents: '拦截 / 告警',
    hostTitle: '宿主机哨兵 (L4)', scanTitle: '安装前安全扫描 (L1)',
    aiToggle: 'AI 语义深审', scanBtn: '开始扫描',
    mcpTitle: 'MCP 防护矩阵 (L2)', thClient: '客户端', thServer: '服务名',
    thTransport: '传输协议', thStatus: '防护状态', thCmd: '启动命令 / 地址',
    eventsTitle: '实时拦截时间线 (L2 / L4)', refreshBtn: '刷新',
    rulesTitle: '生效规则库（内置 + YAML 热加载）', thSev: '等级', thSrc: '来源', thDesc: '规则说明',
    noEvents: '暂无拦截或审计事件记录。', enterPath: '请输入本地目录或文件路径。', scanning: '正在扫描...'
  }
};
let lang = localStorage.getItem('ag_lang') || 'en';
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function applyLang() {
  const dict = I18N[lang] || I18N.en;
  document.querySelectorAll('[data-i18n]').forEach(el => {
    const k = el.getAttribute('data-i18n');
    if (dict[k]) el.textContent = dict[k];
  });
  document.getElementById('langBtn').textContent = lang === 'en' ? '中文' : 'EN';
}
function toggleLang() { lang = lang === 'en' ? 'zh' : 'en'; localStorage.setItem('ag_lang', lang); applyLang(); }

async function runAudit(save) {
  const res = await fetch(save ? '/api/baseline' : '/api/audit', { method: save ? 'POST' : 'GET' });
  const data = await res.json();
  const vb = document.getElementById('verdict');
  vb.textContent = data.verdict; vb.className = 'badge ' + data.verdict;
  document.getElementById('kpiVerdict').textContent = data.verdict;
  document.getElementById('meta').textContent = `${data.monitored_files} monitored AI files · ${data.timestamp}`;
  document.getElementById('checks').innerHTML = (data.checks || []).map(c =>
    `<div class="check"><div class="check-top"><span>${esc(c.category)}</span><span class="badge ${esc(c.status)}">${esc(c.status)}</span></div><div class="muted">${esc(c.detail)}</div></div>`
  ).join('');
}

async function loadProtect() {
  const res = await fetch('/api/protect');
  const data = await res.json();
  const totalStdio = (data.protected_count || 0) + (data.unprotected_count || 0);
  document.getElementById('kpiMcp').textContent = `${data.protected_count || 0} / ${totalStdio}`;
  document.getElementById('mcpMeta').textContent = `Protected: ${data.protected_count} · Unprotected: ${data.unprotected_count} · Remote: ${data.remote_count}`;
  document.getElementById('mcpRows').innerHTML = (data.servers || []).map(s =>
    `<tr><td>${esc(s.client)}</td><td class="mono">${esc(s.server_name)}</td><td>${esc(s.transport)}</td><td><span class="badge ${esc(s.status)}">${esc(s.status)}</span></td><td class="mono muted">${esc(s.command)}</td></tr>`
  ).join('') || '<tr><td colspan="5" class="muted">No MCP configs discovered.</td></tr>';
}

async function loadEvents() {
  const res = await fetch('/api/events');
  const events = await res.json();
  const blocked = events.filter(e => e.severity === 'CRITICAL' || e.severity === 'HIGH').length;
  document.getElementById('kpiEvents').textContent = String(blocked);
  const el = document.getElementById('eventList');
  if (!events.length) { el.textContent = (I18N[lang] || I18N.en).noEvents; return; }
  el.innerHTML = '<table><thead><tr><th>Time</th><th>Severity</th><th>Event</th><th>Server / Tool</th><th>Detail</th></tr></thead><tbody>' +
    events.map(ev => {
      const sev = ev.severity || 'INFO';
      const target = [ev.server, ev.tool].filter(Boolean).join(' / ');
      const detail = ev.detail || (ev.count != null ? `count=${ev.count}` : '');
      return `<tr><td class="mono muted">${esc((ev.ts||'').slice(0,19))}</td><td><span class="badge ${esc(sev)}">${esc(sev)}</span></td><td class="mono">${esc(ev.event)}</td><td class="mono">${esc(target)}</td><td class="muted">${esc(detail)}</td></tr>`;
    }).join('') + '</tbody></table>';
}

async function loadRules() {
  const res = await fetch('/api/rules');
  const list = await res.json();
  document.getElementById('kpiRules').textContent = String(list.length);
  document.getElementById('rulesBadge').textContent = `(${list.length})`;
  document.getElementById('rulesRows').innerHTML = list.map(r =>
    `<tr><td class="mono">${esc(r.id)}</td><td class="mono muted">${esc(r.owasp)}</td><td><span class="badge ${esc(r.severity)}">${esc(r.severity)}</span></td><td class="mono muted">${esc(r.source)}</td><td>${esc(r.title)}</td></tr>`
  ).join('');
}

async function runScan() {
  const dict = I18N[lang] || I18N.en;
  const path = document.getElementById('scanPath').value.trim();
  const ai = document.getElementById('scanAi').checked;
  const out = document.getElementById('scanOut');
  if (!path) { out.innerHTML = `<div class="muted">${esc(dict.enterPath)}</div>`; return; }
  out.innerHTML = `<div class="muted">${esc(dict.scanning)}</div>`;
  const res = await fetch('/api/scan', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({path, ai}) });
  const data = await res.json();
  if (!res.ok) { out.innerHTML = `<div class="finding">${esc(data.error||'Scan failed')}</div>`; return; }
  const doms = Object.keys(data.external_domains||{}).slice(0,20);
  const aiTag = data.ai_verdict ? ` · AI: ${esc(data.ai_verdict)}` : '';
  out.innerHTML = `<div class="row" style="margin-bottom:8px">
    <span class="badge ${esc(data.verdict)}">${esc(data.verdict)}</span>
    <span class="muted">${data.files_scanned} files · ${data.rules_loaded} rules · ${(data.findings||[]).length} finding(s)${aiTag}</span>
  </div>` + (data.findings||[]).map(f =>
    `<div class="finding ${esc(f.severity)}"><strong>[${esc(f.severity)}] ${esc(f.rule_id)} (${esc(f.owasp)})</strong> ${esc(f.file)}:${f.line}<div>${esc(f.title)}</div><pre>${esc(f.snippet)}</pre></div>`
  ).join('') + (doms.length ? `<div class="muted" style="margin-top:8px"><strong>Domains:</strong> ${doms.map(esc).join(', ')}</div>` : '');
}

function refreshAll() { runAudit(false); loadProtect(); loadEvents(); loadRules(); }
applyLang();
refreshAll();
</script>
</body>
</html>
"#;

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
    let mut events: Vec<Value> = raw
        .lines()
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
        .collect();
    events.shrink_to_fit();
    events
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

    match (method, path) {
        ("GET", "/") => write_response(
            &mut stream,
            "200 OK",
            "text/html; charset=utf-8",
            INDEX_HTML,
        ),
        ("GET", "/api/audit") => {
            let report = audit::collect_audit(false);
            let json = serde_json::to_string(&report).unwrap_or_else(|_| "{}".into());
            write_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/baseline") => {
            let report = audit::collect_audit(true);
            let json = serde_json::to_string(&report).unwrap_or_else(|_| "{}".into());
            write_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("GET", "/api/protect") => {
            let report = protect::collect_protect_status(&config::home_dir());
            let json = serde_json::to_string(&report).unwrap_or_else(|_| "{}".into());
            write_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("GET", "/api/events") => {
            let events = read_recent_events(50);
            let json = serde_json::to_string(&events).unwrap_or_else(|_| "[]".into());
            write_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("GET", "/api/rules") => {
            let summaries: Vec<rules::RuleSummary> = rules::load_all_rules(None)
                .into_iter()
                .map(|r| r.summary())
                .collect();
            let json = serde_json::to_string(&summaries).unwrap_or_else(|_| "[]".into());
            write_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/scan") => {
            let parsed: Result<Value, _> = serde_json::from_slice(&body_buf);
            let (target, use_ai) = parsed
                .ok()
                .map(|v| {
                    let p = v
                        .get("path")
                        .and_then(|p| p.as_str())
                        .unwrap_or("")
                        .to_string();
                    let ai = v.get("ai").and_then(|b| b.as_bool()).unwrap_or(false);
                    (p, ai)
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
            match scanner::scan_path_with_options(Path::new(target.trim()), ai_cfg.as_ref(), None) {
                Ok(report) => {
                    let json = serde_json::to_string(&report).unwrap_or_else(|_| "{}".into());
                    write_response(&mut stream, "200 OK", "application/json", &json);
                }
                Err(e) => {
                    let json = serde_json::json!({ "error": e }).to_string();
                    write_response(&mut stream, "400 Bad Request", "application/json", &json);
                }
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
    eprintln!("AgentGate Security Cockpit listening on http://{addr} (local-only)");
    for stream in listener.incoming().flatten() {
        handle_client(stream);
    }
    ExitCode::SUCCESS
}
