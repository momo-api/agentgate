use crate::{
    audit, config, ebpf_shield, feeds, guard, net_monitor, policy, protect, quarantine, rules,
    scanner, update, yara_engine,
};
use chrono::Utc;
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
<title>AgentGate Security Cockpit v__VERSION__</title>
<style>
  :root{--bg:#0a0f16;--card:#121a24;--sub:#0d141d;--border:#233142;--text:#e8eef6;--muted:#8ba0b8;--ok:#22c55e;--info:#38bdf8;--warn:#f59e0b;--alert:#ef4444;--accent:#3b82f6}
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
  .wrap{max-width:1200px;margin:0 auto;padding:24px}
  header{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:20px}
  h1{font-size:21px;margin:0;display:flex;align-items:center;gap:10px;letter-spacing:-.2px}
  .ver{font-size:11px;color:#93c5fd;background:#172554;padding:2px 8px;border-radius:6px;border:1px solid #1d4ed8}
  .badge{padding:3px 10px;border-radius:999px;font-weight:700;font-size:11px;letter-spacing:.3px;display:inline-block;white-space:nowrap}
  .PASS,.OK,.PROTECTED,.ALLOWED,.USER_GUARD_ACTIVE,.KERNEL_ENFORCING,.READY_TO_ENABLE{background:#14532d;color:#86efac}
  .INFO,.REMOTE,.OBSERVED,.STANDBY{background:#0c4a6e;color:#7dd3fc}
  .WARN,.UNPROTECTED,.HIGH,.PROMPT,.RESTORED{background:#78350f;color:#fde68a}
  .ALERT,.BLOCK,.BLOCKED_C2,.CRITICAL,.QUARANTINED{background:#7f1d1d;color:#fca5a5}
  .MEDIUM,.DELETED{background:#3f3f46;color:#e4e4e7}
  .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:12px;margin-bottom:16px}
  .kpi{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:14px 16px}
  .kpi-label{font-size:12px;color:var(--muted);margin-bottom:4px}
  .kpi-val{font-size:21px;font-weight:700;letter-spacing:-.3px}
  .card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:16px;margin-bottom:16px}
  .card-head{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:12px;flex-wrap:wrap}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(255px,1fr));gap:12px}
  .check{background:var(--sub);border:1px solid var(--border);border-radius:10px;padding:12px}
  .check-top{display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;font-weight:600}
  .muted{color:var(--muted);font-size:12px;word-break:break-word}
  button{background:var(--accent);color:#fff;border:0;border-radius:8px;padding:7px 13px;font-weight:600;cursor:pointer;font-size:13px}
  button.sec{background:#1b2635;border:1px solid var(--border);color:var(--text)}
  button.danger{background:#991b1b;color:#fee2e2}
  button.sm{padding:4px 9px;font-size:12px;border-radius:6px}
  button:hover{filter:brightness(1.1)}
  .row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
  input[type=text]{flex:1;min-width:220px;background:var(--sub);border:1px solid var(--border);color:var(--text);padding:8px 12px;border-radius:8px}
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
  .pill{display:inline-block;padding:2px 8px;margin:2px;border-radius:6px;background:var(--sub);border:1px solid var(--border);font-size:12px}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>AgentGate Security Cockpit <span class="ver">v__VERSION__</span> <span id="verdict" class="badge">...</span> <button id="updateBtn" class="sm" style="display:none;background:#16a34a" onclick="applyUpdate()"></button></h1>
    <div class="row">
      <button class="sec" onclick="toggleLang()" id="langBtn">中文</button>
      <button class="sec" onclick="loadUpdate(true)" id="chkUpdateBtn" data-i18n="checkUpdate">Check Update</button>
      <button class="sec" onclick="simulatePopup()" data-i18n="testPopup">Test Popup</button>
      <button class="sec" onclick="refreshAll()" data-i18n="reAudit">Re-Audit</button>
      <button onclick="runAudit(true)" data-i18n="saveBaseline">Save Baseline</button>
    </div>
  </header>

  <div class="kpis">
    <div class="kpi"><div class="kpi-label" data-i18n="kpiVerdict">Host Verdict</div><div class="kpi-val" id="kpiVerdict">...</div></div>
    <div class="kpi"><div class="kpi-label" data-i18n="kpiRules">Rules / YARA-X</div><div class="kpi-val" id="kpiRules">0</div></div>
    <div class="kpi"><div class="kpi-label" data-i18n="kpiFeeds">Hashes / C2 IPs</div><div class="kpi-val" id="kpiFeeds">0</div></div>
    <div class="kpi"><div class="kpi-label" data-i18n="kpiMcp">Protected MCPs</div><div class="kpi-val" id="kpiMcp">0 / 0</div></div>
    <div class="kpi"><div class="kpi-label" data-i18n="kpiNet">Live Net / Quar</div><div class="kpi-val" id="kpiNet">0 / 0</div></div>
    <div class="kpi"><div class="kpi-label" data-i18n="kpiShield">Real-Time Shield</div><div class="kpi-val" style="font-size:15px;padding-top:6px" id="kpiShield">...</div></div>
  </div>

  <div class="card">
    <div class="card-head">
      <strong data-i18n="feedsTitle">Threat Intelligence & Virus DB (SHA-256 + C2 IPs + YARA-X + ClamAV)</strong>
      <button class="sm" onclick="updateFeeds()" id="feedBtn" data-i18n="updateFeedsBtn">Update Feeds</button>
    </div>
    <div id="feedsGrid" class="grid"></div>
  </div>

  <div class="card">
    <div class="card-head">
      <strong data-i18n="netTitle">Live Outbound Network Control (Process-Level Firewall)</strong>
      <button class="sec sm" onclick="loadNet()" data-i18n="refreshBtn">Refresh</button>
    </div>
    <div style="overflow:auto" id="netBox" class="muted">Loading connections...</div>
  </div>

  <div class="card">
    <div class="card-head">
      <strong data-i18n="shieldTitle">Kernel & Real-Time Shield (L0 · eBPF LSM / inotify / YARA-X)</strong>
      <div class="row">
        <button class="sec sm" onclick="toggleMode()" id="modeBtn">Mode: enforce</button>
        <button class="sec sm" onclick="toggleAutoQ()" id="autoQBtn">Auto-Quarantine: ON</button>
      </div>
    </div>
    <div id="shieldGrid" class="grid"></div>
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
      <strong data-i18n="scanTitle">Pre-Install Gate Scanner (L1 · Rules + YARA-X + Hash DB + AI)</strong>
    </div>
    <div class="row">
      <input id="scanPath" type="text" placeholder="/path/to/skill-or-mcp-repo" />
      <label class="chk"><input id="scanQ" type="checkbox" /> <span data-i18n="quarToggle">Auto-Quarantine</span></label>
      <label class="chk"><input id="scanAi" type="checkbox" /> <span data-i18n="aiToggle">AI Semantic Audit</span></label>
      <button onclick="runScan()" data-i18n="scanBtn">Scan Path</button>
    </div>
    <div id="scanOut" style="margin-top:12px"></div>
  </div>

  <div class="card">
    <div class="card-head">
      <strong data-i18n="quarTitle">Quarantine Vault (XOR-Neutralized)</strong>
      <button class="sec sm" onclick="loadQuarantine()" data-i18n="refreshBtn">Refresh</button>
    </div>
    <div id="quarList" class="muted">No quarantined items.</div>
  </div>

  <div class="card">
    <div class="card-head">
      <strong data-i18n="policyTitle">HIPS Protected Vault Paths & Trusted Binaries</strong>
      <div class="row">
        <input id="trustBinInput" type="text" placeholder="binary name (e.g. my-tool)" style="min-width:180px;padding:5px 10px" />
        <button class="sec sm" onclick="addTrustBin()" data-i18n="trustBtn">Trust Binary</button>
      </div>
    </div>
    <div id="policyBox" class="muted"></div>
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
      <strong data-i18n="eventsTitle">Interception Timeline (L0 / L2 / L4)</strong>
      <button class="sec sm" onclick="loadEvents()" data-i18n="refreshBtn">Refresh</button>
    </div>
    <div id="eventList" class="muted">No events recorded yet.</div>
  </div>

  <div class="card">
    <details id="rulesDetails">
      <summary><span data-i18n="rulesTitle">Active Rules & YARA-X Signatures</span> <span id="rulesBadge" class="muted"></span></summary>
      <div style="overflow:auto;margin-top:12px">
        <table>
          <thead><tr><th>ID / Name</th><th>OWASP</th><th data-i18n="thSev">Severity</th><th data-i18n="thSrc">Source</th><th data-i18n="thDesc">Description</th></tr></thead>
          <tbody id="rulesRows"></tbody>
        </table>
      </div>
    </details>
  </div>
</div>
<script>
const I18N = {
  en: {
    reAudit: 'Re-Audit', saveBaseline: 'Save Baseline', testPopup: 'Test Popup',
    checkUpdate: 'Check Update', upToDate: 'Up to date',
    kpiVerdict: 'Host Verdict', kpiRules: 'Rules / YARA-X', kpiFeeds: 'Hashes / C2 IPs',
    kpiMcp: 'Protected MCPs', kpiNet: 'Live Net / Quar', kpiShield: 'Real-Time Shield',
    feedsTitle: 'Threat Intelligence & Virus DB (SHA-256 + C2 IPs + YARA-X + ClamAV)',
    updateFeedsBtn: 'Update Feeds',
    netTitle: 'Live Outbound Network Control (Process-Level Firewall)',
    shieldTitle: 'Kernel & Real-Time Shield (L0 · eBPF LSM / inotify / YARA-X)',
    hostTitle: 'Host Sentinel (L4)', scanTitle: 'Pre-Install Gate Scanner (L1 · Rules + YARA-X + Hash DB + AI)',
    quarToggle: 'Auto-Quarantine', aiToggle: 'AI Semantic Audit', scanBtn: 'Scan Path',
    quarTitle: 'Quarantine Vault (XOR-Neutralized)',
    policyTitle: 'HIPS Protected Vault Paths & Trusted Binaries', trustBtn: 'Trust Binary',
    mcpTitle: 'MCP Protection Matrix (L2)', thClient: 'Client', thServer: 'Server',
    thTransport: 'Transport', thStatus: 'Status', thCmd: 'Command / URL',
    eventsTitle: 'Interception Timeline (L0 / L2 / L4)', refreshBtn: 'Refresh',
    rulesTitle: 'Active Rules & YARA-X Signatures', thSev: 'Severity', thSrc: 'Source', thDesc: 'Description',
    noEvents: 'No events recorded yet.', noQuar: 'Quarantine vault is empty.',
    enterPath: 'Enter a local directory or file path.', scanning: 'Scanning...'
  },
  zh: {
    reAudit: '重新巡检', saveBaseline: '更新基线', testPopup: '演练弹窗',
    checkUpdate: '检查更新', upToDate: '已是最新',
    kpiVerdict: '宿主机状态', kpiRules: '规则 / YARA-X', kpiFeeds: '病毒哈希 / C2 IP',
    kpiMcp: '已保护 MCP', kpiNet: '外连 / 隔离区', kpiShield: '实时主防状态',
    feedsTitle: '威胁情报与病毒特征库（SHA-256 + C2 IP + YARA-X + ClamAV）',
    updateFeedsBtn: '立即更新病毒库',
    netTitle: '实时进程联网控制（火绒式外连审计 / 拉黑 / 强杀）',
    shieldTitle: '内核与实时主防 (L0 · eBPF LSM / inotify / YARA-X)',
    hostTitle: '宿主机哨兵 (L4)', scanTitle: '安装前安全扫描 (L1 · 规则 + YARA-X + 哈希库 + AI)',
    quarToggle: '命中自动隔离', aiToggle: 'AI 语义深审', scanBtn: '开始扫描',
    quarTitle: '安全隔离区（已异或中和，不可执行）',
    policyTitle: 'HIPS 受保护凭据保险箱与受信任程序白名单', trustBtn: '加入白名单',
    mcpTitle: 'MCP 防护矩阵 (L2)', thClient: '客户端', thServer: '服务名',
    thTransport: '传输协议', thStatus: '防护状态', thCmd: '启动命令 / 地址',
    eventsTitle: '实时拦截时间线 (L0 / L2 / L4)', refreshBtn: '刷新',
    rulesTitle: '生效规则库（正则 + YAML + YARA-X 二进制特征）', thSev: '等级', thSrc: '来源', thDesc: '规则说明',
    noEvents: '暂无拦截或审计事件记录。', noQuar: '隔离区当前为空。',
    enterPath: '请输入本地目录或文件路径。', scanning: '正在扫描...'
  }
};
let lang = localStorage.getItem('ag_lang') || 'en';
let curPolicy = { enforcement_mode: 'enforce', auto_quarantine: true };
let netCount = 0, quarCount = 0;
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

async function loadFeeds() {
  const st = await (await fetch('/api/feeds')).json();
  document.getElementById('kpiFeeds').textContent = `${st.sha256_count || 0} / ${st.malicious_ip_count || 0}`;
  const items = [
    ['Malware SHA-256 DB', st.sha256_count > 0 ? 'OK' : 'INFO', `${st.sha256_count || 0} known malware hashes`],
    ['C2 / Malicious IPs', st.malicious_ip_count > 0 ? 'OK' : 'INFO', `${st.malicious_ip_count || 0} active blocklist IPs`],
    ['Community YARA Packs', st.community_yara_files > 0 ? 'OK' : 'INFO', `${st.community_yara_files || 0} validated .yar packs`],
    ['ClamAV Companion', st.clamav_installed ? 'OK' : 'INFO', st.clamav_installed ? 'clamscan available (--clamav)' : 'Optional: bash scripts/setup-clamav.sh'],
    ['Daily Auto-Sync', st.auto_sync_active ? 'OK' : 'INFO', st.auto_sync_active ? 'agentgate-feeds.timer active (daily silent sync)' : 'Run agentgate daemon install to enable daily sync']
  ];
  document.getElementById('feedsGrid').innerHTML = items.map(([k,b,d]) =>
    `<div class="check"><div class="check-top"><span>${esc(k)}</span><span class="badge ${esc(b)}">${esc(b)}</span></div><div class="muted">${esc(d)}</div></div>`
  ).join('');
}
async function updateFeeds() {
  const btn = document.getElementById('feedBtn');
  btn.disabled = true; btn.textContent = 'Updating...';
  try { await fetch('/api/feeds/update', { method:'POST', headers:{'Content-Type':'application/json'}, body:'{}' }); } finally {
    btn.disabled = false; applyLang(); loadFeeds(); loadRules();
  }
}

async function loadNet() {
  const conns = await (await fetch('/api/net')).json();
  netCount = conns.length;
  document.getElementById('kpiNet').textContent = `${netCount} / ${quarCount}`;
  const box = document.getElementById('netBox');
  if (!conns.length) { box.textContent = 'No active external user TCP connections observed.'; return; }
  box.innerHTML = '<table><thead><tr><th>Status</th><th>Process (PID)</th><th>AI Origin</th><th>Remote IP:Port</th><th>Actions</th></tr></thead><tbody>' +
    conns.slice(0, 30).map(c => {
      const acts = `<button class="sec sm" onclick="netAllow('${esc(c.comm)}','${esc(c.remote_ip)}')">Allow</button> `
        + `<button class="danger sm" onclick="netBlock('${esc(c.remote_ip)}')">Block IP</button> `
        + `<button class="danger sm" onclick="netKill(${c.pid})">Kill</button>`;
      return `<tr><td><span class="badge ${esc(c.status)}">${esc(c.status)}</span></td>`
        + `<td class="mono">${esc(c.comm)} (${c.pid})</td>`
        + `<td class="muted">${esc(c.ai_origin || '-')}</td>`
        + `<td class="mono">${esc(c.remote_ip)}:${c.remote_port}</td>`
        + `<td style="white-space:nowrap">${acts}</td></tr>`;
    }).join('') + '</tbody></table>';
}
async function netAllow(binary, target) { await fetch('/api/net/allow', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({binary, target}) }); loadNet(); loadPolicy(); }
async function netBlock(ip) { await fetch('/api/net/block', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({ip}) }); loadNet(); loadPolicy(); }
async function netKill(pid) { await fetch('/api/net/kill', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({pid}) }); loadNet(); loadEvents(); }

async function loadShield() {
  const st = await (await fetch('/api/shield')).json();
  document.getElementById('kpiShield').innerHTML = `<span class="badge ${esc(st.active_summary)}">${esc(st.active_summary)}</span>`;
  const items = [
    ['Linux BPF LSM', st.bpf_lsm_enabled ? 'OK' : 'INFO', `Kernel ${st.kernel}`],
    ['BTF vmlinux', st.btf_present ? 'OK' : 'INFO', st.btf_present ? 'CO-RE ready' : 'Not present'],
    ['eBPF Object', st.bpf_obj_ready ? 'OK' : 'INFO', st.bpf_obj_path],
    ['Kernel Shield', st.shield_service_active ? 'OK' : 'INFO', st.shield_service_active ? 'agentgate-shield active (32K C2 map)' : 'Run sudo bash scripts/enable-kernel-shield.sh'],
    ['Live File & Net Guard', st.guard_service_active ? 'OK' : 'WARN', st.guard_service_active ? 'inotify + net-guard + YARA-X active' : 'agentgate-guard inactive'],
    ['Desktop Tray', st.tray_service_active ? 'OK' : 'INFO', st.tray_service_active ? 'Top-bar popup ready' : 'Not running']
  ];
  document.getElementById('shieldGrid').innerHTML = items.map(([k,b,d]) =>
    `<div class="check"><div class="check-top"><span>${esc(k)}</span><span class="badge ${esc(b)}">${esc(b)}</span></div><div class="muted">${esc(d)}</div></div>`
  ).join('');
}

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

async function loadQuarantine() {
  const items = await (await fetch('/api/quarantine')).json();
  quarCount = items.filter(x => x.status === 'QUARANTINED').length;
  document.getElementById('kpiNet').textContent = `${netCount} / ${quarCount}`;
  const el = document.getElementById('quarList');
  if (!items.length) { el.textContent = (I18N[lang] || I18N.en).noQuar; return; }
  el.innerHTML = '<table><thead><tr><th>Status</th><th>Rule</th><th>Original Path</th><th>Size</th><th>Actions</th></tr></thead><tbody>' +
    items.map(it => {
      const acts = it.status === 'QUARANTINED'
        ? `<button class="sec sm" onclick="qRestore('${esc(it.id)}')">Restore</button> <button class="danger sm" onclick="qDelete('${esc(it.id)}')">Delete</button>`
        : '-';
      return `<tr><td><span class="badge ${esc(it.status)}">${esc(it.status)}</span></td><td class="mono">${esc(it.rule_id)}</td><td class="mono">${esc(it.original_path)}</td><td>${it.size_bytes} B</td><td>${acts}</td></tr>`;
    }).join('') + '</tbody></table>';
}
async function qRestore(id) { await fetch('/api/quarantine/restore', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({id}) }); loadQuarantine(); loadEvents(); }
async function qDelete(id) { await fetch('/api/quarantine/delete', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({id}) }); loadQuarantine(); }

async function loadPolicy() {
  curPolicy = await (await fetch('/api/policy')).json();
  document.getElementById('modeBtn').textContent = `Mode: ${curPolicy.enforcement_mode}`;
  document.getElementById('autoQBtn').textContent = `Auto-Quarantine: ${curPolicy.auto_quarantine ? 'ON' : 'OFF'}`;
  const pp = (curPolicy.protected_paths || []).map(p => `<span class="pill mono">${esc(p)}</span>`).join('');
  const tb = (curPolicy.trusted_binaries || []).map(b => `<span class="pill mono">${esc(b)}</span>`).join('');
  const bi = (curPolicy.blocked_ips || []).map(i => `<span class="pill mono" style="border-color:#ef4444;color:#fca5a5">${esc(i)}</span>`).join('');
  document.getElementById('policyBox').innerHTML =
    `<div style="margin-bottom:8px"><strong>Protected Vaults:</strong> ${pp}</div><div style="margin-bottom:8px"><strong>Trusted Binaries:</strong> ${tb}</div>${bi ? `<div><strong>Manual Blocked IPs:</strong> ${bi}</div>` : ''}`;
}
async function toggleMode() {
  const next = curPolicy.enforcement_mode === 'enforce' ? 'monitor' : 'enforce';
  await fetch('/api/policy', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({enforcement_mode:next}) });
  loadPolicy(); loadShield();
}
async function toggleAutoQ() {
  await fetch('/api/policy', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({auto_quarantine:!curPolicy.auto_quarantine}) });
  loadPolicy(); loadShield();
}
async function addTrustBin() {
  const bin = document.getElementById('trustBinInput').value.trim();
  if (!bin) return;
  await fetch('/api/policy/trust', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({binary:bin}) });
  document.getElementById('trustBinInput').value = '';
  loadPolicy();
}
async function simulatePopup() {
  await fetch('/api/alerts/simulate', { method:'POST', headers:{'Content-Type':'application/json'}, body:'{}' });
  loadEvents();
}

async function loadProtect() {
  const data = await (await fetch('/api/protect')).json();
  const totalStdio = (data.protected_count || 0) + (data.unprotected_count || 0);
  document.getElementById('kpiMcp').textContent = `${data.protected_count || 0} / ${totalStdio}`;
  document.getElementById('mcpMeta').textContent = `Protected: ${data.protected_count} · Unprotected: ${data.unprotected_count} · Remote: ${data.remote_count}`;
  document.getElementById('mcpRows').innerHTML = (data.servers || []).map(s =>
    `<tr><td>${esc(s.client)}</td><td class="mono">${esc(s.server_name)}</td><td>${esc(s.transport)}</td><td><span class="badge ${esc(s.status)}">${esc(s.status)}</span></td><td class="mono muted">${esc(s.command)}</td></tr>`
  ).join('') || '<tr><td colspan="5" class="muted">No MCP configs discovered.</td></tr>';
}

async function loadEvents() {
  const events = await (await fetch('/api/events')).json();
  const el = document.getElementById('eventList');
  if (!events.length) { el.textContent = (I18N[lang] || I18N.en).noEvents; return; }
  el.innerHTML = '<table><thead><tr><th>Time</th><th>Severity</th><th>Event</th><th>Source / Target</th><th>Detail</th></tr></thead><tbody>' +
    events.map(ev => {
      const sev = ev.severity || 'INFO';
      const target = [ev.server, ev.tool].filter(Boolean).join(' / ');
      const detail = ev.detail || (ev.count != null ? `count=${ev.count}` : '');
      return `<tr><td class="mono muted">${esc((ev.ts||'').slice(0,19))}</td><td><span class="badge ${esc(sev)}">${esc(sev)}</span></td><td class="mono">${esc(ev.event)}</td><td class="mono">${esc(target)}</td><td class="muted">${esc(detail)}</td></tr>`;
    }).join('') + '</tbody></table>';
}

async function loadRules() {
  const [staticRules, yaraRules] = await Promise.all([
    fetch('/api/rules').then(r => r.json()),
    fetch('/api/yara').then(r => r.json())
  ]);
  const total = staticRules.length + yaraRules.length;
  document.getElementById('kpiRules').textContent = `${staticRules.length} / ${yaraRules.length}`;
  document.getElementById('rulesBadge').textContent = `(${total})`;
  const rows = [
    ...staticRules.map(r => `<tr><td class="mono">${esc(r.id)}</td><td class="mono muted">${esc(r.owasp)}</td><td><span class="badge ${esc(r.severity)}">${esc(r.severity)}</span></td><td class="mono muted">${esc(r.source)}</td><td>${esc(r.title)}</td></tr>`),
    ...yaraRules.map(y => `<tr><td class="mono">YARA:${esc(y.name)}</td><td class="mono muted">${esc(y.owasp)}</td><td><span class="badge ${esc(y.severity)}">${esc(y.severity)}</span></td><td class="mono muted">yara:${esc(y.source)}</td><td>${esc(y.description)}</td></tr>`)
  ];
  document.getElementById('rulesRows').innerHTML = rows.join('');
}

async function runScan() {
  const dict = I18N[lang] || I18N.en;
  const path = document.getElementById('scanPath').value.trim();
  const ai = document.getElementById('scanAi').checked;
  const quarantine = document.getElementById('scanQ').checked;
  const out = document.getElementById('scanOut');
  if (!path) { out.innerHTML = `<div class="muted">${esc(dict.enterPath)}</div>`; return; }
  out.innerHTML = `<div class="muted">${esc(dict.scanning)}</div>`;
  const res = await fetch('/api/scan', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({path, ai, quarantine}) });
  const data = await res.json();
  if (!res.ok) { out.innerHTML = `<div class="finding">${esc(data.error||'Scan failed')}</div>`; return; }
  const aiTag = data.ai_verdict ? ` · AI: ${esc(data.ai_verdict)}` : '';
  const qTag = (data.quarantined_files||[]).length ? ` · Quarantined: ${data.quarantined_files.length}` : '';
  out.innerHTML = `<div class="row" style="margin-bottom:8px">
    <span class="badge ${esc(data.verdict)}">${esc(data.verdict)}</span>
    <span class="muted">${data.files_scanned} files · ${data.rules_loaded} rules + ${data.yara_rules_loaded} YARA + ${data.hash_db_loaded} hashes · ${(data.findings||[]).length} finding(s)${aiTag}${qTag}</span>
  </div>` + (data.findings||[]).map(f =>
    `<div class="finding ${esc(f.severity)}"><strong>[${esc(f.severity)}] ${esc(f.rule_id)} (${esc(f.owasp)})</strong> ${esc(f.file)}:${f.line}<div>${esc(f.title)}</div><pre>${esc(f.snippet)}</pre></div>`
  ).join('');
  if (quarantine) { loadQuarantine(); loadEvents(); }
}

async function loadUpdate(force) {
  const chkBtn = document.getElementById('chkUpdateBtn');
  const updBtn = document.getElementById('updateBtn');
  if (force) { chkBtn.disabled = true; chkBtn.textContent = '...'; }
  try {
    const st = await (await fetch('/api/update' + (force ? '?force=1' : ''))).json();
    if (st && st.update_available) {
      updBtn.style.display = 'inline-block';
      updBtn.textContent = lang === 'zh' ? `⬆ 升级至 v${st.latest_version}` : `⬆ Update to v${st.latest_version}`;
      updBtn.title = st.release_url || '';
    } else {
      updBtn.style.display = 'none';
      if (force) {
        chkBtn.textContent = st && st.error ? (lang === 'zh' ? '检查失败' : 'Check failed') : (I18N[lang] || I18N.en).upToDate;
        setTimeout(() => applyLang(), 2500);
      }
    }
  } catch (_) {
    if (force) { chkBtn.textContent = lang === 'zh' ? '检查失败' : 'Check failed'; setTimeout(() => applyLang(), 2500); }
  } finally {
    if (force) { chkBtn.disabled = false; if (chkBtn.textContent === '...') applyLang(); }
  }
}
async function applyUpdate() {
  const updBtn = document.getElementById('updateBtn');
  updBtn.disabled = true;
  updBtn.textContent = lang === 'zh' ? '正在校验并升级...' : 'Updating & restarting...';
  try {
    const res = await fetch('/api/update/apply', { method:'POST', headers:{'Content-Type':'application/json'}, body:'{}' });
    const data = await res.json();
    if (!res.ok) {
      updBtn.disabled = false;
      updBtn.textContent = data.error || 'Update failed';
      return;
    }
    setTimeout(() => location.reload(), 2500);
  } catch (_) {
    setTimeout(() => location.reload(), 2500);
  }
}

function refreshAll() { loadFeeds(); loadNet(); loadShield(); runAudit(false); loadProtect(); loadQuarantine(); loadPolicy(); loadEvents(); loadRules(); loadUpdate(false); }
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
        "AgentGate Security Cockpit v{} listening on http://{addr} (local-only)",
        env!("CARGO_PKG_VERSION")
    );
    for stream in listener.incoming().flatten() {
        handle_client(stream);
    }
    ExitCode::SUCCESS
}
