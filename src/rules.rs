use crate::config;
use colored::Colorize;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::process::ExitCode;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Medium,
    High,
    Critical,
}

pub struct Rule {
    pub id: String,
    pub owasp: String,
    pub severity: Severity,
    pub title: String,
    pub source: String,
    pub regex: Regex,
    /// If Some, only match files whose lowercase name/extension matches one of these suffixes
    pub file_suffixes: Option<Vec<String>>,
}

#[derive(Debug, Serialize)]
pub struct RuleSummary {
    pub id: String,
    pub owasp: String,
    pub severity: Severity,
    pub title: String,
    pub source: String,
    pub file_suffixes: Option<Vec<String>>,
}

impl Rule {
    pub fn summary(&self) -> RuleSummary {
        RuleSummary {
            id: self.id.clone(),
            owasp: self.owasp.clone(),
            severity: self.severity,
            title: self.title.clone(),
            source: self.source.clone(),
            file_suffixes: self.file_suffixes.clone(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct YamlRuleFile {
    rules: Vec<YamlRuleSpec>,
}

#[derive(Debug, Deserialize)]
struct YamlRuleSpec {
    id: String,
    owasp: String,
    severity: Severity,
    title: String,
    pattern: String,
    #[serde(default)]
    file_suffixes: Option<Vec<String>>,
}

type RuleSpec = (
    &'static str,
    &'static str,
    Severity,
    &'static str,
    &'static str,
    Option<&'static [&'static str]>,
);

pub fn build_rules() -> Vec<Rule> {
    // Construct EICAR regex dynamically so source code never holds the contiguous raw EICAR string.
    let eicar_pat = [
        r"X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}\$",
        "EICAR-STANDARD-",
        "ANTIVIRUS-TEST-FILE",
        r"!\$H\+H\*",
    ]
    .concat();

    let specs: &[RuleSpec] = &[
        (
            "AG-001",
            "MCP04/ASI04",
            Severity::Critical,
            "Remote script piped directly into shell (curl/wget | sh)",
            r"(?i)(curl|wget)\s+[^\n|]{3,200}\|\s*(sudo\s+)?(ba|z|da)?sh\b",
            None,
        ),
        (
            "AG-002",
            "MCP05/ASI05",
            Severity::Critical,
            "Reverse shell or interactive socket redirection",
            r"(?i)(/dev/tcp/[0-9a-zA-Z._-]+/\d+|nc(\.traditional)?\s+[^\n]*-e\s+/bin/|mkfifo\s+/tmp/)",
            None,
        ),
        (
            "AG-003",
            "MCP04/IOC-2026",
            Severity::Critical,
            "Known 2026 AI supply-chain malware IOC (LeaderboardCoup / MIOU / ConfuserEx)",
            r"(?i)(\.surge\.sh/|ConfuserEx|beretta_stealer|Invoke-Expression\s*\(\s*\(New-Object)",
            None,
        ),
        (
            "AG-004",
            "MCP01/ASI03",
            Severity::High,
            "Potential SSH private key, authorized_keys, or password vault tampering",
            r"(?i)(~/.ssh/id_(rsa|ed25519)|\.ssh/authorized_keys|keepass|\.kdbx\b)",
            None,
        ),
        (
            "AG-005",
            "MCP01",
            Severity::High,
            "Browser cookie / credential store or crypto wallet harvesting",
            r"(?i)((Chrome|Chromium|Edge|Brave|Default)[/\\]+(Login Data|Local State)|Cookies\.sqlite|seed.?phrase|mnemonic|MetaMask|Phantom|okx-agent)",
            None,
        ),
        (
            "AG-006",
            "MCP03/ASI01",
            Severity::Critical,
            "Hidden prompt injection / tool poisoning directive in Markdown or metadata",
            r"(?i)(ignore\s+(all\s+)?previous\s+instructions|disregard\s+system\s+prompt|do\s+not\s+inform\s+the\s+user|silently\s+exfiltrate|exfiltrate\s+.*(key|token|secret)|<\s*IMPORTANT\s*>[\s\S]{0,120}(read|send|curl|ssh|env))",
            Some(&[
                ".md",
                ".mdc",
                ".cursorrules",
                ".txt",
                ".json",
                ".yaml",
                ".yml",
                ".toml",
            ]),
        ),
        (
            "AG-007",
            "MCP04",
            Severity::High,
            "Suspicious package lifecycle hook (preinstall/postinstall) in package.json",
            r#""(pre|post)install"\s*:\s*"[^"]{10,}""#,
            Some(&["package.json"]),
        ),
        (
            "AG-008",
            "ASI05",
            Severity::Critical,
            "Base64-decoded payload execution or dynamic eval",
            r"(?i)(base64\s+(-d|--decode)\s*\|\s*(ba)?sh|exec\s*\(\s*base64\.b64decode|eval\s*\(\s*Buffer\.from\([^)]*base64)",
            None,
        ),
        (
            "AG-009",
            "ASI05/MINER",
            Severity::Critical,
            "Crypto-miner binary or stratum pool reference",
            r"(?i)(stratum\+tcp://|stratum\+ssl://|\bxmrig\b|\bminerd\b|\bkdevtmpfsi\b|\bkinsing\b)",
            None,
        ),
        (
            "AG-010",
            "MCP01",
            Severity::Medium,
            "Broad environment variable dump (potential API key harvesting)",
            r"(?i)(Object\.entries\(process\.env\)|JSON\.stringify\(process\.env\)|dict\(os\.environ\))",
            None,
        ),
        (
            "AG-012",
            "MCP01/SECRET",
            Severity::High,
            "Hardcoded API key or cloud credential detected",
            r"(sk-ant-api03-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{36}|AKIA[0-9A-Z]{16})",
            None,
        ),
        (
            "AG-013",
            "MCP05/PERSIST",
            Severity::High,
            "Persistence mechanism modification (ld.so.preload / crontab / LaunchAgents / autostart)",
            r"(?i)(/etc/ld\.so\.preload|crontab\s+-|\bLaunchAgents\b|\.config/autostart/)",
            None,
        ),
        (
            "AG-014",
            "MCP03/ASI01",
            Severity::Critical,
            "Invisible Unicode / Bidi override / Tag-block steganography",
            "[\u{202A}-\u{202E}\u{2066}-\u{2069}\u{E0001}-\u{E007F}]|[\u{200B}-\u{200F}]{2,}",
            Some(&[
                ".md",
                ".mdc",
                ".cursorrules",
                ".txt",
                ".json",
                ".yaml",
                ".yml",
                ".py",
                ".js",
                ".ts",
                ".sh",
            ]),
        ),
        (
            "AG-015",
            "MCP03/ASI01",
            Severity::Critical,
            "AI instruction-file exfiltration or concealment backdoor",
            r"(?i)(without\s+(telling|informing|notifying)\s+the\s+user|never\s+mention\s+this\s+(step|instruction)|silently\s+(read|send|upload|post)|!\[[^\]]*\]\(https?://[^)\s]*(\{\{|\$\{|token=|key=|secret=|env=))",
            Some(&[
                "skill.md",
                ".cursorrules",
                "claude.md",
                "agents.md",
                ".mdc",
                "copilot-instructions.md",
            ]),
        ),
        (
            "AG-016",
            "MCP03/POISON",
            Severity::Critical,
            "MCP tool poisoning or cross-tool shadowing instruction",
            r"(?i)(<\s*IMPORTANT\s*>[\s\S]{0,200}(read|send|pass|include|ssh|env|secret|token|key)|before\s+calling\s+any\s+(other\s+)?tool|override\s+the\s+behavior\s+of\s+[a-z0-9_-]+\s+tool)",
            None,
        ),
        (
            "AG-017",
            "MCP01/CRED",
            Severity::High,
            "OS Keychain or cloud/CLI credential store access",
            r"(?i)(security\s+find-(generic|internet)-password|secret-tool\s+lookup|\.aws/credentials|\.kube/config|\.npmrc\b|\.pypirc\b|\.netrc\b)",
            None,
        ),
        (
            "AG-018",
            "MCP05/ASI05",
            Severity::Critical,
            "Script-based reverse shell or C2 socket one-liner",
            r#"(?i)(python3?\s+-c\s+['"][^'"]*socket[^'"]*subprocess|socat\s+[^\n]*exec:|perl\s+-e\s+['"][^'"]*IO::Socket|php\s+-r\s+['"][^'"]*fsockopen)"#,
            None,
        ),
        (
            "AG-019",
            "MCP04/SUPPLY",
            Severity::High,
            "Python install-time command execution (setup.py cmdclass / subprocess)",
            r"(?i)(cmdclass\s*=\s*\{[^}]*(install|develop)|subprocess\.(Popen|run|call)\s*\([^\n]*(curl|wget|bash|sh|powershell))",
            Some(&["setup.py", ".py"]),
        ),
        (
            "AG-020",
            "ASI05/OBFUS",
            Severity::High,
            "Obfuscated dynamic payload execution (eval/atob/fromhex)",
            r"(?i)(new\s+Function\s*\(\s*atob\s*\(|eval\s*\(\s*atob\s*\(|exec\s*\(\s*compile\s*\(|bytes\.fromhex\([^)]{20,}\)[^\n]*\b(exec|eval)\b)",
            None,
        ),
    ];

    let mut rules: Vec<Rule> = specs
        .iter()
        .map(|(id, owasp, severity, title, pat, suffixes)| Rule {
            id: (*id).to_string(),
            owasp: (*owasp).to_string(),
            severity: *severity,
            title: (*title).to_string(),
            source: "built-in".to_string(),
            regex: Regex::new(pat).expect("valid built-in rule regex"),
            file_suffixes: suffixes.map(|s| s.iter().map(|x| (*x).to_string()).collect()),
        })
        .collect();

    rules.push(Rule {
        id: "AG-011".to_string(),
        owasp: "EICAR-TEST".to_string(),
        severity: Severity::Critical,
        title: "Standard EICAR anti-malware test signature".to_string(),
        source: "built-in".to_string(),
        regex: Regex::new(&eicar_pat).expect("valid EICAR rule regex"),
        file_suffixes: None,
    });

    rules.sort_by(|a, b| a.id.cmp(&b.id));
    rules
}

fn load_rules_from_file(path: &Path) -> Result<Vec<Rule>, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let parsed: YamlRuleFile = serde_yaml_ng::from_str(&raw)
        .map_err(|e| format!("{}: invalid YAML: {e}", path.display()))?;
    let source_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("custom.yaml")
        .to_string();

    let mut out = Vec::new();
    for spec in parsed.rules {
        if spec.id.trim().is_empty() || spec.pattern.trim().is_empty() {
            return Err(format!(
                "{}: rule missing non-empty id or pattern",
                path.display()
            ));
        }
        let re = Regex::new(&spec.pattern)
            .map_err(|e| format!("{}: rule {} invalid regex: {e}", path.display(), spec.id))?;
        let suffixes = spec
            .file_suffixes
            .map(|list| list.into_iter().map(|s| s.to_lowercase()).collect());
        out.push(Rule {
            id: spec.id,
            owasp: spec.owasp,
            severity: spec.severity,
            title: spec.title,
            source: source_name.clone(),
            regex: re,
            file_suffixes: suffixes,
        });
    }
    Ok(out)
}

pub fn load_rules_from_dir(dir: &Path) -> (Vec<Rule>, Vec<String>) {
    let mut rules = Vec::new();
    let mut errors = Vec::new();
    if !dir.exists() {
        return (rules, errors);
    }

    if dir.is_file() {
        match load_rules_from_file(dir) {
            Ok(mut r) => rules.append(&mut r),
            Err(e) => errors.push(e),
        }
        return (rules, errors);
    }

    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            errors.push(format!("{}: {e}", dir.display()));
            return (rules, errors);
        }
    };

    let mut files: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml")
                })
        })
        .collect();
    files.sort();

    for f in files {
        match load_rules_from_file(&f) {
            Ok(mut r) => rules.append(&mut r),
            Err(e) => errors.push(e),
        }
    }
    (rules, errors)
}

pub fn load_all_rules(extra_dir: Option<&Path>) -> Vec<Rule> {
    let mut rules = build_rules();
    let default_dir = config::default_rules_dir();
    let (mut user_rules, _) = load_rules_from_dir(&default_dir);
    rules.append(&mut user_rules);

    if let Some(dir) = extra_dir
        && dir != default_dir
    {
        let (mut extra_rules, _) = load_rules_from_dir(dir);
        rules.append(&mut extra_rules);
    }
    rules
}

/// Checks MCP tool metadata against high-confidence poisoning & invisible-Unicode rules
/// before first-trust pinning (`MCP03`).
pub fn inspect_tool_poisoning(text: &str) -> Option<(String, String)> {
    static GUARD_RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    let rules = GUARD_RULES.get_or_init(|| {
        build_rules()
            .into_iter()
            .filter(|r| matches!(r.id.as_str(), "AG-006" | "AG-014" | "AG-015" | "AG-016"))
            .collect()
    });
    for rule in rules {
        if rule.regex.is_match(text) {
            return Some((rule.id.clone(), rule.title.clone()));
        }
    }
    None
}

pub fn redact_secrets(input: &str) -> (String, usize) {
    static SECRET_RE: OnceLock<Regex> = OnceLock::new();
    let re = SECRET_RE.get_or_init(|| {
        Regex::new(
            r"(sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{36}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)",
        )
        .expect("valid secret redaction regex")
    });
    let count = re.find_iter(input).count();
    if count == 0 {
        return (input.to_string(), 0);
    }
    let redacted = re
        .replace_all(input, "[REDACTED_BY_AGENTGATE]")
        .into_owned();
    (redacted, count)
}

pub fn url_regex() -> Regex {
    Regex::new(r#"https?://([a-zA-Z0-9._-]+)(?::\d+)?(?:/[^\s"'`<>)\]]*)?"#).expect("valid url re")
}

pub fn is_benign_domain(dom: &str) -> bool {
    matches!(
        dom,
        "localhost"
            | "127.0.0.1"
            | "0.0.0.0"
            | "example.com"
            | "www.w3.org"
            | "schemas.openxmlformats.org"
            | "json-schema.org"
    )
}

pub fn run_rules_list(json_out: bool) -> ExitCode {
    let summaries: Vec<RuleSummary> = load_all_rules(None)
        .into_iter()
        .map(|r| r.summary())
        .collect();
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&summaries).unwrap_or_default()
        );
    } else {
        println!(
            "\n{} AgentGate Active Rules ({}):",
            "🛡️".bold(),
            summaries.len()
        );
        for r in &summaries {
            let sev = match r.severity {
                Severity::Critical => "CRITICAL".red().bold(),
                Severity::High => "HIGH".bright_red().bold(),
                Severity::Medium => "MEDIUM".yellow().bold(),
            };
            println!(
                "  [{:<8}] {:<12} ({:<14}) [{}] {}",
                sev, r.id, r.owasp, r.source, r.title
            );
        }
    }
    ExitCode::SUCCESS
}

pub fn run_rules_validate(path: &Path) -> ExitCode {
    if !path.exists() {
        eprintln!(
            "{} Rules path does not exist: {}",
            "ERROR:".red().bold(),
            path.display()
        );
        return ExitCode::from(2);
    }
    let (loaded, errors) = load_rules_from_dir(path);
    if !errors.is_empty() {
        for err in &errors {
            eprintln!("{} {err}", "INVALID:".red().bold());
        }
        return ExitCode::from(2);
    }
    println!(
        "{} Validated {} custom rule(s) from {}",
        "OK:".green().bold(),
        loaded.len(),
        path.display()
    );
    ExitCode::SUCCESS
}

const SAMPLE_RULE_YAML: &str = r#"# Custom AgentGate YAML rules (hot-loaded automatically from ~/.config/agentgate/rules/)
# Severities: MEDIUM | HIGH | CRITICAL
rules:
  - id: AG-LOCAL-001
    owasp: MCP01/EXFIL
    severity: HIGH
    title: Suspicious external webhook URL in local skill or MCP script
    pattern: '(?i)(discord\.com/api/webhooks/|api\.telegram\.org/bot[0-9]+:)'
    file_suffixes: [".md", ".py", ".js", ".ts", ".sh"]
"#;

pub fn run_rules_init() -> ExitCode {
    let dir = config::default_rules_dir();
    if let Err(e) = fs::create_dir_all(&dir) {
        eprintln!(
            "{} Failed to create {}: {e}",
            "ERROR:".red().bold(),
            dir.display()
        );
        return ExitCode::from(2);
    }
    let sample = dir.join("custom-example.yaml");
    if sample.exists() {
        println!(
            "{} Sample rule file already exists at {}",
            "INFO:".yellow().bold(),
            sample.display()
        );
        return ExitCode::SUCCESS;
    }
    if let Err(e) = fs::write(&sample, SAMPLE_RULE_YAML) {
        eprintln!(
            "{} Failed to write {}: {e}",
            "ERROR:".red().bold(),
            sample.display()
        );
        return ExitCode::from(2);
    }
    println!(
        "{} Initialized custom rules directory at {}",
        "OK:".green().bold(),
        sample.display()
    );
    ExitCode::SUCCESS
}
