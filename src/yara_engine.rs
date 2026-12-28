use crate::config;
use crate::rules::Severity;
use colored::Colorize;
use serde::Serialize;
use std::fs;
use std::path::Path;
use std::process::ExitCode;
use yara_x::{Compiler, MetaValue, Rules, Scanner};

pub const BUILTIN_YARA_SRC: &str = include_str!("../rules/yara/builtin_ai_threats.yar");

#[derive(Debug, Clone, Serialize)]
pub struct YaraRuleSummary {
    pub name: String,
    pub severity: Severity,
    pub owasp: String,
    pub source: String,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct YaraMatch {
    pub rule_name: String,
    pub severity: Severity,
    pub owasp: String,
    pub description: String,
}

pub struct YaraEngine {
    rules: Rules,
    pub summaries: Vec<YaraRuleSummary>,
}

fn meta_str(v: &MetaValue<'_>) -> Option<String> {
    match v {
        MetaValue::String(s) => Some((*s).to_string()),
        _ => None,
    }
}

fn parse_severity(s: Option<&str>) -> Severity {
    match s.unwrap_or("HIGH").to_uppercase().as_str() {
        "CRITICAL" => Severity::Critical,
        "MEDIUM" => Severity::Medium,
        _ => Severity::High,
    }
}

fn collect_yar_files(dir: &Path) -> Vec<std::path::PathBuf> {
    if !dir.exists() {
        return vec![];
    }
    if dir.is_file() {
        return vec![dir.to_path_buf()];
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return vec![];
    };
    let mut files: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara")
                })
        })
        .collect();
    files.sort();
    files
}

impl YaraEngine {
    pub fn load(extra_dir: Option<&Path>) -> Result<Self, String> {
        let mut compiler = Compiler::new();
        let mut sources: Vec<(String, String)> =
            vec![("built-in".to_string(), BUILTIN_YARA_SRC.to_string())];

        let default_dir = config::config_dir().join("yara");
        for f in collect_yar_files(&default_dir) {
            let name = f
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("custom.yar")
                .to_string();
            if let Ok(txt) = fs::read_to_string(&f) {
                sources.push((name, txt));
            }
        }
        if let Some(dir) = extra_dir
            && dir != default_dir
        {
            for f in collect_yar_files(dir) {
                let name = f
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("extra.yar")
                    .to_string();
                let txt = fs::read_to_string(&f)
                    .map_err(|e| format!("read YARA file {}: {e}", f.display()))?;
                sources.push((name, txt));
            }
        }

        let mut source_map = std::collections::BTreeMap::new();
        for (src_name, src_body) in &sources {
            compiler
                .add_source(src_body.as_str())
                .map_err(|e| format!("YARA compile error in {src_name}: {e}"))?;
            // Quick header extraction for source attribution
            for line in src_body.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("rule ")
                    && let Some(id) = rest
                        .split(|c: char| c.is_whitespace() || c == '{' || c == ':')
                        .next()
                    && !id.is_empty()
                {
                    source_map.insert(id.to_string(), src_name.clone());
                }
            }
        }

        let rules = compiler.build();
        let mut summaries = Vec::new();
        for r in rules.iter() {
            let mut sev = None;
            let mut owasp = None;
            let mut desc = None;
            for (k, v) in r.metadata() {
                match k {
                    "severity" => sev = meta_str(&v),
                    "owasp" => owasp = meta_str(&v),
                    "description" => desc = meta_str(&v),
                    _ => {}
                }
            }
            let name = r.identifier().to_string();
            summaries.push(YaraRuleSummary {
                source: source_map
                    .get(&name)
                    .cloned()
                    .unwrap_or_else(|| "built-in".to_string()),
                name,
                severity: parse_severity(sev.as_deref()),
                owasp: owasp.unwrap_or_else(|| "YARA".to_string()),
                description: desc.unwrap_or_else(|| "Custom YARA rule match".to_string()),
            });
        }

        Ok(Self { rules, summaries })
    }

    pub fn scan_bytes(&self, data: &[u8]) -> Vec<YaraMatch> {
        let mut scanner = Scanner::new(&self.rules);
        let Ok(results) = scanner.scan(data) else {
            return vec![];
        };
        let mut matches = Vec::new();
        for r in results.matching_rules() {
            let mut sev = None;
            let mut owasp = None;
            let mut desc = None;
            for (k, v) in r.metadata() {
                match k {
                    "severity" => sev = meta_str(&v),
                    "owasp" => owasp = meta_str(&v),
                    "description" => desc = meta_str(&v),
                    _ => {}
                }
            }
            matches.push(YaraMatch {
                rule_name: r.identifier().to_string(),
                severity: parse_severity(sev.as_deref()),
                owasp: owasp.unwrap_or_else(|| "YARA".to_string()),
                description: desc.unwrap_or_else(|| "YARA signature match".to_string()),
            });
        }
        matches
    }

    pub fn rule_count(&self) -> usize {
        self.summaries.len()
    }
}

pub fn validate_yara_path(path: &Path) -> Result<usize, String> {
    if !path.exists() {
        return Err(format!("YARA path does not exist: {}", path.display()));
    }
    let files = collect_yar_files(path);
    if files.is_empty() {
        return Err(format!("No .yar/.yara files found in {}", path.display()));
    }
    let mut compiler = Compiler::new();
    for f in &files {
        let src = fs::read_to_string(f).map_err(|e| format!("read {}: {e}", f.display()))?;
        compiler
            .add_source(src.as_str())
            .map_err(|e| format!("compile {}: {e}", f.display()))?;
    }
    let rules = compiler.build();
    Ok(rules.iter().count())
}

pub fn run_yara_list(json_out: bool) -> ExitCode {
    let engine = match YaraEngine::load(None) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("{} {e}", "ERROR:".red().bold());
            return ExitCode::from(2);
        }
    };
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&engine.summaries).unwrap_or_default()
        );
    } else {
        println!(
            "\n{} AgentGate YARA-X Rules ({}):",
            "🛡️".bold(),
            engine.summaries.len()
        );
        for r in &engine.summaries {
            let sev = match r.severity {
                Severity::Critical => "CRITICAL".red().bold(),
                Severity::High => "HIGH".bright_red().bold(),
                Severity::Medium => "MEDIUM".yellow().bold(),
            };
            println!(
                "  [{:<8}] {:<36} ({:<14}) [{}] {}",
                sev, r.name, r.owasp, r.source, r.description
            );
        }
    }
    ExitCode::SUCCESS
}

pub fn run_yara_validate(path: &Path) -> ExitCode {
    match validate_yara_path(path) {
        Ok(n) => {
            println!(
                "{} Validated {n} YARA-X rule(s) in {}",
                "OK:".green().bold(),
                path.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{} {e}", "INVALID:".red().bold());
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn yara_detects_eicar_and_mock_elf_stealer_and_passes_clean() {
        let engine = YaraEngine::load(None).expect("compile built-in YARA rules");
        assert!(
            engine.rule_count() >= 20,
            "expected >= 20 built-in rules, got {}",
            engine.rule_count()
        );

        let eicar = [
            "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
            "EICAR-STANDARD-",
            "ANTIVIRUS-TEST-FILE",
            "!$H+H*",
        ]
        .concat();
        let m1 = engine.scan_bytes(eicar.as_bytes());
        assert!(m1.iter().any(|m| m.rule_name == "AG_YARA_EICAR_Test"));

        // Synthetic ELF header + IOC strings (NOT executable, pure byte buffer)
        let mut fake_elf = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec();
        fake_elf.extend_from_slice(b"stratum+tcp://pool.invalid beretta_stealer xmrig");
        let m2 = engine.scan_bytes(&fake_elf);
        assert!(
            m2.iter()
                .any(|m| m.rule_name == "AG_YARA_ELF_Cred_Stealer_Indicators")
        );
        assert!(m2.iter().any(|m| m.rule_name == "AG_YARA_ELF_Crypto_Miner"));

        // Synthetic PE infostealer buffer (non-executable bytes)
        let mut fake_pe = b"MZ\x90\x00\x03\x00\x00\x00".to_vec();
        fake_pe.extend_from_slice(b"CryptUnprotectData Login Data MetaMask");
        let m3 = engine.scan_bytes(&fake_pe);
        assert!(
            m3.iter()
                .any(|m| m.rule_name == "AG_YARA_PE_Infostealer_Browser_Wallet")
        );

        // Clean ELF bytes pass with 0 hits
        let clean_elf = b"\x7fELF\x02\x01\x01\x00hello world clean binary";
        assert!(engine.scan_bytes(clean_elf).is_empty());

        // Real system /bin/ls must have 0 false positives
        if let Ok(ls_bytes) = fs::read("/bin/ls") {
            let ls_hits = engine.scan_bytes(&ls_bytes);
            assert!(ls_hits.is_empty(), "false positive on /bin/ls: {ls_hits:?}");
        }

        // Clean text passes with 0 hits
        assert!(
            engine
                .scan_bytes(b"Just a normal README document.")
                .is_empty()
        );
    }

    #[test]
    fn yara_hot_loads_custom_rule_dir() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("custom.yar"),
            r#"
rule Custom_Sim_Marker {
  meta:
    description = "Benign custom test rule"
    severity = "HIGH"
    owasp = "TEST"
  strings:
    $s = "AGENTGATE_CUSTOM_YARA_HIT_MARKER"
  condition:
    $s
}
"#,
        )
        .unwrap();
        let engine = YaraEngine::load(Some(dir.path())).unwrap();
        let hits = engine.scan_bytes(b"payload AGENTGATE_CUSTOM_YARA_HIT_MARKER end");
        assert!(hits.iter().any(|m| m.rule_name == "Custom_Sim_Marker"));
    }
}
