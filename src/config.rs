use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_AI_URL: &str = "http://127.0.0.1:11434/v1/chat/completions";
pub const DEFAULT_AI_MODEL: &str = "llama3.2";
pub const DEFAULT_AI_KEY: &str = "ollama";

#[derive(Debug, Clone)]
pub struct AiScanConfig {
    pub url: String,
    pub model: String,
    pub api_key: String,
    pub provider: String, // "openai" | "typesafe"
    pub escalate_model: Option<String>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct AgentGateConfig {
    pub ai_url: Option<String>,
    pub ai_model: Option<String>,
    pub ai_key: Option<String>,
    #[serde(default)]
    pub ai_provider: Option<String>,
    #[serde(default)]
    pub ai_escalate_model: Option<String>,
    pub rules_dir: Option<PathBuf>,
    pub audit_log: Option<PathBuf>,
    pub ui_port: Option<u16>,
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/root"))
}

pub fn config_dir() -> PathBuf {
    home_dir().join(".config/agentgate")
}

pub fn config_file() -> PathBuf {
    config_dir().join("config.json")
}

pub fn default_audit_log() -> PathBuf {
    load_config()
        .audit_log
        .unwrap_or_else(|| config_dir().join("audit.jsonl"))
}

pub fn default_rules_dir() -> PathBuf {
    load_config()
        .rules_dir
        .unwrap_or_else(|| config_dir().join("rules"))
}

pub fn default_pins_dir(home: &Path) -> PathBuf {
    home.join(".config/agentgate/pins")
}

pub fn default_backups_dir(home: &Path) -> PathBuf {
    home.join(".config/agentgate/backups")
}

pub fn load_config_from(path: &Path) -> AgentGateConfig {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(_) => return AgentGateConfig::default(),
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn load_config() -> AgentGateConfig {
    load_config_from(&config_file())
}

pub fn resolve_ai_config_with(
    cli_url: Option<String>,
    cli_model: Option<String>,
    cli_key: Option<String>,
    env_url: Option<String>,
    env_model: Option<String>,
    env_key: Option<String>,
    file_cfg: &AgentGateConfig,
) -> AiScanConfig {
    let url = cli_url
        .or(env_url)
        .or_else(|| file_cfg.ai_url.clone())
        .unwrap_or_else(|| DEFAULT_AI_URL.to_string());
    let model = cli_model
        .or(env_model)
        .or_else(|| file_cfg.ai_model.clone())
        .unwrap_or_else(|| DEFAULT_AI_MODEL.to_string());
    let provider = std::env::var("AGENTGATE_AI_PROVIDER")
        .ok()
        .or_else(|| file_cfg.ai_provider.clone())
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if url.contains("typesafe.ai") {
                "typesafe".to_string()
            } else {
                "openai".to_string()
            }
        });
    let ts_key = if provider == "typesafe" {
        std::env::var("TYPESAFE_API_KEY").ok()
    } else {
        None
    };
    let api_key = cli_key
        .or(env_key)
        .or_else(|| file_cfg.ai_key.clone())
        .or(ts_key)
        .unwrap_or_else(|| DEFAULT_AI_KEY.to_string());
    let escalate_model = std::env::var("AGENTGATE_AI_ESCALATE_MODEL")
        .ok()
        .or_else(|| file_cfg.ai_escalate_model.clone())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    AiScanConfig {
        url,
        model,
        api_key,
        provider,
        escalate_model,
    }
}

pub fn resolve_ai_config(
    cli_url: Option<String>,
    cli_model: Option<String>,
    cli_key: Option<String>,
) -> AiScanConfig {
    let file_cfg = load_config();
    let env_url = std::env::var("AGENTGATE_AI_URL").ok();
    let env_model = std::env::var("AGENTGATE_AI_MODEL").ok();
    let env_key = std::env::var("AGENTGATE_AI_KEY")
        .ok()
        .or_else(|| std::env::var("OPENAI_API_KEY").ok());
    resolve_ai_config_with(
        cli_url, cli_model, cli_key, env_url, env_model, env_key, &file_cfg,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn ai_config_precedence_cli_env_file_default() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("config.json");
        fs::write(
            &cfg_path,
            r#"{"ai_url":"http://file.local/v1","ai_model":"file-model","ai_key":"file-key"}"#,
        )
        .unwrap();
        let loaded = load_config_from(&cfg_path);

        // File fallback
        let c1 = resolve_ai_config_with(None, None, None, None, None, None, &loaded);
        assert_eq!(c1.url, "http://file.local/v1");
        assert_eq!(c1.model, "file-model");
        assert_eq!(c1.api_key, "file-key");

        // Env overrides file
        let c2 = resolve_ai_config_with(
            None,
            None,
            None,
            Some("http://env.local/v1".into()),
            None,
            Some("env-key".into()),
            &loaded,
        );
        assert_eq!(c2.url, "http://env.local/v1");
        assert_eq!(c2.model, "file-model");
        assert_eq!(c2.api_key, "env-key");

        // CLI overrides env and file
        let c3 = resolve_ai_config_with(
            Some("http://cli.local/v1".into()),
            Some("cli-model".into()),
            Some("cli-key".into()),
            Some("http://env.local/v1".into()),
            Some("env-model".into()),
            Some("env-key".into()),
            &loaded,
        );
        assert_eq!(c3.url, "http://cli.local/v1");
        assert_eq!(c3.model, "cli-model");
        assert_eq!(c3.api_key, "cli-key");

        // Neutral defaults when nothing set
        let empty = AgentGateConfig::default();
        let c4 = resolve_ai_config_with(None, None, None, None, None, None, &empty);
        assert_eq!(c4.url, DEFAULT_AI_URL);
        assert_eq!(c4.model, DEFAULT_AI_MODEL);
        assert_eq!(c4.api_key, DEFAULT_AI_KEY);
    }
}
