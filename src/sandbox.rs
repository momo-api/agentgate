use colored::Colorize;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

#[cfg(target_os = "linux")]
const SENSITIVE_ENV_PATTERNS: &[&str] = &[
    "KEY",
    "TOKEN",
    "SECRET",
    "PASS",
    "AUTH",
    "COOKIE",
    "CREDENTIAL",
    "AWS_",
    "OPENAI_",
    "ANTHROPIC_",
    "GEMINI_",
    "GITHUB_",
    "GH_",
    "SSH_",
    "API_",
];

/// Builds a restrictive macOS Seatbelt (SBPL) profile for `sandbox-exec`.
/// Compiled and unit-tested on all platforms.
#[allow(dead_code)]
pub fn build_macos_seatbelt_profile(
    home: &Path,
    workdir: &Path,
    read_only: bool,
    net_none: bool,
) -> String {
    let esc = |p: &Path| {
        p.display()
            .to_string()
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
    };
    let wd = esc(workdir);
    let mut profile = String::new();
    profile.push_str("(version 1)\n");
    profile.push_str("(deny default)\n");
    profile.push_str("(allow process-exec process-fork signal sysctl-read mach-lookup)\n");
    profile.push_str("(allow file-read* (literal \"/\"))\n");
    for sys_dir in [
        "/usr",
        "/bin",
        "/sbin",
        "/System",
        "/Library/Frameworks",
        "/opt/homebrew",
        "/dev",
        "/private/tmp",
        "/private/var/folders",
        "/private/etc/ssl",
    ] {
        profile.push_str(&format!("(allow file-read* (subpath \"{sys_dir}\"))\n"));
    }
    if !net_none {
        profile.push_str("(allow file-read* (literal \"/private/etc/resolv.conf\"))\n");
        profile.push_str("(allow network*)\n");
    }
    profile.push_str("(allow file-write* (subpath \"/private/tmp\") (subpath \"/private/var/folders\") (literal \"/dev/null\"))\n");

    // Explicitly block sensitive developer credential paths
    for rel in [
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".config",
        ".gemini",
        ".claude",
        ".cursor",
        ".codex",
        "Library/Keychains",
    ] {
        let blocked = esc(&home.join(rel));
        profile.push_str(&format!(
            "(deny file-read* file-write* (subpath \"{blocked}\"))\n"
        ));
    }

    // Scoped workspace access
    profile.push_str(&format!("(allow file-read* (subpath \"{wd}\"))\n"));
    if !read_only {
        profile.push_str(&format!("(allow file-write* (subpath \"{wd}\"))\n"));
    }
    profile
}

#[cfg(target_os = "linux")]
pub fn run_sandboxed(
    workdir: Option<PathBuf>,
    read_only: bool,
    net_none: bool,
    cmd: &[String],
) -> ExitCode {
    if cmd.is_empty() {
        eprintln!("{} No command provided after --", "ERROR:".red().bold());
        return ExitCode::from(2);
    }

    let wd =
        workdir.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let wd = wd.canonicalize().unwrap_or(wd);

    let mut bwrap = Command::new("bwrap");
    bwrap.args([
        "--die-with-parent",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--clearenv",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/home/sandbox",
        "--setenv",
        "HOME",
        "/home/sandbox",
        "--setenv",
        "USER",
        "sandbox",
        "--setenv",
        "PATH",
        "/usr/local/bin:/usr/bin:/bin",
        "--setenv",
        "LANG",
        "C.UTF-8",
    ]);

    if net_none {
        bwrap.arg("--unshare-net");
    }

    // Mount standard OS runtime directories read-only
    for sys_dir in [
        "/usr",
        "/bin",
        "/lib",
        "/lib64",
        "/etc/ssl",
        "/etc/ca-certificates",
    ] {
        if Path::new(sys_dir).exists() {
            bwrap.args(["--ro-bind", sys_dir, sys_dir]);
        }
    }
    if !net_none && Path::new("/etc/resolv.conf").exists() {
        bwrap.args(["--ro-bind", "/etc/resolv.conf", "/etc/resolv.conf"]);
    }

    // Bind only the chosen workspace
    let bind_flag = if read_only { "--ro-bind" } else { "--bind" };
    bwrap.args([bind_flag, &wd.display().to_string(), "/workspace"]);
    bwrap.args(["--chdir", "/workspace"]);

    // Pass through only non-sensitive TERM if present
    if let Ok(term) = std::env::var("TERM") {
        let up = term.to_uppercase();
        if !SENSITIVE_ENV_PATTERNS.iter().any(|p| up.contains(p)) {
            bwrap.args(["--setenv", "TERM", &term]);
        }
    }

    bwrap.arg("--");
    bwrap.args(cmd);

    match bwrap.status() {
        Ok(st) => ExitCode::from(st.code().unwrap_or(1) as u8),
        Err(e) => {
            eprintln!(
                "{} Failed to launch bubblewrap (bwrap): {} (install via `sudo apt install bubblewrap`)",
                "ERROR:".red().bold(),
                e
            );
            ExitCode::from(2)
        }
    }
}

#[cfg(target_os = "macos")]
pub fn run_sandboxed(
    workdir: Option<PathBuf>,
    read_only: bool,
    net_none: bool,
    cmd: &[String],
) -> ExitCode {
    if cmd.is_empty() {
        eprintln!("{} No command provided after --", "ERROR:".red().bold());
        return ExitCode::from(2);
    }

    let wd =
        workdir.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let wd = wd.canonicalize().unwrap_or(wd);
    let home = crate::config::home_dir();
    let profile = build_macos_seatbelt_profile(&home, &wd, read_only, net_none);

    let mut sb = Command::new("/usr/bin/sandbox-exec");
    sb.arg("-p")
        .arg(&profile)
        .current_dir(&wd)
        .env_clear()
        .env("HOME", "/private/tmp")
        .env("USER", "sandbox")
        .env("PATH", "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
        .env("LANG", "C.UTF-8")
        .args(cmd);

    match sb.status() {
        Ok(st) => ExitCode::from(st.code().unwrap_or(1) as u8),
        Err(e) => {
            eprintln!(
                "{} Failed to launch macOS sandbox-exec: {e}",
                "ERROR:".red().bold()
            );
            ExitCode::from(2)
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn run_sandboxed(
    _workdir: Option<PathBuf>,
    _read_only: bool,
    _net_none: bool,
    _cmd: &[String],
) -> ExitCode {
    let _ = Command::new;
    eprintln!(
        "{} Sandboxing is currently supported on Linux (bubblewrap) and macOS (sandbox-exec).",
        "ERROR:".red().bold()
    );
    ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seatbelt_profile_respects_ro_and_net_none() {
        let home = Path::new("/Users/dev");
        let wd = Path::new("/Users/dev/project");

        let p_strict = build_macos_seatbelt_profile(home, wd, true, true);
        assert!(p_strict.contains("(deny default)"));
        assert!(!p_strict.contains("(allow network*)"));
        assert!(p_strict.contains("(deny file-read* file-write* (subpath \"/Users/dev/.ssh\"))"));
        assert!(p_strict.contains("(allow file-read* (subpath \"/Users/dev/project\"))"));
        assert!(!p_strict.contains("(allow file-write* (subpath \"/Users/dev/project\"))"));

        let p_rw_net = build_macos_seatbelt_profile(home, wd, false, false);
        assert!(p_rw_net.contains("(allow network*)"));
        assert!(p_rw_net.contains("(allow file-write* (subpath \"/Users/dev/project\"))"));
    }
}
