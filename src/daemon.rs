use colored::Colorize;
use std::path::Path;
use std::process::ExitCode;

#[allow(dead_code)]
pub fn render_systemd_ui_service(exe: &Path, port: u16) -> String {
    format!(
        "[Unit]\n\
Description=AgentGate Local Security Cockpit UI\n\
After=network.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={exe} ui --port {port}\n\
Restart=on-failure\n\
RestartSec=3\n\
\n\
[Install]\n\
WantedBy=default.target\n",
        exe = exe.display(),
        port = port
    )
}

#[allow(dead_code)]
pub fn render_systemd_audit_service(exe: &Path) -> String {
    format!(
        "[Unit]\n\
Description=AgentGate Periodic Host Sentinel Audit\n\
\n\
[Service]\n\
Type=oneshot\n\
ExecStart={exe} audit --notify\n\
SuccessExitStatus=0 1 2\n",
        exe = exe.display()
    )
}

#[allow(dead_code)]
pub fn render_systemd_audit_timer(interval_min: u32) -> String {
    let mins = interval_min.max(1);
    format!(
        "[Unit]\n\
Description=Run AgentGate Host Sentinel every {mins} minutes\n\
\n\
[Timer]\n\
OnBootSec=2min\n\
OnUnitActiveSec={mins}min\n\
Persistent=true\n\
\n\
[Install]\n\
WantedBy=timers.target\n"
    )
}

#[allow(dead_code)]
pub fn render_systemd_feeds_service(exe: &Path) -> String {
    format!(
        "[Unit]\n\
Description=AgentGate Daily Silent Threat-Intel Feed Sync\n\
After=network-online.target\n\
\n\
[Service]\n\
Type=oneshot\n\
ExecStart={exe} feed update\n\
SuccessExitStatus=0 2\n",
        exe = exe.display()
    )
}

#[allow(dead_code)]
pub fn render_systemd_feeds_timer() -> String {
    "[Unit]\n\
Description=Sync AgentGate Threat-Intel Feeds daily (silent)\n\
\n\
[Timer]\n\
OnCalendar=daily\n\
RandomizedDelaySec=15min\n\
Persistent=true\n\
\n\
[Install]\n\
WantedBy=timers.target\n"
        .to_string()
}

#[allow(dead_code)]
pub fn render_systemd_guard_service(exe: &Path) -> String {
    format!(
        "[Unit]\n\
Description=AgentGate Real-Time File Guard (inotify + YARA-X + Quarantine)\n\
After=default.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={exe} guard --mode user\n\
Restart=on-failure\n\
RestartSec=3\n\
\n\
[Install]\n\
WantedBy=default.target\n",
        exe = exe.display()
    )
}

#[allow(dead_code)]
pub fn render_systemd_tray_service(tray_bin: &Path) -> String {
    format!(
        "[Unit]\n\
Description=AgentGate Desktop Tray & Interactive Threat Popup\n\
After=graphical-session.target agentgate-ui.service\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={tray}\n\
Restart=on-failure\n\
RestartSec=5\n\
\n\
[Install]\n\
WantedBy=graphical-session.target\n",
        tray = tray_bin.display()
    )
}

#[allow(dead_code)]
pub fn render_launchd_ui_plist(exe: &Path, port: u16) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>io.agentgate.ui</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>ui</string>
    <string>--port</string>
    <string>{port}</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
"#,
        exe = exe.display(),
        port = port
    )
}

#[allow(dead_code)]
pub fn render_launchd_audit_plist(exe: &Path, interval_min: u32) -> String {
    let secs = u64::from(interval_min.max(1)) * 60;
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>io.agentgate.audit</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>audit</string>
    <string>--notify</string>
  </array>
  <key>StartInterval</key><integer>{secs}</integer>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
"#,
        exe = exe.display(),
        secs = secs
    )
}

#[allow(dead_code)]
pub fn render_launchd_feeds_plist(exe: &Path) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>io.agentgate.feeds</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>feed</string>
    <string>update</string>
  </array>
  <key>StartInterval</key><integer>86400</integer>
  <key>RunAtLoad</key><false/>
</dict>
</plist>
"#,
        exe = exe.display()
    )
}

#[cfg(target_os = "linux")]
pub fn install_daemon(port: u16, interval_min: u32) -> ExitCode {
    use std::fs;
    use std::process::Command;

    let home = crate::config::home_dir();
    let unit_dir = home.join(".config/systemd/user");
    if let Err(e) = fs::create_dir_all(&unit_dir) {
        eprintln!(
            "{} Failed to create {}: {e}",
            "ERROR:".red().bold(),
            unit_dir.display()
        );
        return ExitCode::from(2);
    }
    let exe = std::env::current_exe().unwrap_or_else(|_| home.join(".local/bin/agentgate"));
    let tray_bin = home.join(".local/bin/agentgate-tray");

    let mut units = vec![
        (
            "agentgate-ui.service",
            render_systemd_ui_service(&exe, port),
        ),
        (
            "agentgate-audit.service",
            render_systemd_audit_service(&exe),
        ),
        (
            "agentgate-audit.timer",
            render_systemd_audit_timer(interval_min),
        ),
        (
            "agentgate-feeds.service",
            render_systemd_feeds_service(&exe),
        ),
        ("agentgate-feeds.timer", render_systemd_feeds_timer()),
        (
            "agentgate-guard.service",
            render_systemd_guard_service(&exe),
        ),
    ];
    let mut enable_list = vec![
        "agentgate-ui.service",
        "agentgate-audit.timer",
        "agentgate-feeds.timer",
        "agentgate-guard.service",
    ];
    if tray_bin.exists() {
        units.push((
            "agentgate-tray.service",
            render_systemd_tray_service(&tray_bin),
        ));
        enable_list.push("agentgate-tray.service");
    }

    for (name, body) in units {
        let path = unit_dir.join(name);
        if let Err(e) = fs::write(&path, body) {
            eprintln!(
                "{} Failed to write {}: {e}",
                "ERROR:".red().bold(),
                path.display()
            );
            return ExitCode::from(2);
        }
    }

    let ok_reload = Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .status()
        .is_ok_and(|s| s.success());
    let mut enable_args = vec!["--user", "enable", "--now"];
    enable_args.extend(&enable_list);
    let ok_enable = Command::new("systemctl")
        .args(&enable_args)
        .status()
        .is_ok_and(|s| s.success());
    // Restart long-running units so upgraded binary takes effect immediately
    let _ = Command::new("systemctl")
        .args([
            "--user",
            "restart",
            "agentgate-ui.service",
            "agentgate-guard.service",
        ])
        .status();
    if tray_bin.exists() {
        let _ = Command::new("systemctl")
            .args(["--user", "restart", "agentgate-tray.service"])
            .status();
    }

    if ok_reload && ok_enable {
        println!(
            "{} Installed & started systemd --user units (Cockpit :{}, Guard, Sentinel {}m, Daily Feeds Sync{}).",
            "OK:".green().bold(),
            port,
            interval_min,
            if tray_bin.exists() {
                ", Tray Popup"
            } else {
                ""
            }
        );
        ExitCode::SUCCESS
    } else {
        eprintln!(
            "{} Unit files written, but systemctl --user enable failed.",
            "ERROR:".red().bold()
        );
        ExitCode::from(2)
    }
}

#[cfg(target_os = "linux")]
pub fn uninstall_daemon() -> ExitCode {
    use std::fs;
    use std::process::Command;

    let _ = Command::new("systemctl")
        .args([
            "--user",
            "disable",
            "--now",
            "agentgate-ui.service",
            "agentgate-audit.timer",
            "agentgate-feeds.timer",
            "agentgate-guard.service",
            "agentgate-tray.service",
        ])
        .status();
    let unit_dir = crate::config::home_dir().join(".config/systemd/user");
    for name in [
        "agentgate-ui.service",
        "agentgate-audit.service",
        "agentgate-audit.timer",
        "agentgate-feeds.service",
        "agentgate-feeds.timer",
        "agentgate-guard.service",
        "agentgate-tray.service",
    ] {
        let _ = fs::remove_file(unit_dir.join(name));
    }
    let _ = Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .status();
    println!(
        "{} Removed AgentGate systemd --user units.",
        "OK:".green().bold()
    );
    ExitCode::SUCCESS
}

#[cfg(target_os = "linux")]
pub fn status_daemon() -> ExitCode {
    use std::process::Command;

    for unit in [
        "agentgate-ui.service",
        "agentgate-guard.service",
        "agentgate-tray.service",
        "agentgate-audit.timer",
        "agentgate-feeds.timer",
        "agentgate-audit.service",
    ] {
        let out = Command::new("systemctl")
            .args(["--user", "is-active", unit])
            .output();
        let state = out
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "inactive".to_string());
        let badge = if state == "active" {
            state.green().bold()
        } else {
            state.yellow().bold()
        };
        println!("  {:<26} {}", unit, badge);
    }
    ExitCode::SUCCESS
}

#[cfg(target_os = "macos")]
pub fn install_daemon(port: u16, interval_min: u32) -> ExitCode {
    use std::fs;
    use std::process::Command;

    let home = crate::config::home_dir();
    let dir = home.join("Library/LaunchAgents");
    if let Err(e) = fs::create_dir_all(&dir) {
        eprintln!(
            "{} Failed to create {}: {e}",
            "ERROR:".red().bold(),
            dir.display()
        );
        return ExitCode::from(2);
    }
    let exe = std::env::current_exe()
        .unwrap_or_else(|_| Path::new("/usr/local/bin/agentgate").to_path_buf());
    let ui_plist = dir.join("io.agentgate.ui.plist");
    let audit_plist = dir.join("io.agentgate.audit.plist");
    let feeds_plist = dir.join("io.agentgate.feeds.plist");
    if let Err(e) = fs::write(&ui_plist, render_launchd_ui_plist(&exe, port)) {
        eprintln!(
            "{} Failed to write {}: {e}",
            "ERROR:".red().bold(),
            ui_plist.display()
        );
        return ExitCode::from(2);
    }
    if let Err(e) = fs::write(&audit_plist, render_launchd_audit_plist(&exe, interval_min)) {
        eprintln!(
            "{} Failed to write {}: {e}",
            "ERROR:".red().bold(),
            audit_plist.display()
        );
        return ExitCode::from(2);
    }
    if let Err(e) = fs::write(&feeds_plist, render_launchd_feeds_plist(&exe)) {
        eprintln!(
            "{} Failed to write {}: {e}",
            "ERROR:".red().bold(),
            feeds_plist.display()
        );
        return ExitCode::from(2);
    }
    for p in [&ui_plist, &audit_plist, &feeds_plist] {
        let _ = Command::new("launchctl").args(["unload"]).arg(p).status();
        let _ = Command::new("launchctl")
            .args(["load", "-w"])
            .arg(p)
            .status();
    }
    println!(
        "{} Installed & loaded launchd agents (Cockpit on http://127.0.0.1:{port}, Host Sentinel every {interval_min}m, Daily Feeds Sync).",
        "OK:".green().bold()
    );
    ExitCode::SUCCESS
}

#[cfg(target_os = "macos")]
pub fn uninstall_daemon() -> ExitCode {
    use std::fs;
    use std::process::Command;

    let dir = crate::config::home_dir().join("Library/LaunchAgents");
    for name in [
        "io.agentgate.ui.plist",
        "io.agentgate.audit.plist",
        "io.agentgate.feeds.plist",
    ] {
        let p = dir.join(name);
        let _ = Command::new("launchctl").args(["unload"]).arg(&p).status();
        let _ = fs::remove_file(p);
    }
    println!("{} Removed AgentGate launchd agents.", "OK:".green().bold());
    ExitCode::SUCCESS
}

#[cfg(target_os = "macos")]
pub fn status_daemon() -> ExitCode {
    use std::process::Command;

    let out = Command::new("launchctl").args(["list"]).output();
    let txt = out
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    for label in [
        "io.agentgate.ui",
        "io.agentgate.audit",
        "io.agentgate.feeds",
    ] {
        let state = if txt.contains(label) {
            "loaded".green().bold()
        } else {
            "not loaded".yellow().bold()
        };
        println!("  {:<26} {}", label, state);
    }
    ExitCode::SUCCESS
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn install_daemon(_port: u16, _interval_min: u32) -> ExitCode {
    ExitCode::from(2)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn uninstall_daemon() -> ExitCode {
    ExitCode::from(2)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn status_daemon() -> ExitCode {
    ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_systemd_and_launchd_units() {
        let exe = Path::new("/usr/local/bin/agentgate");
        let tray = Path::new("/usr/local/bin/agentgate-tray");
        let ui = render_systemd_ui_service(exe, 17654);
        assert!(ui.contains("ExecStart=/usr/local/bin/agentgate ui --port 17654"));
        let guard = render_systemd_guard_service(exe);
        assert!(guard.contains("guard --mode user"));
        let tray_u = render_systemd_tray_service(tray);
        assert!(tray_u.contains("graphical-session.target"));
        let timer = render_systemd_audit_timer(10);
        assert!(timer.contains("OnUnitActiveSec=10min"));
        let feeds_svc = render_systemd_feeds_service(exe);
        assert!(feeds_svc.contains("feed update"));
        let feeds_timer = render_systemd_feeds_timer();
        assert!(feeds_timer.contains("OnCalendar=daily"));
        let plist = render_launchd_audit_plist(exe, 15);
        assert!(plist.contains("<integer>900</integer>"));
        let feeds_plist = render_launchd_feeds_plist(exe);
        assert!(feeds_plist.contains("<integer>86400</integer>"));
    }
}
