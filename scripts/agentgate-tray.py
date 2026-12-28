#!/usr/bin/env python3
"""AgentGate v1.0 Native Ubuntu Top-Bar Tray & Huorong-Style Interactive Threat Popup."""
import json
import os
import signal
import urllib.request
import webbrowser
from pathlib import Path

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("AyatanaAppIndicator3", "0.1")
from gi.repository import AyatanaAppIndicator3, Gdk, GLib, Gtk

API_BASE = os.environ.get("AGENTGATE_UI_URL", "http://127.0.0.1:17654")
ICON_DIR = Path.home() / ".local/share/agentgate/icons"

SVG_TEMPLATE = """<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <path d="M32 6 L54 14 V31 C54 45 44 54 32 59 C20 54 10 45 10 31 V14 Z" fill="{fill}" stroke="#0b1017" stroke-width="3"/>
  <path d="M23 32 L29 38 L42 25" fill="none" stroke="#0b1017" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""


def ensure_icons():
    ICON_DIR.mkdir(parents=True, exist_ok=True)
    colors = {
        "shield-ok": "#22c55e",
        "shield-warn": "#f59e0b",
        "shield-alert": "#ef4444",
    }
    for name, fill in colors.items():
        p = ICON_DIR / f"{name}.svg"
        if not p.exists():
            p.write_text(SVG_TEMPLATE.format(fill=fill), encoding="utf-8")


def api_get(path):
    try:
        with urllib.request.urlopen(f"{API_BASE}{path}", timeout=2.5) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception:
        return None


def api_post(path, payload):
    try:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{API_BASE}{path}",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5.0) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception:
        return None


DARK_CSS = b"""
window.ag-popup { background: #0f1620; color: #e8eef6; border: 2px solid #ef4444; border-radius: 10px; }
label.ag-title { font-size: 16px; font-weight: bold; color: #fca5a5; }
label.ag-sub { color: #9bb0c8; font-size: 12px; }
button.ag-keep { background: #dc2626; color: white; font-weight: bold; }
button.ag-restore { background: #1e293b; color: #e8eef6; }
button.ag-trust { background: #2563eb; color: white; }
"""


class AgentGateTray:
    def __init__(self):
        ensure_icons()
        provider = Gtk.CssProvider()
        provider.load_from_data(DARK_CSS)
        Gtk.StyleContext.add_provider_for_screen(
            Gdk.Screen.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )

        self.seen_alert_ids = set()
        self.indicator = AyatanaAppIndicator3.Indicator.new(
            "agentgate-tray",
            str(ICON_DIR / "shield-ok.svg"),
            AyatanaAppIndicator3.IndicatorCategory.SYSTEM_SERVICES,
        )
        self.indicator.set_status(AyatanaAppIndicator3.IndicatorStatus.ACTIVE)
        self.indicator.set_icon_theme_path(str(ICON_DIR))
        self.indicator.set_icon_full("shield-ok", "AgentGate Security")

        self.menu = Gtk.Menu()
        self.status_item = Gtk.MenuItem(label="AgentGate v1.0 · Connecting...")
        self.status_item.set_sensitive(False)
        self.menu.append(self.status_item)
        self.menu.append(Gtk.SeparatorMenuItem())

        for label, cb in [
            ("打开安全控制台 (Open Cockpit)", self.open_cockpit),
            ("快速扫描下载目录 (Scan ~/Downloads)", self.quick_scan_downloads),
            ("立即巡检 (Host Re-Audit)", self.re_audit),
            ("模拟拦截弹窗演练 (Test Popup)", self.simulate_popup),
        ]:
            item = Gtk.MenuItem(label=label)
            item.connect("activate", cb)
            self.menu.append(item)

        self.menu.append(Gtk.SeparatorMenuItem())
        quit_item = Gtk.MenuItem(label="退出托盘 (Quit Tray)")
        quit_item.connect("activate", lambda _: Gtk.main_quit())
        self.menu.append(quit_item)
        self.menu.show_all()
        self.indicator.set_menu(self.menu)

        GLib.timeout_add_seconds(1, self.poll)
        GLib.timeout_add_seconds(3, self.poll_loop)

    def poll_loop(self):
        self.poll()
        return True

    def poll(self):
        audit = api_get("/api/audit")
        shield = api_get("/api/shield")
        if audit:
            verdict = audit.get("verdict", "UNKNOWN")
            icon = (
                "shield-ok"
                if verdict == "PASS"
                else ("shield-warn" if verdict == "WARN" else "shield-alert")
            )
            self.indicator.set_icon_full(icon, f"AgentGate {verdict}")
            mode = (shield or {}).get("active_summary", "ACTIVE")
            self.status_item.set_label(f"AgentGate v1.0 · {verdict} ({mode})")
        else:
            self.status_item.set_label("AgentGate v1.0 · Cockpit offline")

        alerts = api_get("/api/alerts")
        if isinstance(alerts, list):
            for a in alerts:
                aid = a.get("id")
                if not a.get("acked") and aid and aid not in self.seen_alert_ids:
                    self.seen_alert_ids.add(aid)
                    self.show_threat_popup(a)
        return False

    def open_cockpit(self, _):
        webbrowser.open(API_BASE)

    def quick_scan_downloads(self, _):
        target = str(Path.home() / "下载")
        if not Path(target).exists():
            target = str(Path.home() / "Downloads")
        res = api_post("/api/scan", {"path": target})
        if res:
            self.status_item.set_label(
                f"Scan: {res.get('verdict')} ({res.get('files_scanned', 0)} files)"
            )

    def re_audit(self, _):
        self.poll()

    def simulate_popup(self, _):
        api_post("/api/alerts/simulate", {})
        GLib.timeout_add(250, self.poll)

    def show_threat_popup(self, alert):
        win = Gtk.Window(title="AgentGate 实时拦截警报")
        win.get_style_context().add_class("ag-popup")
        win.set_default_size(460, 230)
        win.set_position(Gtk.WindowPosition.CENTER)
        win.set_keep_above(True)
        win.set_border_width(16)

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        win.add(box)

        title = Gtk.Label(
            label=f"⚠ [{alert.get('severity', 'CRITICAL')}] {alert.get('rule_id', 'ALERT')}"
        )
        title.set_xalign(0)
        title.get_style_context().add_class("ag-title")
        box.pack_start(title, False, False, 0)

        desc = Gtk.Label(label=str(alert.get("title", "")))
        desc.set_xalign(0)
        desc.set_line_wrap(True)
        box.pack_start(desc, False, False, 0)

        target_txt = f"目标 / Target: {alert.get('target', '')}"
        if alert.get("process_tree"):
            target_txt += f"\n进程链 / Lineage: {alert['process_tree']}"
        if alert.get("quarantine_id"):
            target_txt += f"\n已自动隔离 / Quarantine ID: {alert['quarantine_id']}"
        sub = Gtk.Label(label=target_txt)
        sub.set_xalign(0)
        sub.set_line_wrap(True)
        sub.get_style_context().add_class("ag-sub")
        box.pack_start(sub, False, False, 0)

        btn_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        btn_keep = Gtk.Button(label="保持拦截 (Keep Blocked)")
        btn_keep.get_style_context().add_class("ag-keep")

        def on_keep(_):
            api_post("/api/alerts/ack", {"id": alert["id"]})
            win.destroy()

        btn_keep.connect("activate", on_keep)
        btn_keep.connect("clicked", on_keep)
        btn_row.pack_start(btn_keep, True, True, 0)

        if alert.get("quarantine_id"):
            btn_restore = Gtk.Button(label="恢复文件 (Restore)")
            btn_restore.get_style_context().add_class("ag-restore")

            def on_restore(_):
                api_post("/api/quarantine/restore", {"id": alert["quarantine_id"]})
                api_post("/api/alerts/ack", {"id": alert["id"]})
                win.destroy()

            btn_restore.connect("clicked", on_restore)
            btn_row.pack_start(btn_restore, True, True, 0)

        if alert.get("binary_name"):
            btn_trust = Gtk.Button(label="信任程序 (Trust)")
            btn_trust.get_style_context().add_class("ag-trust")

            def on_trust(_):
                api_post("/api/policy/trust", {"binary": alert["binary_name"]})
                api_post("/api/alerts/ack", {"id": alert["id"]})
                win.destroy()

            btn_trust.connect("clicked", on_trust)
            btn_row.pack_start(btn_trust, True, True, 0)

        box.pack_end(btn_row, False, False, 4)
        win.show_all()


def main():
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    AgentGateTray()
    Gtk.main()


if __name__ == "__main__":
    main()
