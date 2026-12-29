#!/usr/bin/env python3
"""AgentGate Native Ubuntu Top-Bar Tray & Smart Huorong-Style Interactive Popup."""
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
PREFS_PATH = Path.home() / ".config/agentgate/tray_prefs.json"


def load_prefs():
    try:
        if PREFS_PATH.exists():
            data = json.loads(PREFS_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {"silent_mode": False}


def save_prefs(prefs):
    try:
        PREFS_PATH.parent.mkdir(parents=True, exist_ok=True)
        PREFS_PATH.write_text(json.dumps(prefs, indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass


def is_popup_worthy(alert):
    return (
        alert.get("severity") == "CRITICAL"
        or bool(alert.get("quarantine_id"))
        or alert.get("source") in ("ebpf-lsm", "fanotify", "simulate")
        or alert.get("rule_id") == "NET-C2-BLOCK"
    )

SVG_TEMPLATE = """<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <path d="M32 6 L54 14 V31 C54 45 44 54 32 59 C20 54 10 45 10 31 V14 Z" fill="{fill}" stroke="#0b1017" stroke-width="3"/>
  <path d="M23 32 L29 38 L42 25" fill="none" stroke="#0b1017" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""


def ensure_icons():
    ICON_DIR.mkdir(parents=True, exist_ok=True)
    for name, fill in {
        "shield-ok": "#22c55e",
        "shield-warn": "#f59e0b",
        "shield-alert": "#ef4444",
    }.items():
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
        with urllib.request.urlopen(req, timeout=15.0) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception:
        return None


DARK_CSS = b"""
window.ag-popup { background: #0f1620; color: #e8eef6; border: 2px solid #ef4444; border-radius: 10px; }
window.ag-popup-warn { background: #0f1620; color: #e8eef6; border: 2px solid #f59e0b; border-radius: 10px; }
label.ag-title { font-size: 16px; font-weight: bold; color: #fca5a5; }
label.ag-title-warn { font-size: 16px; font-weight: bold; color: #fde68a; }
label.ag-sub { color: #9bb0c8; font-size: 12px; }
button.ag-danger { background: #dc2626; color: white; font-weight: bold; }
button.ag-amber { background: #d97706; color: white; font-weight: bold; }
button.ag-sec { background: #1e293b; color: #e8eef6; }
button.ag-blue { background: #2563eb; color: white; }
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
        self.initialized = False
        self.active_popup = None
        self.current_version = "1.4.1"
        self.latest_update = None
        self._poll_count = 0
        self.silent_mode = bool(load_prefs().get("silent_mode", False))
        self.indicator = AyatanaAppIndicator3.Indicator.new(
            "agentgate-tray",
            str(ICON_DIR / "shield-ok.svg"),
            AyatanaAppIndicator3.IndicatorCategory.SYSTEM_SERVICES,
        )
        self.indicator.set_status(AyatanaAppIndicator3.IndicatorStatus.ACTIVE)
        self.indicator.set_icon_theme_path(str(ICON_DIR))
        self.indicator.set_icon_full("shield-ok", "AgentGate Security")

        self.menu = Gtk.Menu()
        self.status_item = Gtk.MenuItem(label=f"AgentGate v{self.current_version} · Connecting...")
        self.status_item.set_sensitive(False)
        self.menu.append(self.status_item)
        self.menu.append(Gtk.SeparatorMenuItem())

        self.silent_item = Gtk.CheckMenuItem(label="免打扰模式 (Silent / DND)")
        self.silent_item.set_active(self.silent_mode)
        self.silent_item.connect("toggled", self.on_toggle_silent)
        self.menu.append(self.silent_item)
        self.menu.append(Gtk.SeparatorMenuItem())

        for label, cb in [
            ("打开安全控制台 (Open Cockpit)", self.open_cockpit),
            ("更新病毒库与威胁情报 (Update Feeds)", self.update_feeds),
            ("快速扫描下载目录 (Scan ~/Downloads)", self.quick_scan_downloads),
            ("立即巡检 (Host Re-Audit)", self.re_audit),
            ("模拟拦截弹窗演练 (Test Popup)", self.simulate_popup),
        ]:
            item = Gtk.MenuItem(label=label)
            item.connect("activate", cb)
            self.menu.append(item)

        self.update_item = Gtk.MenuItem(label="检查更新 (Check Update)")
        self.update_item.connect("activate", self.on_update_clicked)
        self.menu.append(self.update_item)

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

    def _refresh_update_label(self, upd):
        if not isinstance(upd, dict):
            return
        self.latest_update = upd
        cur = upd.get("current_version") or self.current_version
        self.current_version = cur
        if upd.get("update_available"):
            latest = upd.get("latest_version", "")
            self.update_item.set_label(f"⬆ 发现新版 v{latest} · 一键升级 (Update)")
        elif upd.get("error"):
            self.update_item.set_label("检查更新失败 (Retry Update Check)")
        else:
            self.update_item.set_label(f"检查更新 · 当前 v{cur} 已是最新")

    def on_update_clicked(self, _):
        if self.latest_update and self.latest_update.get("update_available"):
            self.update_item.set_label("正在校验并升级...")
            res = api_post("/api/update/apply", {})
            if not res or not res.get("ok"):
                self.update_item.set_label("升级失败 (Check Cockpit)")
        else:
            self.update_item.set_label("正在检查更新...")
            upd = api_get("/api/update?force=1")
            if upd:
                self._refresh_update_label(upd)
            else:
                self.update_item.set_label("检查更新失败 (Retry Update Check)")

    def poll(self):
        audit = api_get("/api/audit")
        feeds = api_get("/api/feeds")
        if self._poll_count == 0 or self._poll_count % 200 == 0:
            upd = api_get("/api/update")
            if upd:
                self._refresh_update_label(upd)
        self._poll_count += 1
        if audit:
            verdict = audit.get("verdict", "UNKNOWN")
            icon = (
                "shield-ok"
                if verdict == "PASS"
                else ("shield-warn" if verdict == "WARN" else "shield-alert")
            )
            self.indicator.set_icon_full(icon, f"AgentGate {verdict}")
            h_cnt = (feeds or {}).get("sha256_count", 0)
            ip_cnt = (feeds or {}).get("malicious_ip_count", 0)
            self.status_item.set_label(
                f"AgentGate v{self.current_version} · {verdict} ({h_cnt} hash / {ip_cnt} IP)"
            )
        else:
            self.status_item.set_label(f"AgentGate v{self.current_version} · Cockpit offline")

        alerts = api_get("/api/alerts")
        if isinstance(alerts, list):
            if not self.initialized:
                for a in alerts:
                    aid = a.get("id")
                    if aid:
                        self.seen_alert_ids.add(aid)
                self.initialized = True
                return False

            for a in alerts:
                aid = a.get("id")
                if a.get("acked") or not aid or aid in self.seen_alert_ids:
                    continue
                self.seen_alert_ids.add(aid)
                if (
                    is_popup_worthy(a)
                    and (not self.silent_mode or a.get("source") == "simulate")
                    and self.active_popup is None
                ):
                    self.show_threat_popup(a)
                    break
        return False

    def on_toggle_silent(self, item):
        self.silent_mode = bool(item.get_active())
        prefs = load_prefs()
        prefs["silent_mode"] = self.silent_mode
        save_prefs(prefs)

    def _on_popup_destroy(self, _):
        self.active_popup = None

    def open_cockpit(self, _):
        webbrowser.open(API_BASE)

    def update_feeds(self, _):
        self.status_item.set_label(f"AgentGate v{self.current_version} · Updating feeds...")
        res = api_post("/api/feeds/update", {})
        if res and "sha256_count" in res:
            self.status_item.set_label(
                f"Updated: {res['sha256_count']} hash / {res['malicious_ip_count']} C2 IP"
            )
        else:
            self.status_item.set_label("Feed update failed (check network)")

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
        sev = alert.get("severity", "CRITICAL")
        src = alert.get("source", "")
        is_warn = sev == "WARN" and not alert.get("quarantine_id")
        is_vault = alert.get("rule_id") in ("EBPF-VAULT", "EBPF-EXEC")
        is_net = (not is_vault) and src in ("net-guard", "ebpf-lsm", "fanotify", "simulate")

        win = Gtk.Window(title="AgentGate 安全提醒" if is_warn else "AgentGate 实时拦截警报")
        self.active_popup = win
        win.connect("destroy", self._on_popup_destroy)

        def on_delete_event(_, __):
            api_post("/api/alerts/ack", {"id": alert["id"]})
            return False

        win.connect("delete-event", on_delete_event)
        win.get_style_context().add_class("ag-popup-warn" if is_warn else "ag-popup")
        win.set_default_size(480, 235)
        win.set_position(Gtk.WindowPosition.CENTER)
        win.set_keep_above(True)
        win.set_border_width(16)

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        win.add(box)

        title = Gtk.Label(label=f"{'ℹ' if is_warn else '⚠'} [{sev}] {alert.get('rule_id', 'ALERT')}")
        title.set_xalign(0)
        title.get_style_context().add_class("ag-title-warn" if is_warn else "ag-title")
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

        def ack_and_close():
            api_post("/api/alerts/ack", {"id": alert["id"]})
            win.destroy()

        if is_warn:
            b_ok = Gtk.Button(label="我知道了 (Acknowledge)")
            b_ok.get_style_context().add_class("ag-amber")
            b_ok.connect("clicked", lambda _: ack_and_close())
            btn_row.pack_start(b_ok, True, True, 0)

            b_open = Gtk.Button(label="打开控制台 (Cockpit)")
            b_open.get_style_context().add_class("ag-sec")

            def on_open(_):
                webbrowser.open(API_BASE)
                ack_and_close()

            b_open.connect("clicked", on_open)
            btn_row.pack_start(b_open, True, True, 0)
        elif alert.get("quarantine_id"):
            b_keep = Gtk.Button(label="保持隔离 (Keep Quarantined)")
            b_keep.get_style_context().add_class("ag-danger")
            b_keep.connect("clicked", lambda _: ack_and_close())
            btn_row.pack_start(b_keep, True, True, 0)

            b_res = Gtk.Button(label="恢复文件 (Restore)")
            b_res.get_style_context().add_class("ag-sec")

            def on_res(_):
                api_post("/api/quarantine/restore", {"id": alert["quarantine_id"]})
                ack_and_close()

            b_res.connect("clicked", on_res)
            btn_row.pack_start(b_res, True, True, 0)
        elif is_vault:
            b_keep = Gtk.Button(label="保持拦截 (Keep Blocked)")
            b_keep.get_style_context().add_class("ag-danger")
            b_keep.connect("clicked", lambda _: ack_and_close())
            btn_row.pack_start(b_keep, True, True, 0)

            b_trust = Gtk.Button(label="信任此程序 (Trust Binary)")
            b_trust.get_style_context().add_class("ag-blue")

            def on_trust(_):
                if alert.get("binary_name"):
                    api_post("/api/policy/trust", {"binary": alert["binary_name"]})
                ack_and_close()

            b_trust.connect("clicked", on_trust)
            btn_row.pack_start(b_trust, True, True, 0)

            b_dis = Gtk.Button(label="忽略")
            b_dis.get_style_context().add_class("ag-sec")
            b_dis.connect("clicked", lambda _: ack_and_close())
            btn_row.pack_start(b_dis, False, False, 0)
        elif is_net:
            b_blk = Gtk.Button(label="拉黑 IP 并强杀 (Block & Kill)")
            b_blk.get_style_context().add_class("ag-danger")

            def on_blk(_):
                if alert.get("remote_ip"):
                    api_post("/api/net/block", {"ip": alert["remote_ip"]})
                if alert.get("pid") and src != "simulate":
                    api_post("/api/net/kill", {"pid": alert["pid"]})
                ack_and_close()

            b_blk.connect("clicked", on_blk)
            btn_row.pack_start(b_blk, True, True, 0)

            b_allow = Gtk.Button(label="放行并记住 (Always Allow)")
            b_allow.get_style_context().add_class("ag-blue")

            def on_allow(_):
                if alert.get("binary_name"):
                    api_post(
                        "/api/net/allow",
                        {
                            "binary": alert["binary_name"],
                            "target": alert.get("remote_ip") or "*",
                        },
                    )
                ack_and_close()

            b_allow.connect("clicked", on_allow)
            btn_row.pack_start(b_allow, True, True, 0)

            b_dis = Gtk.Button(label="忽略")
            b_dis.get_style_context().add_class("ag-sec")
            b_dis.connect("clicked", lambda _: ack_and_close())
            btn_row.pack_start(b_dis, False, False, 0)
        else:
            b_ok = Gtk.Button(label="确认关闭 (Dismiss)")
            b_ok.get_style_context().add_class("ag-danger")
            b_ok.connect("clicked", lambda _: ack_and_close())
            btn_row.pack_start(b_ok, True, True, 0)

        box.pack_end(btn_row, False, False, 4)
        win.show_all()


def main():
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    AgentGateTray()
    Gtk.main()


if __name__ == "__main__":
    main()
