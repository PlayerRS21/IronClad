#!/usr/bin/env python3
"""ironclad_pages.py - the PROTECT pages: Overview, Privacy & Hardware, USB Devices, Threat Guard."""
import json
import os
import signal
import time
import tkinter as tk
from pathlib import Path

import ironclad_core as core
import ironclad_engine as engine
import ironclad_guard as guard
import ironclad_sys as sysmod
import ironclad_waybar as waybar
from ironclad_ui import Badge, Bar, Button, C, Card, Segmented, Toggle, font, note, px, row


class Page:
    """Base class. Pages only DRAW; they call app services for anything that changes the system."""
    title = ""
    subtitle = ""

    def __init__(self, app, parent):
        self.app, self.parent, self.alive, self._jobs = app, parent, True, []

    def every(self, ms, fn):
        def tick():
            if not self.alive or not self.parent.winfo_exists():
                return
            try:
                fn()
            except Exception as exc:
                # A page-level failure is logged; it must not tear down Tk's event loop.
                try:
                    self.app.log(f"Page update failed ({self.title}): {type(exc).__name__}: {exc}")
                except Exception:
                    pass
            if self.alive and self.parent.winfo_exists():
                self._jobs.append(self.parent.after(ms, tick))
        tick()

    def stop(self):
        self.alive = False
        for j in self._jobs:
            try:
                self.parent.after_cancel(j)
            except tk.TclError:
                pass

    def build(self):
        raise NotImplementedError


def section(parent, text):
    tk.Label(parent, text=text.upper(), font=font(8, True), bg=C["bg"], fg=C["dim"], anchor="w").pack(fill="x", pady=(px(8), px(6)))


def watcher_status():
    try:
        st = json.loads(core.read(engine.STATUS_FILE, "{}") or "{}")
        if not isinstance(st, dict):
            st = {}
    except (TypeError, ValueError):
        st = {}
    pid = st.get("pid")
    try:
        alive = bool(pid) and (os.kill(int(pid), 0) is None)
    except (OSError, ValueError):
        alive = False
    return alive, st


def feature_row(app, parent, f, st):
    """One hardware protection: title, status badge, info, optional Manage, and the on/off switch."""
    blocked = not st.exposed
    right = row(parent, f.title, f.subtitle)
    Toggle(right, blocked, lambda f=f: app.toggle_feature(f)).pack(side="right")
    if f.has_manager:
        Button(right, "Manage", lambda: app.show("usb"), "ghost").pack(side="right", padx=(0, px(6)))
    Button(right, "i", lambda f=f: app.show_briefing(f), "ghost").pack(side="right", padx=(0, px(6)))
    if blocked:
        Badge(right, "Locked at boot" if st.persisted else "Shielded", "ok" if st.persisted else "info").pack(side="right", padx=(0, px(10)))
    else:
        Badge(right, "Exposed", "bad").pack(side="right", padx=(0, px(10)))


# ==========================================================================
class OverviewPage(Page):
    title = "Overview"
    subtitle = "Your computer's protection at a glance"

    def mini(self, parent, col, title):
        f = tk.Frame(parent, bg=C["card"], highlightthickness=1, highlightbackground=C["line"], padx=px(16), pady=px(14))
        f.grid(row=0, column=col, sticky="nsew", padx=(0 if col == 0 else px(6), px(6) if col < 2 else 0))
        tk.Label(f, text=title.upper(), font=font(8, True), bg=C["card"], fg=C["dim"]).pack(anchor="w")
        return f

    def build(self):
        a = self.app
        states = {f.id: f.state() for f in a.features}
        total = len(a.features)
        sealed = sum(1 for s in states.values() if not s.exposed)
        pct = int(100 * sealed / total) if total else 100
        color = C["good"] if pct >= 70 else (C["warn"] if pct >= 35 else C["bad"])

        hero = Card(self.parent)
        top = tk.Frame(hero.body, bg=C["card"])
        top.pack(fill="x")
        tk.Label(top, text=f"{pct}%", font=font(32, True), bg=C["card"], fg=color).pack(side="left")
        txt = tk.Frame(top, bg=C["card"])
        txt.pack(side="left", padx=px(16))
        tk.Label(txt, text="Hardware protection coverage", font=font(12, True), bg=C["card"], fg=C["text"]).pack(anchor="w")
        tk.Label(txt, text=f"{sealed} of {total} protections are active on this computer", font=font(10), bg=C["card"], fg=C["sub"]).pack(anchor="w")
        bar = Bar(hero.body, width=560)
        bar.pack(anchor="w", pady=(px(10), px(12)))
        bar.set(pct, invert=True)
        buttons = tk.Frame(hero.body, bg=C["card"])
        buttons.pack(anchor="w")
        for name in ("Home", "Public Wi-Fi", "Travel / Border", "Maximum"):
            Button(buttons, name, lambda n=name: a.apply_profile(n), "secondary").pack(side="left", padx=(0, px(8)))
        Button(buttons, "Restore all", lambda: a.apply_profile("Restore all"), "ghost").pack(side="left")

        trio = tk.Frame(self.parent, bg=C["bg"])
        trio.pack(fill="x", pady=(0, px(12)))
        for i in range(3):
            trio.columnconfigure(i, weight=1, uniform="trio")
        alive, st = watcher_status()
        m = self.mini(trio, 0, "Real-time protection")
        Badge(m, "Running" if alive else "Not running", "ok" if alive else "warn").pack(anchor="w", pady=(px(8), px(4)))
        note(m, f"{st.get('signatures', 0):,} known-bad hashes\nClamAV: {'connected' if st.get('clamd') else 'not running'}" if alive
             else "Switch it on in Threat Guard.", wrap=px(230))
        alerts = engine.open_alerts()
        m = self.mini(trio, 1, "Security alerts")
        tk.Label(m, text=str(len(alerts)), font=font(24, True), bg=C["card"], fg=C["bad"] if alerts else C["good"]).pack(anchor="w", pady=(px(4), 0))
        Button(m, "Review" if alerts else "All clear", lambda: a.show("threat"), "secondary" if alerts else "ghost").pack(anchor="w")
        method = guard.auth_method(a.broker)
        m = self.mini(trio, 2, "Confirming it is you")
        label = {"polkit": "System dialog", "fingerprint": "Fingerprint, then password", "password": "Password", "root": "Root session"}[method]
        tk.Label(m, text=label, font=font(11, True), bg=C["card"], fg=C["text"]).pack(anchor="w", pady=(px(8), px(2)))
        note(m, "Fingerprint is used when your system has one set up." if method != "password" else "Set up fprintd to use a fingerprint.", wrap=px(230))

        need = Card(self.parent, "Needs attention")
        exposed = [f for f in a.features if states[f.id].exposed and not f.disruptive][:5]
        warns = [c for c in a.posture if c["level"] == "warn"][:3]
        if not exposed and not warns:
            note(need.body, "Nothing needs attention. Nice.", "ok")
        for f in exposed:
            right = row(need.body, f.title, "Currently exposed")
            Button(right, "Lock", lambda f=f: a.toggle_feature(f), "primary").pack(side="right")
        for c in warns:
            right = row(need.body, c["title"], f"{c['detail']} {c['hint']}".strip(), C["warn"])
            Badge(right, "Check", "warn").pack(side="right")

        act = Card(self.parent, "Recent activity")
        for line in list(a.recent)[:8] or ["Nothing yet."]:
            note(act.body, line, size=9)


# ==========================================================================
class PrivacyPage(Page):
    title = "Privacy & Hardware"
    subtitle = "Switch off the parts of your computer that spy on you or can be attacked"

    def build(self):
        a = self.app
        groups = [("SENSORS", "Sensors & radios", "Camera, microphone, fingerprint reader and wireless radios"),
                  ("PORTS", "Ports & direct memory access", "Everything that connects to your computer from outside"),
                  ("KERNEL", "Kernel & network hardening", "Make the system itself harder to attack and track")]
        for cat, title, sub in groups:
            feats = [f for f in a.features if f.category == cat]
            if not feats:
                continue
            card = Card(self.parent, title, sub)
            for f in feats:
                feature_row(a, card.body, f, f.state())
        card = Card(self.parent, "Security posture", "Read-only checks. These cannot be switched from software, but each one matters.")
        colors = {"ok": ("ok", "OK"), "warn": ("warn", "Check"), "info": ("info", "Info")}
        for c in a.posture:
            right = row(card.body, c["title"], f"{c['detail']} {c['hint']}".strip())
            kind, label = colors[c["level"]]
            Badge(right, label, kind).pack(side="right")


# ==========================================================================
class UsbPage(Page):
    title = "USB Devices"
    subtitle = "Decide exactly which USB devices may talk to your computer"

    def build(self):
        a = self.app
        lock = next((f for f in a.features if f.id == "usb_lockdown"), None)
        card = Card(self.parent, "Charge-only mode", "New USB devices are blocked until you authorize them. Charging always works. "
                    "Nothing is ever authorized automatically.")
        if lock:
            right = row(card.body, "USB port lockdown", lock.subtitle)
            st = lock.state()
            Toggle(right, not st.exposed, lambda: a.toggle_feature(lock)).pack(side="right")
            Badge(right, "Locked at boot" if (not st.exposed and st.persisted) else ("On" if not st.exposed else "Off"),
                  "ok" if not st.exposed else "bad").pack(side="right", padx=(0, px(10)))
        else:
            note(card.body, "This computer exposes no controllable USB host controllers.", "warn")

        devs = core.enumerate_usb_devices()
        card = Card(self.parent, "Connected devices", "“Authorize forever” remembers a device across reboots. Devices without a serial number "
                    "are remembered together with the physical port they are plugged into.")
        Button(card.actions, "Authorize all connected…", a.usb_enroll_all, "secondary").pack()
        shown = set()
        for d in devs:
            rec = core.enrolled_record_for(d)
            if rec:
                shown.add(rec["fp"])
            right = row(card.body, d.name, f"{d.vid}:{d.pid}  ·  port {d.bus_path}  ·  {d.class_label}" + (f"  ·  serial {d.serial}" if d.serial else "")
                        + (f"\nAUTH ID  {rec['auth_id']}" if rec else ""))
            if d.authorized or rec:
                Button(right, "Revoke" if rec else "Block", lambda d=d: a.run_plan(core.plan_usb_revoke(d), on_ok=lambda: a.log(f"{d.name} blocked")),
                       "danger").pack(side="right")
            if not d.authorized:
                Button(right, "Allow once", lambda d=d: a.run_plan(core.plan_usb_allow_once(d), on_ok=lambda: a.log(f"{d.name} allowed for this session")),
                       "secondary").pack(side="right", padx=(0, px(6)))
            if not rec:
                Button(right, "Authorize forever", lambda d=d: a.usb_enroll(d), "primary").pack(side="right", padx=(0, px(6)))
            if d.suspicious:
                Badge(right, "Review", "warn").pack(side="right", padx=(0, px(8)))
            if rec:
                Badge(right, "Authorized · port-bound" if rec.get("bind") == "port" else "Authorized forever", "ok").pack(side="right", padx=(0, px(8)))
            elif d.authorized:
                Badge(right, "This session only", "warn").pack(side="right", padx=(0, px(8)))
            else:
                Badge(right, "Blocked", "bad").pack(side="right", padx=(0, px(8)))
        if not devs:
            note(card.body, "No USB devices detected.")

        absent = [e for fp, e in core.registry_active(core.registry_load()).items() if fp not in shown]
        if absent:
            card = Card(self.parent, "Authorized, not connected right now")
            for e in absent:
                right = row(card.body, e["label"], f"AUTH ID  {e['auth_id']}  ·  {e['vid']}:{e['pid']}" + (f"  ·  port {e['port']}" if e.get("port") else ""))
                Button(right, "Revoke", lambda e=e: a.run_plan([core.a_device_revoke(e["auth_id"]), core.RELOAD_UDEV],
                                                                on_ok=lambda: a.log(f"{e['auth_id']} revoked")), "danger").pack(side="right")
        note(self.parent, "Every authorization gets a unique AUTH ID that only the root helper can create. It cannot be edited or duplicated, and the "
                          "list is tamper-evident. A malicious gadget can still LIE about its serial number, so only authorize devices you trust.")


# ==========================================================================
class ThreatPage(Page):
    title = "Threat Guard"
    subtitle = "Real-time file protection, clipboard guard and scanner"

    def build(self):
        a = self.app
        alive, st = watcher_status()
        conf = engine.load_conf()
        # ---- real-time protection -------------------------------------------------------------------
        card = Card(self.parent, "Real-time protection", "Watches your Downloads, Documents, temp folders and startup files the moment a file "
                    "is written. Sleeps (0% CPU) when nothing changes.")
        r = row(card.body, "Background protection", st.get("engine", "Not running") if alive else "Not running. Switch it on to be protected while the app is closed.")
        if alive:
            Badge(r, "Running", "ok").pack(side="right")
        else:
            Button(r, "Switch on", self.enable_watcher, "primary").pack(side="right")
        if alive:
            r = row(card.body, "When something is certainly malicious", "Certain = known-malware hash, ClamAV signature or test file. Contained files can always be restored (needs authentication).")
            Segmented(r, [("off", "Just warn"), ("certain", "Quarantine"), ("all", "Quarantine + strip risky")], conf["auto_quarantine"], self.set_mode).pack(side="right")
            r = row(card.body, "Signatures", f"{st.get('signatures', 0):,} known-bad hashes.  ClamAV: "
                    + ("connected (millions of signatures)" if st.get("clamd") else "not running. Install clamav + 'sudo freshclam' + enable clamav-daemon for a big coverage boost."))
            Button(r, "Update now", self.update_db, "secondary").pack(side="right")
            r = row(card.body, "Test the protection", "Creates the harmless EICAR antivirus test file in Downloads. An alert should appear within seconds.")
            Button(r, "Run test", self.run_test, "secondary").pack(side="right")

        # ---- alerts ---------------------------------------------------------------------------------
        alerts = sorted(engine.open_alerts(), key=lambda x: -x["time"])
        card = Card(self.parent, f"Alerts ({len(alerts)})")
        pending = {x["path"] for x in alerts} | {f["path"] for f in a.scan["findings"]}
        if pending:
            Button(card.body, f"Authorize all ({len(pending):,})", a.authorize_all, "primary").pack(anchor="w", pady=(0, px(6)))
        if not alerts:
            note(card.body, "No alerts. Everything the guard has seen is clean.", "ok")
        for al in alerts[:25]:
            right = row(card.body, f"{al['rule']}  ·  {os.path.basename(al['path'])}", f"{al['path']}\n{al['why']}")
            Button(right, "Dismiss", lambda al=al: a.alert_action(al, "dismiss"), "ghost").pack(side="right")
            if al["action"] == "quarantined" and al.get("qid"):
                Button(right, "Restore", lambda al=al: a.alert_action(al, "restore"), "secondary").pack(side="right", padx=(0, px(6)))
            elif os.path.isfile(al["path"]):
                Button(right, "Quarantine", lambda al=al: a.alert_action(al, "quarantine"), "danger").pack(side="right", padx=(0, px(6)))
            Badge(right, al["action"], "ok" if al["action"] == "quarantined" else "warn").pack(side="right", padx=(0, px(8)))
            Badge(right, al["severity"], {"high": "bad", "medium": "warn"}.get(al["severity"], "neutral")).pack(side="right", padx=(0, px(8)))

        # ---- clipboard ------------------------------------------------------------------------------
        card = Card(self.parent, "Clipboard guard", "Dangerous commands you copy (download-and-run, reverse shells, disk wipes) are removed from the "
                    "clipboard until you confirm with your fingerprint or password.")
        r = row(card.body, "Check what I copy", "Checks every 2 seconds while on. Covers the normal clipboard, not middle-click selection.")
        Toggle(r, a.clip_on, lambda: (a.set_clipboard_guard(not a.clip_on), a.refresh())).pack(side="right")

        # ---- scanner --------------------------------------------------------------------------------
        card = Card(self.parent, "Scan this computer", "Runs at the lowest priority so old computers stay usable. Uses every detection layer, including ClamAV when it is running.")
        btns = tk.Frame(card.body, bg=C["card"])
        btns.pack(anchor="w")
        for label, mode in (("Quick scan", "quick"), ("My files", "user"), ("Whole system", "full")):
            Button(btns, label, lambda m=mode: a.start_scan(m), "secondary").pack(side="left", padx=(0, px(8)))
        if guard.clamav_ready():
            Button(btns, "ClamAV scan of home", a.start_clamav, "secondary").pack(side="left", padx=(0, px(8)))
        Button(btns, "Stop", a.stop_scan, "danger").pack(side="left")
        self.progress = tk.Label(card.body, text="", font=font(9, mono=True), bg=C["card"], fg=C["sub"], anchor="w", justify="left")
        self.progress.pack(anchor="w", pady=(px(8), 0))
        job = a.scan
        for f in job["findings"][:40]:
            right = row(card.body, f"{f['rule']}  ·  {os.path.basename(f['path'])}", f"{f['path']}\n{f['why']}")
            Button(right, "Ignore", lambda f=f: a.ignore_finding(f), "ghost").pack(side="right")
            if os.path.isfile(f["path"]) and not os.path.islink(f["path"]):
                Button(right, "Quarantine", lambda f=f: a.quarantine_finding(f), "danger").pack(side="right", padx=(0, px(6)))
            Badge(right, f["severity"], {"high": "bad", "medium": "warn"}.get(f["severity"], "neutral")).pack(side="right", padx=(0, px(8)))

        # ---- quarantine -----------------------------------------------------------------------------
        card = Card(self.parent, "Quarantine", "Isolated files. Nothing is deleted unless you choose to. Restoring needs authentication.")
        items = guard.list_quarantine()
        if not items:
            note(card.body, "Nothing in quarantine.")
        for qid, e in sorted(items.items()):
            right = row(card.body, os.path.basename(e["original"]), f"{e['original']}\n{e['reason']}")
            Button(right, "Delete", lambda q=qid: a.quarantine_action(q, "delete"), "danger").pack(side="right")
            Button(right, "Restore", lambda q=qid: a.quarantine_action(q, "restore"), "secondary").pack(side="right", padx=(0, px(6)))

        # ---- activity -------------------------------------------------------------------------------
        card = Card(self.parent, "App activity", "Who is using your camera and microphone, what listens on the network, what starts by itself.")
        use = sysmod.devices_in_use()
        r = row(card.body, "Camera", ", ".join(use["camera"]) or "Not in use")
        Badge(r, "In use" if use["camera"] else "Idle", "bad" if use["camera"] else "ok").pack(side="right")
        r = row(card.body, "Microphone", ", ".join(use["microphone"]) or "Not in use")
        Badge(r, "In use" if use["microphone"] else "Idle", "bad" if use["microphone"] else "ok").pack(side="right")
        ports = sysmod.listening_ports()
        exposed = [p for p in ports if p[1] == "NETWORK-VISIBLE"]
        r = row(card.body, "Open network ports", f"{len(ports)} listening, {len(exposed)} reachable from other computers\n"
                + "\n".join(f"{p}  {proc}" for p, _, proc in exposed[:6]))
        Badge(r, f"{len(exposed)} exposed", "warn" if exposed else "ok").pack(side="right")
        self.every(1000, self.tick)

    # ---------------------------------------------------------------- actions
    def tick(self):
        job = self.app.scan
        if job["running"]:
            sc = job["scanner"]
            self.progress.config(text=f"Scanning ({job['mode']})   {job['files']:,} files   {len(job['findings'])} findings\n{(sc.current if sc else '')[-80:]}",
                                 fg=C["accent"])
        elif job["mode"]:
            self.progress.config(text=f"Last scan ({job['mode']}): {job['files']:,} files checked, {len(job['findings'])} findings.",
                                 fg=C["warn"] if job["findings"] else C["good"])
        sig = (job["running"], len(job["findings"]), len(engine.open_alerts()))
        if getattr(self, "_sig", sig) != sig:
            self._sig = sig
            self.app.refresh()
        self._sig = sig

    def enable_watcher(self):
        import ironclad_watch
        self.app.log("Switching on background protection...")
        self.app.run_async(lambda: {"msgs": ironclad_watch.setup_user(with_waybar=False)},
                           lambda r: (self.app.log(" ".join(r.get("msgs", ["Failed"]))[:150]), self.parent.after(1500, self.app.refresh)))

    def set_mode(self, mode):
        engine.save_default_conf()
        data = json.loads(core.read(engine.WATCH_CONF, "{}") or "{}")
        data["auto_quarantine"] = mode
        guard._save_json(engine.WATCH_CONF, data, mode=0o600)
        pid = watcher_status()[1].get("pid")
        if pid:
            try:
                os.kill(int(pid), signal.SIGHUP)
            except OSError:
                pass
        self.app.log(f"Automatic containment: {mode}")
        self.app.refresh()

    def update_db(self):
        conf = engine.load_conf()
        self.app.log("Updating signatures...")
        self.app.run_async(lambda: engine.HashDB.update(conf["feeds"], conf.get("abusech_key", ""), [guard.BLOCKLIST_FILE]),
                           lambda r: self.app.log(f"Signatures updated: {r:,} hashes") if isinstance(r, int) else self.app.log(f"Update failed: {r.get('error')}"))

    def run_test(self):
        d = Path.home() / "Downloads"
        d.mkdir(exist_ok=True)
        (d / "ironclad-test-eicar.com").write_bytes(engine.EICAR)
        self.app.log("Test file created in Downloads. An alert should appear within about 5 seconds.")
        self.parent.after(6000, self.app.refresh)
