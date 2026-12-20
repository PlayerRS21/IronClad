#!/usr/bin/env python3
"""
ironclad_gui.py - IRONCLAD application shell (sidebar + pages + shared services)

    ironclad                      open the app
    ironclad --tab threat         open straight on a page (overview, privacy, usb, threat, system, power,
                                  display, network, time, storage, startup, appearance, about)
    ironclad --doctor             check this computer and tell you how to fix anything missing
    ironclad --setup-user         enable background protection + the Waybar module for your user
    ironclad --remove-user        undo that

Design rule: pages only DRAW. Everything that changes the system goes through the services below
(run_plan -> validated root helper) so there is exactly one place that handles passwords, errors and rollback.
"""
import json
import os
import queue
import shutil
import signal
import sys
import threading
from collections import deque
from datetime import datetime
from pathlib import Path

import ironclad_core as core

try:
    import tkinter as tk
except ImportError:
    tk = None

NAV = [("PROTECT", [("overview", "Overview"), ("privacy", "Privacy & Hardware"), ("usb", "USB Devices"), ("threat", "Threat Guard")]),
       ("SYSTEM", [("system", "System & Health"), ("power", "Power & Performance"), ("display", "Display & Sound"), ("network", "Network")]),
       ("SETTINGS", [("time", "Time & Language"), ("storage", "Memory & Storage"), ("startup", "Startup & Services")]),
       ("APP", [("appearance", "Appearance & Setup"), ("about", "About")])]
LEGACY_TABS = {"SECURITY": "threat", "SYSTEM": "system", "POSTURE": "privacy", "ALL": "overview"}
HOME_SET = {"kernel_stealth", "memory_guard", "kernel_surface"}
PUBLIC_WIFI_SET = HOME_SET | {"ipv6_privacy", "mac_random", "bluetooth", "usb_lockdown"}
AUDIT_LOG = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state")) / "ironclad" / "audit.log"


# ==========================================================================
# --doctor (works even without Tk)
# ==========================================================================
def doctor():
    import ironclad_engine as engine
    import ironclad_settings as settings
    from ironclad_waybar import find_config
    ok = lambda b: "OK     " if b else "MISSING"
    broker = core.PrivilegeBroker()
    st = json.loads(core.read(engine.STATUS_FILE, "{}") or "{}")
    eng = engine.Engine()
    cfg = find_config()
    print("IRONCLAD doctor\n")
    print(f"[{ok(sys.version_info >= (3, 7))}] Python {sys.version.split()[0]} (needs 3.7+)")
    print(f"[{ok(tk is not None)}] Tk  -> install your distro's tkinter (Arch: tk, Debian/Ubuntu: python3-tk, Fedora: python3-tkinter)")
    try:
        import gi
        gi.require_version("Gtk", "4.0")
        gtk4_ok = True
    except (ImportError, ValueError):
        gtk4_ok = False
    print(f"[{ok(gtk4_ok)}] GTK4 interface (the default design)  -> install PyGObject + GTK 4; without it IRONCLAD starts the Tk interface (force it with: ironclad --tk)")
    try:
        import cairo  # noqa: F401
        cairo_ok = True
    except ImportError:
        cairo_ok = False
    print(f"[{ok(cairo_ok)}] pycairo (needed only for GTK graphs)  -> Arch: python-cairo, Debian/Ubuntu: python3-gi-cairo, Fedora: python3-cairo")
    try:
        import ironclad_uicore
        rec = ironclad_uicore.probe_system()
        print(f"[INFO   ] suggested GTK mode: {rec['mode']} ({'; '.join(rec['reasons'])})")
    except Exception as exc:
        print(f"[INFO   ] GTK mode suggestion unavailable: {type(exc).__name__}: {exc}")
    print(f"[{ok(bool(os.environ.get('DISPLAY') or os.environ.get('WAYLAND_DISPLAY')))}] graphical session")
    print(f"[{ok(broker.installed())}] system install (root-owned helper in /opt/ironclad)  -> sudo sh install.sh")
    print(f"[{ok(shutil.which('pkexec') is not None)}] polkit (pkexec)")
    print(f"[{ok(broker.polkit_agent_running())}] a polkit AGENT is running (shows the fingerprint/password popup)")
    print(f"[{ok(bool(st.get('pid')))}] real-time protection running   -> ironclad --setup-user")
    print(f"[{ok(bool(eng.clam))}] ClamAV daemon  -> optional, big coverage boost: install clamav, 'sudo freshclam', "
          "'sudo systemctl enable --now clamav-daemon'")
    print(f"[{ok(eng.db.count > 0)}] malware hash database: {eng.db.count:,} entries   -> python3 /opt/ironclad/ironclad_watch.py update-db")
    cfg_text = core.read(cfg) if cfg else ""
    print(f"[{ok(bool(cfg_text) and 'IRONCLAD-BEGIN' in cfg_text)}] Waybar module installed   -> ironclad --setup-user")
    print(f"[{ok(shutil.which('smartctl') is not None)}] smartmontools (disk health)")
    print(f"[{ok(shutil.which('fprintd-verify') is not None)}] fprintd (fingerprint)")
    print(f"\nInit: {settings._init_system()} | package manager: {settings.package_manager()} | session: {os.environ.get('XDG_SESSION_TYPE', '?')}")
    return 0


# ==========================================================================
# THE APPLICATION
# ==========================================================================
class IroncladApp:
    def __init__(self, root, start="overview"):
        import ironclad_guard as guard
        import ironclad_pages as pages_a
        import ironclad_pages_sys as pages_b
        import ironclad_settings as settings
        import ironclad_ui as ui
        self.guard, self.settings, self.ui = guard, settings, ui
        self.root = root
        self.prefs = settings.load_ui()
        ui.set_theme(self.prefs.get("theme", "dark"))
        ui.set_scale(root, self.prefs.get("scale") or ui.detect_scale())
        self.broker = core.PrivilegeBroker()
        self.features = core.discover_features()
        self.posture = core.posture_checks()
        self.busy = False
        self.current = None
        self.page = None
        self.recent = deque(maxlen=60)
        self.clip_on, self.clip_job, self.clip_guard = False, None, guard.ClipboardGuard()
        self.scan = {"running": False, "mode": "", "scanner": None, "findings": [], "files": 0}
        classes = {**vars(pages_a), **vars(pages_b)}
        names = {"overview": "OverviewPage", "privacy": "PrivacyPage", "usb": "UsbPage", "threat": "ThreatPage",
                 "system": "SystemPage", "power": "PowerPage", "display": "DisplaySoundPage", "network": "NetworkPage",
                 "time": "TimePage", "storage": "StoragePage", "startup": "StartupPage", "appearance": "AppearancePage",
                 "about": "AboutPage"}
        self.pages = {pid: classes[name] for pid, name in names.items()}
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        root.report_callback_exception = self._tk_callback_error
        root.bind_all("<Control-k>", self._focus_navigation_search)
        root.bind_all("<Control-K>", self._focus_navigation_search)
        root.bind_all("<Escape>", self._clear_navigation_search)
        root.bind_all("<MouseWheel>", lambda e: self._wheel(-1 if e.delta > 0 else 1, e))
        root.bind_all("<Button-4>", lambda e: self._wheel(-1, e))
        root.bind_all("<Button-5>", lambda e: self._wheel(1, e))
        self.build_shell()
        self.show(start)
        self.log(f"Ready on {os.uname().nodename} (kernel {os.uname().release}): {len(self.features)} hardware protections found. "
                 f"Privilege method: {self.broker.method() or 'none'}.")
        self._alert_badge_tick()
        if self.prefs.get("clipboard_guard"):                       # remembered from last time
            root.after(500, lambda: self.set_clipboard_guard(True))
        root.after(300, lambda: self.status.config(text=self.status.cget("text")))   # repaint after first map

    def _tk_callback_error(self, exc_type, exc_value, exc_tb):
        import traceback
        detail = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
        self.log(f"UI callback error: {exc_type.__name__}: {exc_value}")
        try:
            self.message("An interface action failed", f"The application stayed open. Details were written to the audit log.\n\n{exc_value}", "bad")
        except Exception:
            pass

    # ---------------------------------------------------------------- shell
    def build_shell(self):
        ui = self.ui
        C, px, font = ui.C, ui.px, ui.font
        self.root.title("IRONCLAD")
        self.root.configure(bg=C["bg"])
        self.root.geometry(f"{px(1120)}x{px(780)}")
        self.root.minsize(px(860), px(600))
        self.sidebar = ui.Sidebar(self.root, NAV, self.show)
        self.sidebar.pack(side="left", fill="y")
        main = tk.Frame(self.root, bg=C["bg"])
        main.pack(side="left", fill="both", expand=True)
        head = tk.Frame(main, bg=C["bg"])
        head.pack(fill="x", padx=px(28), pady=(px(22), px(6)))
        titles = tk.Frame(head, bg=C["bg"])
        titles.pack(side="left")
        self.title_lbl = tk.Label(titles, text="", font=font(18, True), bg=C["bg"], fg=C["text"], anchor="w")
        self.title_lbl.pack(anchor="w")
        self.sub_lbl = tk.Label(titles, text="", font=font(10), bg=C["bg"], fg=C["sub"], anchor="w")
        self.sub_lbl.pack(anchor="w")
        self.head_right = tk.Frame(head, bg=C["bg"])
        self.head_right.pack(side="right")
        foot = tk.Frame(main, bg=C["side"])
        foot.pack(fill="x", side="bottom")
        self.scroll = ui.ScrollFrame(main)
        self.scroll.pack(fill="both", expand=True, padx=(px(28), px(18)), pady=(px(8), 0))
        # pack the fixed-size widgets FIRST, then the flexible status text gets whatever space is left
        ui.Button(foot, "Audit log", self.show_log, "ghost", 9).pack(side="right", padx=px(12))
        self.pill = tk.Label(foot, font=font(8, True), padx=px(10), pady=px(3))
        self.pill.pack(side="right")
        self.status = tk.Label(foot, text="", font=font(9), bg=C["side"], fg=C["sub"], anchor="w", padx=px(28), pady=px(6))
        self.status.pack(side="left", fill="x", expand=True)
        self.update_pill()

    def update_pill(self):
        C, m = self.ui.C, self.broker.method()
        if m != "root" and not self.broker.installed():
            text, fg, bg = "DEV MODE: run install.sh", C["warn"], C["warn_bg"]
        elif m == "root":
            text, fg, bg = "ROOT SESSION", C["good"], C["good_bg"]
        elif m == "pkexec":
            text, fg, bg = "POLKIT READY", C["good"], C["good_bg"]
        elif m == "sudo":
            text, fg, bg = "SUDO FALLBACK (no polkit agent)", C["warn"], C["warn_bg"]
        else:
            text, fg, bg = "NO PRIVILEGE TOOL", C["bad"], C["bad_bg"]
        self.pill.config(text=text, fg=fg, bg=bg)

    def show(self, pid):
        pid = LEGACY_TABS.get(pid, pid)
        if pid not in self.pages:
            pid = "overview"
        if self.page:
            self.page.stop()
        for w in self.scroll.body.winfo_children():
            w.destroy()
        for w in self.head_right.winfo_children():
            w.destroy()
        self.current = pid
        self.page = self.pages[pid](self, self.scroll.body)
        self.title_lbl.config(text=self.page.title)
        self.sub_lbl.config(text=self.page.subtitle)
        self.sidebar.select(pid)
        self.page.build()
        self.scroll.to_top()

    def refresh(self):
        y = self.scroll.canvas.yview()[0]
        self.show(self.current)
        self.root.after(30, lambda: self.scroll.canvas.yview_moveto(y))

    def rebuild(self):
        """Theme or scale changed: rebuild the whole window."""
        cur = self.current
        if self.page:
            self.page.stop()
            self.page = None
        for w in self.root.winfo_children():
            w.destroy()
        self.ui.set_theme(self.prefs.get("theme", "dark"))
        self.ui.set_scale(self.root, self.prefs.get("scale") or self.ui.detect_scale())
        self.build_shell()
        self.show(cur)

    def _focus_navigation_search(self, _event=None):
        if hasattr(self, "sidebar") and self.sidebar.winfo_exists():
            self.sidebar.search.focus_set()
            self.sidebar.search.selection_range(0, "end")
        return "break"

    def _clear_navigation_search(self, _event=None):
        if hasattr(self, "sidebar") and self.sidebar.winfo_exists() and self.root.focus_get() == self.sidebar.search:
            self.sidebar.search_var.set("")
            self.sidebar.search.focus_set()
            return "break"

    def _wheel(self, units, event):
        if event.widget.winfo_class() in ("Listbox", "Text"):
            return
        self.scroll.scroll(units * 2)

    def _alert_badge_tick(self):
        import ironclad_engine as engine
        n = len(engine.open_alerts())
        self.sidebar.set_badge("threat", str(n) if n else "", "bad")
        self.root.after(10000, self._alert_badge_tick)

    # ---------------------------------------------------------------- messages
    def log(self, msg, show=True):
        self.recent.appendleft(f"{datetime.now():%H:%M:%S}  {msg}")
        if show:
            self.status.config(text=msg[:150])
        try:
            AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
            with open(AUDIT_LOG, "a") as fh:
                fh.write(f"{datetime.now().isoformat(timespec='seconds')} {msg}\n")
            os.chmod(str(AUDIT_LOG), 0o600)
        except OSError:
            pass

    def show_log(self):
        ui = self.ui
        d = tk.Toplevel(self.root)
        d.title("Audit log")
        d.configure(bg=ui.C["card"])
        text = tk.Text(d, width=110, height=26, font=ui.font(9, mono=True), bg=ui.C["bg"], fg=ui.C["text"], relief="flat", padx=12, pady=10)
        text.pack(fill="both", expand=True)
        text.insert("end", "\n".join(core.read(AUDIT_LOG).splitlines()[-300:]) or "Nothing logged yet.")
        text.see("end")
        text.configure(state="disabled")

    def confirm(self, title, text, ok="Continue", danger=False):
        return self.ui.confirm(self.root, title, text, ok=ok, danger=danger)

    def message(self, title, text, kind="info"):
        self.ui.message(self.root, title, text, kind)

    # ---------------------------------------------------------------- background work
    def run_async(self, fn, done):
        """Run fn() in a worker thread; poll a queue only while it runs; call done(result) on the Tk thread."""
        q = queue.Queue()

        def worker():
            try:
                q.put(fn())
            except Exception as exc:
                q.put({"ok": False, "error": str(exc), "warnings": [], "steps": [], "outputs": []})
        threading.Thread(target=worker, daemon=True).start()

        def poll():
            try:
                res = q.get_nowait()
            except queue.Empty:
                try:
                    self.root.after(100, poll)
                except tk.TclError:
                    return  # the user closed the window while the worker was running
                return
            done(res)
        poll()

    def run_plan(self, plan, on_ok=None, scope="apply", on_result=None, refresh=True):
        """Authenticate (if needed), run a plan through the validated helper in a thread, report the outcome."""
        if self.busy:
            self.log("Another operation is still running.")
            return
        if not plan:
            if refresh:
                self.refresh()
            return
        if self.broker.needs_password():
            pw = self.ui.ask_text(self.root, "Administrator password", "No polkit agent is running, so IRONCLAD uses sudo.\n"
                                  "Enter your password:", password=True, ok="Authenticate")
            if pw is None:
                self.log("Authorization cancelled.")
                return
            self.broker.set_password(pw)
            self.root.after(300_000, self.broker.forget)
        self.busy = True
        self.root.config(cursor="watch")
        self.log("Working... confirm in the system dialog if one appears.")

        def done(res):
            self.busy = False
            self.root.config(cursor="")
            self.update_pill()
            for step in res.get("steps", []):
                self.log("   " + step, show=False)
            for warn in res.get("warnings", []):
                self.log("Warning: " + warn)
            if res.get("auth_failed"):
                self.broker.forget()
                self.message("Authorization denied", "Incorrect password.", "bad")
            elif res.get("cancelled"):
                self.log("Authorization cancelled.")
            elif res.get("ok"):
                self.log(f"Done ({len(res.get('steps', []))} steps).")
                if on_result:
                    on_result(res)
                if on_ok:
                    on_ok()
            else:
                self.log(f"Error: {res.get('error')} (changes were rolled back)")
                self.message("That did not work", f"{res.get('error')}\n\nAll changes were rolled back.", "bad")
            if refresh:
                self.refresh()
        self.run_async(lambda: self.broker.apply(plan, scope), done)

    def with_memory(self, key, actions):
        """Add 'remember' (or 'forget' when you turned remembering off) so the choice survives reboot and sleep."""
        return actions + ([core.a_remember(key, actions)] if self.prefs.get("remember", True) else [core.a_forget(key)])

    def require_auth(self, reason, then):
        """Fingerprint if available, otherwise password. Runs then() only if identity is confirmed."""
        guard = self.guard
        method = guard.auth_method(self.broker)
        if method == "root":
            then()
            return

        def denied(msg="Identity not confirmed."):
            self.log(msg)
            self.message("Not confirmed", msg, "bad")

        def by_password():
            pw = self.ui.ask_text(self.root, "Confirm it is you", f"Enter your password to {reason}.", password=True, ok="Confirm")
            if pw is None:
                self.log("Authentication cancelled.")
                return
            self.run_async(lambda: guard.verify_password(pw),
                           lambda ok: then() if ok else denied("Incorrect password (or this account has no sudo rights)."))
        if method == "password":
            by_password()
            return
        self.log("Confirm with your fingerprint or password in the system dialog..." if method == "polkit"
                 else "Touch your fingerprint reader now (25 s). A password prompt follows if it fails.")

        def done(ok):
            if ok:
                self.log("Identity confirmed.")
                then()
            elif method == "fingerprint":
                by_password()
            else:
                denied()
        self.run_async(lambda: guard.run_auth(method, self.broker), done)

    # ---------------------------------------------------------------- hardware protections
    def toggle_feature(self, f):
        if not self.busy:
            self.apply_changes([(f, f.state().exposed)], interactive=True)

    def confirm_lock(self, f):
        users = core.processes_using(f.blocker_globs) if f.blocker_globs else []
        if users:
            names = ", ".join(f"{n} (pid {p})" for p, n in users)
            if not self.confirm("Device in use", f"These programs are using {f.title}:\n\n{names}\n\nAsk them to quit and lock it?", "Lock it"):
                return False
            for pid, _ in users:
                try:
                    os.kill(pid, signal.SIGTERM)
                except OSError:
                    pass
        warning = f.get_warning()
        return not warning or self.confirm("Before you lock this", warning)

    def apply_changes(self, changes, interactive):
        plan = []
        for f, lock in changes:
            if lock and interactive and not self.confirm_lock(f):
                continue
            if not f.needs_root:
                ok = f.apply_user(lock)
                self.log(f"{'Muted' if lock else 'Unmuted'}: {f.title}" if ok else f"Could not change {f.title}")
                continue
            plan += f.lock_plan() if lock else f.unlock_plan()
        names = ", ".join(f.title for f, _ in changes)
        self.run_plan(plan, on_ok=lambda: self.log(f"Applied: {names}"))
        if not plan:
            self.refresh()

    def apply_profile(self, name):
        ids = {f.id for f in self.features}
        if name == "Restore all":
            want, note = set(), "restore everything to normal"
        elif name == "Home":
            want, note = HOME_SET & ids, "Home profile: kernel hardening only"
        elif name == "Public Wi-Fi":
            want, note = PUBLIC_WIFI_SET & ids, "Public Wi-Fi profile"
        elif name == "Maximum":
            want, note = ids, "MAXIMUM lockdown (this also cuts Wi-Fi and Ethernet)"
        else:
            want, note = {f.id for f in self.features if not f.disruptive}, "lock everything that does not cut your connection"
        changes = [(f, f.id in want) for f in self.features if f.state().exposed == (f.id in want)]
        if not changes:
            self.log(f"Profile '{name}': nothing to change.")
            return
        listing = "\n".join(f"  {'Lock   ' if lock else 'Restore'}  {f.title}" for f, lock in changes)
        if self.confirm(f"Apply profile: {name}", f"This will {note}:\n\n{listing}"):
            self.apply_changes(changes, interactive=False)

    def show_briefing(self, f):
        self.message(f.title, f"WHAT THIS DOES\n{f.what}\n\nPOSSIBLE ATTACK\n{f.attack}\n\nPRACTICAL IMPACT\n{f.impact}")

    # ---------------------------------------------------------------- USB
    def usb_enroll(self, d):
        how = f"serial {d.serial}" if d.serial else "no serial number: it will be bound to this USB port"
        label = self.ui.ask_text(self.root, "Authorize forever", f"Give this device a name.\n({d.vid}:{d.pid}, {how})",
                                 initial=d.name[:40], ok="Authorize")
        if label is not None:
            self.run_plan(core.plan_usb_enroll(d, label), on_ok=lambda: self.log(f"{d.name} authorized forever"))

    def usb_enroll_all(self):
        devs = core.unenrolled_connected()
        if not devs:
            self.log("Every connected device is already authorized.")
            return
        listing = "\n".join(f"  - {d.name}  [{d.class_label}]" for d in devs)
        if self.confirm("Authorize all connected devices?", f"These devices will be authorized forever:\n\n{listing}\n\n"
                        "Only do this if you recognise every one of them.", "Authorize all"):
            plan = []
            for d in devs:
                plan += [core.a_device_enroll(d.bus_path, d.name[:40]), core.a_sysfs(f"{d.sysfs}/authorized", "1")]
            self.run_plan(plan + [core.RELOAD_UDEV], on_ok=lambda: self.log(f"{len(devs)} devices authorized forever"))

    # ---------------------------------------------------------------- clipboard guard
    def set_clipboard_guard(self, on):
        self.clip_on = on
        self.prefs["clipboard_guard"] = on
        self.settings.save_ui(self.prefs)
        if self.clip_job:
            self.root.after_cancel(self.clip_job)
            self.clip_job = None
        self.log("Clipboard guard " + ("on (checks every 2 s)." if on else "off."))
        if on:
            self._clip_tick()

    def _clip_tick(self):
        if not self.clip_on:
            return
        try:
            text = self.root.clipboard_get()
        except tk.TclError:
            text = self.guard.read_clipboard_external()
        res = self.clip_guard.inspect(text)
        if res and res["verdict"] == "high":
            try:
                self.root.clipboard_clear()
            except tk.TclError:
                pass
            self.guard.clear_clipboard_external()
            self.log("Clipboard blocked: " + res["findings"][0]["why"])
            preview = res["text"][:200].replace("\n", " ↵ ")
            reasons = "\n".join("• " + f["why"] for f in res["findings"])
            if self.confirm("Dangerous clipboard content blocked", f"“{preview}”\n\n{reasons}\n\nIt was removed from your clipboard. "
                            "Releasing it needs your fingerprint or password.", ok="Release…", danger=True):
                self.require_auth("release the blocked clipboard text", self._release_clip)
        elif res:
            self.log("Clipboard notice: " + "; ".join(f["why"] for f in res["findings"]))
        self.clip_job = self.root.after(2000, self._clip_tick)

    def _release_clip(self):
        text = self.clip_guard.release()
        if text:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            self.log("Blocked clipboard text released after authentication.")

    # ---------------------------------------------------------------- manual scans
    def start_scan(self, mode):
        guard, job = self.guard, self.scan
        if job["running"]:
            self.log("A scan is already running.")
            return
        sc = guard.Scanner(on_progress=lambda n, d: job.update(files=n))
        job.update(running=True, mode=mode, scanner=sc, findings=sc.findings, files=0)
        self.log(f"{mode} scan started at the lowest priority.")

        def done(_r):
            job.update(running=False, findings=sorted(sc.findings, key=lambda f: -guard.SEVERITY_ORDER[f["severity"]]), files=sc.files)
            self.log(f"Scan finished: {sc.files:,} files checked, {len(sc.findings)} findings.")
        self.run_async(lambda: sc.run(mode), done)

    def start_clamav(self):
        guard, job = self.guard, self.scan
        if job["running"]:
            return
        sc = guard.Scanner()
        job.update(running=True, mode="clamav", scanner=sc, findings=sc.findings, files=0)
        self.log("ClamAV scan of your home folder started.")

        def work():
            guard.run_clamav([guard.HOME], lambda path, sig: sc.add(path, "high", "clamav:" + sig, "ClamAV signature match: " + sig), sc.stop)

        def done(_r):
            job.update(running=False, findings=list(sc.findings))
            self.log(f"ClamAV finished: {len(sc.findings)} infected files.")
        self.run_async(work, done)

    def stop_scan(self):
        sc = self.scan["scanner"]
        if self.scan["running"] and sc:
            sc.stop.set()
            self.log("Stopping scan...")

    def quarantine_finding(self, f):
        def go():
            try:
                self.guard.quarantine_file(f["path"], f"{f['rule']}: {f['why']}")
                self.scan["findings"] = [x for x in self.scan["findings"] if x is not f]
                self.log(f"Quarantined {f['path']}")
            except (OSError, ValueError) as exc:
                self.message("Quarantine failed", str(exc), "bad")
            self.refresh()
        self.require_auth(f"quarantine {os.path.basename(f['path'])}", go)

    def ignore_finding(self, f):
        def go():
            self.guard.add_ignore(f["path"])
            self.scan["findings"] = [x for x in self.scan["findings"] if x is not f]
            self.log(f"Ignoring {f['path']} from now on.")
            self.refresh()
        self.require_auth("ignore this finding", go)

    def quarantine_action(self, qid, action):
        def go():
            try:
                if action == "restore":
                    self.log("Restored to " + self.guard.restore_quarantined(qid))
                else:
                    self.guard.delete_quarantined(qid)
                    self.log("Deleted quarantined item.")
            except (OSError, KeyError) as exc:
                self.message("Quarantine", str(exc), "bad")
            self.refresh()
        self.require_auth(f"{action} a quarantined file", go)

    # ---------------------------------------------------------------- real-time alerts
    def authorize_all(self):
        """One click, ONE authentication: trust every open alert and scan finding (hundreds are fine)."""
        import ironclad_engine as engine
        import ironclad_waybar as waybar
        alerts = engine.open_alerts()
        findings = list(self.scan["findings"])
        paths = {x["path"] for x in alerts} | {f["path"] for f in findings}
        if not paths:
            return

        def go():
            try:
                known = self.guard.load_ignore()
                known.update(paths)
                self.guard._save_json(self.guard.IGNORE_FILE, sorted(known))
                ids = {x["id"] for x in alerts}
                every = engine.load_alerts()
                for x in every:                      # one read + one write for all of them
                    if x.get("id") in ids:
                        x["status"] = "dismissed"
                self.guard._save_json(engine.ALERTS_FILE, every)
                self.scan["findings"] = [x for x in self.scan["findings"] if x["path"] not in paths]
                waybar.poke_waybar()
                self.log(f"Authorized {len(paths):,} item(s).")
            except (OSError, KeyError, ValueError) as exc:
                self.message("Could not authorize", str(exc), "bad")
            self.refresh()
        self.require_auth(f"authorize all {len(paths):,} pending items", go)

    def alert_action(self, alert, action):
        import ironclad_engine as engine
        import ironclad_waybar as waybar

        def go():
            try:
                if action == "quarantine":
                    qid = self.guard.quarantine_file(alert["path"], f"{alert['rule']}: {alert['why']}")
                    engine.update_alert(alert["id"], action="quarantined", qid=qid)
                elif action == "restore":
                    self.guard.restore_quarantined(alert["qid"])
                    engine.update_alert(alert["id"], status="dismissed")
                else:
                    engine.update_alert(alert["id"], status="dismissed")
                waybar.poke_waybar()
                self.log(f"Alert {action}: {os.path.basename(alert['path'])}")
            except (OSError, KeyError, ValueError) as exc:
                self.message("Could not do that", str(exc), "bad")
            self.refresh()
        self.require_auth(f"{action} this alert", go)

    # ---------------------------------------------------------------- report
    def export_report(self):
        from tkinter import filedialog
        path = filedialog.asksaveasfilename(parent=self.root, title="Export report", defaultextension=".txt",
                                            initialfile=f"ironclad-report-{datetime.now():%Y%m%d-%H%M%S}.txt")
        if not path:
            return
        lines = ["IRONCLAD REPORT", datetime.now().isoformat(timespec="seconds"), ""] + [f"{k}: {v}" for k, v in self.settings.system_info()]
        lines += ["", "== PROTECTIONS =="]
        for f in self.features:
            s = f.state()
            lines.append(f"[{'EXPOSED' if s.exposed else ('BOOT-LOCKED' if s.persisted else 'SHIELDED'):<11}] {f.title}")
        lines += ["", "== POSTURE =="] + [f"[{c['level'].upper():<4}] {c['title']}: {c['detail']}" for c in self.posture]
        try:
            Path(path).write_text("\n".join(lines) + "\n")
            self.log(f"Report exported: {os.path.basename(path)}")
        except OSError as exc:
            self.message("Export failed", str(exc), "bad")

    def on_close(self):
        if self.clip_job:
            self.root.after_cancel(self.clip_job)
        if self.scan["scanner"]:
            self.scan["scanner"].stop.set()
        if self.page:
            self.page.stop()
        self.root.destroy()


def _gtk_ready() -> bool:
    """True when GTK 4 + PyGObject can be imported and a graphical session exists (cheap: no window is created)."""
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return False
    try:
        import gi
        gi.require_version("Gtk", "4.0")
        from gi.repository import Gtk  # noqa: F401
        return True
    except Exception:
        return False


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if "--doctor" in argv:
        return doctor()
    if "--hardware" in argv:
        import ironclad_hardware
        return ironclad_hardware.main()
    if "--gtk" in argv:
        import ironclad_gtk
        return ironclad_gtk.main([a for a in argv if a != "--gtk"])
    if "--tk" not in argv and _gtk_ready():
        # v12.16: the GTK interface is the default whenever GTK 4 and PyGObject are installed.
        # Use  ironclad --tk  for the legacy Tk interface; it is also the automatic fallback.
        try:
            import ironclad_gtk
            return ironclad_gtk.main([a for a in argv if a != "--tk"])
        except Exception as exc:
            print(f"GTK interface unavailable ({type(exc).__name__}: {exc}); starting the legacy interface.", file=sys.stderr)
    argv = [a for a in argv if a != "--tk"]
    if "--setup-user" in argv or "--remove-user" in argv:
        import ironclad_watch
        print("\n".join(ironclad_watch.setup_user() if "--setup-user" in argv else ironclad_watch.remove_user()))
        return 0
    if tk is None:
        sys.exit("Tkinter is missing. Install your distro's tkinter package (Arch: tk, Debian/Ubuntu: python3-tk, "
                 "Fedora: python3-tkinter), or run:  sudo sh install.sh --install-deps")
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        print("IRONCLAD needs a graphical session. No DISPLAY or WAYLAND_DISPLAY is available.\n"
              "TTY diagnostics: run 'python3 ironclad_gui.py --doctor' or use the backend CLI.", file=sys.stderr)
        return 2
    start = argv[argv.index("--tab") + 1] if "--tab" in argv and argv.index("--tab") + 1 < len(argv) else "overview"
    try:
        root = tk.Tk(className="Ironclad")
        IroncladApp(root, start)
        root.mainloop()
    except tk.TclError as exc:
        print(f"IRONCLAD could not initialise its graphical interface: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
