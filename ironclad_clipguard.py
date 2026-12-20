#!/usr/bin/env python3
"""IRONCLAD clipboard guard (v12.19): stops a dangerous command from reaching your terminal.

    ironclad_clipguard.py run         the background guard (started for you by `ironclad --setup-user`)
    ironclad_clipguard.py status      what it is doing
    ironclad_clipguard.py enable | disable
    ironclad_clipguard.py setup-user | remove-user

How it works
  * Event driven on Wayland (wl-paste --watch, zero polling) and a light 1-second check on X11 (xclip / xsel).
  * When a copied text contains a HIGH-risk command (ironclad_guard.analyze_text), the clipboard is put back to the last
    safe thing you copied (or emptied), so pasting cannot run it, and a window explains what was blocked.
  * Authorize : the text goes back on the clipboard and is trusted for `authorize_minutes` (default 10). When that time is
                over and it is still on the clipboard, it is flagged and swapped out again.
  * Remove    : the harmful text is dropped; your last safe clipboard entry stays. Closing the window or ignoring it for
                `popup_timeout` seconds counts as Remove. The harmful text stays blocked every time you copy it until authorized.
Limits: GNOME on Wayland does not let background programs read the clipboard, so the guard cannot run there; the PRIMARY
(middle-click) selection and images are not checked.
"""
from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
import queue
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import ironclad_guard as guard

CACHE = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "ironclad"
STATUS_FILE = CACHE / "clipguard.json"
CONF_FILE = guard.CONFIG_DIR / "clipguard.json"
UNIT = "ironclad-clipguard.service"
DEFAULTS = {"enabled": True, "authorize_minutes": 10, "block_medium": False, "popup_timeout": 60}
MAX_TEXT = 200_000
PRINTER = "import sys,base64;print(base64.b64encode(sys.stdin.buffer.read()).decode(),flush=True)"


def load_conf() -> Dict[str, Any]:
    conf = dict(DEFAULTS)
    try:
        raw = json.loads(CONF_FILE.read_text())
        if isinstance(raw, dict):
            conf.update(raw)
    except (OSError, ValueError):
        pass

    def num(key, lo, hi):
        try:
            conf[key] = max(lo, min(hi, int(conf[key])))
        except (TypeError, ValueError, OverflowError):
            conf[key] = DEFAULTS[key]
    num("authorize_minutes", 1, 240)
    num("popup_timeout", 10, 600)
    conf["enabled"] = conf.get("enabled", True) is not False
    conf["block_medium"] = conf.get("block_medium", False) is True
    return conf


def save_conf(conf: Dict[str, Any]) -> None:
    guard._save_json(CONF_FILE, conf, mode=0o600)


# ---------------------------------------------------------------------------------------------- policy (no I/O)
class Policy:
    """Decides what to do with each clipboard text. Pure logic: the clock and the analyser can be replaced in tests."""

    def __init__(self, conf: Optional[Dict[str, Any]] = None, analyze: Callable = guard.analyze_text,
                 clock: Callable[[], float] = time.time):
        self.conf = conf or dict(DEFAULTS)
        self.analyze, self.clock = analyze, clock
        self.last_safe: Optional[str] = None
        self.auth: Dict[str, float] = {}

    @staticmethod
    def key(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()

    def blocking(self, text: str) -> List[Dict[str, str]]:
        found = self.analyze(text, clipboard=True)
        if self.conf.get("block_medium"):
            return found
        return [f for f in found if f["severity"] == "high"]

    def on_text(self, text: Optional[str]) -> Dict[str, Any]:
        if not text or not text.strip():
            return {"action": "none"}
        findings = self.blocking(text)
        if not findings:
            self.last_safe = text
            return {"action": "none"}
        k = self.key(text)
        exp = self.auth.get(k)
        if exp and exp > self.clock():
            return {"action": "allow", "expires": exp}
        self.auth.pop(k, None)
        return {"action": "block", "text": text, "findings": findings, "key": k, "restore": self.last_safe,
                "expired": bool(exp)}

    def authorize(self, text: str) -> float:
        exp = self.clock() + int(self.conf.get("authorize_minutes", 10)) * 60
        self.auth[self.key(text)] = exp
        return exp

    def remove(self, text: str) -> Optional[str]:
        self.auth.pop(self.key(text), None)
        return self.last_safe

    def next_expiry(self) -> Optional[float]:
        now = self.clock()
        live = [e for e in self.auth.values() if e > now]
        return min(live) if live else None

    def prune(self) -> None:
        now = self.clock()
        self.auth = {k: e for k, e in self.auth.items() if e > now}


# ---------------------------------------------------------------------------------------------- clipboard backends
class Backend:
    name = "none"

    def read(self) -> str:
        return ""

    def write(self, text: Optional[str]) -> None:
        pass

    def watch(self, callback: Callable[[str], None], stop: threading.Event) -> None:
        raise NotImplementedError


def _decode(data: bytes) -> str:
    return data[:MAX_TEXT].decode("utf-8", "replace") if data else ""


class WaylandBackend(Backend):
    name = "wl-clipboard"

    def read(self):
        try:
            p = subprocess.run(["wl-paste", "-n", "--type", "text"], capture_output=True, timeout=2)
            return _decode(p.stdout) if p.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            return ""

    def write(self, text):
        try:
            if text:
                subprocess.run(["wl-copy"], input=text.encode(), timeout=3, capture_output=True)
            else:
                subprocess.run(["wl-copy", "--clear"], timeout=3, capture_output=True)
        except (OSError, subprocess.SubprocessError):
            pass

    def watch(self, callback, stop):
        proc = subprocess.Popen(["wl-paste", "--type", "text", "--watch", sys.executable, "-c", PRINTER],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        try:
            for line in proc.stdout:
                if stop.is_set():
                    break
                try:
                    callback(_decode(base64.b64decode(line.strip())))
                except ValueError:
                    continue
        finally:
            if proc.poll() is None:
                proc.terminate()


class XBackend(Backend):
    def __init__(self, which: Callable = shutil.which):
        self.cmd_r = ["xclip", "-selection", "clipboard", "-o"] if which("xclip") else ["xsel", "-ob"]
        self.cmd_w = ["xclip", "-selection", "clipboard", "-i"] if which("xclip") else ["xsel", "-ib"]
        self.name = self.cmd_r[0]

    def read(self):
        try:
            p = subprocess.run(self.cmd_r, capture_output=True, timeout=2)
            return _decode(p.stdout) if p.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            return ""

    def write(self, text):
        try:
            subprocess.run(self.cmd_w, input=(text or "").encode(), timeout=3, capture_output=True)
        except (OSError, subprocess.SubprocessError):
            pass

    def watch(self, callback, stop):
        last = None
        while not stop.wait(1.0):
            cur = self.read()
            if cur != last:
                last = cur
                callback(cur)


def pick_backend(env: Optional[Dict[str, str]] = None, which: Callable = shutil.which) -> Optional[Backend]:
    env = os.environ if env is None else env
    if env.get("WAYLAND_DISPLAY") and which("wl-paste") and which("wl-copy"):
        try:                                        # compositors without the data-control protocol (GNOME) refuse
            p = subprocess.run(["wl-paste", "-n", "--type", "text"], capture_output=True, text=True, timeout=3)
            err = (p.stderr or "").lower()
            if p.returncode == 0 or not any(w in err for w in ("protocol", "not supported", "support", "compositor")):
                return WaylandBackend()
        except (OSError, subprocess.SubprocessError):
            pass
    if env.get("DISPLAY") and (which("xclip") or which("xsel")):
        return XBackend(which)
    return None


# ---------------------------------------------------------------------------------------------- popup
def show_popup(payload: Dict[str, Any]) -> str:
    """Runs in a child process (`popup`); returns 'authorize' or 'remove'."""
    text = payload["text"]
    why = payload.get("why", [])
    minutes = payload.get("minutes", 10)
    result = {"v": "remove"}
    try:
        import gi
        gi.require_version("Gtk", "4.0")
        from gi.repository import Gio, GLib, Gtk
    except (ImportError, ValueError):
        gi = None
    if gi is not None:
        app = Gtk.Application(application_id="org.ironclad.clipguard", flags=Gio.ApplicationFlags.NON_UNIQUE)

        def activate(a):
            win = Gtk.ApplicationWindow(application=a, title="IRONCLAD blocked a dangerous command", default_width=560)
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, margin_top=14, margin_bottom=14, margin_start=16, margin_end=16)
            title = Gtk.Label(label="A copied command looks dangerous", xalign=0)
            title.add_css_class("title-3")
            box.append(title)
            if payload.get("expired"):
                box.append(Gtk.Label(label="Your authorization ran out, so it was blocked again.", xalign=0, wrap=True))
            for w in why[:4]:
                box.append(Gtk.Label(label="• " + w, xalign=0, wrap=True))
            box.append(Gtk.Label(label="Your clipboard was restored to the last safe thing you copied.", xalign=0, wrap=True))
            tv = Gtk.TextView(editable=False, cursor_visible=False, monospace=True, wrap_mode=Gtk.WrapMode.WORD_CHAR)
            tv.get_buffer().set_text(text[:2000] + ("…" if len(text) > 2000 else ""))
            sc = Gtk.ScrolledWindow(min_content_height=90, max_content_height=220, propagate_natural_height=True)
            sc.set_child(tv)
            box.append(sc)
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8, halign=Gtk.Align.END)
            rm = Gtk.Button(label="Remove")
            rm.add_css_class("suggested-action")
            au = Gtk.Button(label=f"Authorize for {minutes} min")
            au.add_css_class("destructive-action")

            def done(v):
                result["v"] = v
                win.close()
            rm.connect("clicked", lambda *_: done("remove"))
            au.connect("clicked", lambda *_: done("authorize"))
            row.append(rm)
            row.append(au)
            box.append(row)
            win.set_child(box)
            win.present()
            rm.grab_focus()                                       # the safe choice is the default
            GLib.timeout_add_seconds(int(payload.get("timeout", 60)), lambda: (win.close(), False)[1])
        app.connect("activate", activate)
        app.run([])
        return result["v"]
    for cmd in (["zenity", "--question", "--title=IRONCLAD blocked a dangerous command", "--ok-label=Remove",
                 f"--cancel-label=Authorize for {minutes} min", "--timeout=" + str(payload.get("timeout", 60)),
                 "--text=" + "A copied command looks dangerous:\n\n" + "\n".join(why[:3]) + "\n\n" + text[:400]],):
        if shutil.which(cmd[0]):
            rc = subprocess.run(cmd, capture_output=True).returncode
            return "authorize" if rc == 1 else "remove"      # zenity: 0 = OK (Remove), 1 = Cancel (Authorize), 5 = timeout
    return "remove"


# ---------------------------------------------------------------------------------------------- daemon
class Guard:
    def __init__(self, backend: Backend, conf: Dict[str, Any], popup: Optional[Callable] = None):
        self.backend, self.conf = backend, conf
        self.policy = Policy(conf)
        self.popup = popup or self._popup_process
        self.stop = threading.Event()
        self.lock = threading.RLock()
        self.jobs: "queue.Queue" = queue.Queue()
        self.pending = set()                               # blocked texts still waiting for an answer
        self.blocked = self.authorized = 0
        self.last_block = 0
        self.timer: Optional[threading.Timer] = None

    # called for every clipboard text, from the watch thread
    def handle(self, text: str) -> None:
        with self.lock:
            res = self.policy.on_text(text)
            if res["action"] != "block" or res["key"] in self.pending:
                return
            self.pending.add(res["key"])
            self.backend.write(res["restore"])            # swap it out first: nothing can paste it any more
            self.blocked += 1
            self.last_block = int(time.time())
            self.flush_status()
            self.jobs.put(res)

    def _popup_process(self, res: Dict[str, Any]) -> str:
        payload = {"text": res["text"], "why": sorted({f["why"] for f in res["findings"]}),
                   "minutes": self.conf["authorize_minutes"], "expired": res.get("expired"), "timeout": self.conf["popup_timeout"]}
        try:
            p = subprocess.run([sys.executable, os.path.realpath(__file__), "popup"], input=json.dumps(payload), text=True,
                               capture_output=True, timeout=self.conf["popup_timeout"] + 15)
            return "authorize" if p.stdout.strip() == "authorize" else "remove"
        except (OSError, subprocess.SubprocessError):
            return "remove"

    def worker(self) -> None:
        while not self.stop.is_set():
            try:
                res = self.jobs.get(timeout=0.5)
            except queue.Empty:
                continue
            answer = self.popup(res)
            with self.lock:
                self.pending.discard(res["key"])
                if answer == "authorize":
                    exp = self.policy.authorize(res["text"])
                    self.authorized += 1
                    self.backend.write(res["text"])
                    self._arm(exp)
                else:
                    self.backend.write(self.policy.remove(res["text"]))
                self.flush_status()

    def _arm(self, exp: float) -> None:
        if self.timer:
            self.timer.cancel()
        self.timer = threading.Timer(max(0.5, exp - self.policy.clock() + 0.5), self.recheck)
        self.timer.daemon = True
        self.timer.start()

    def recheck(self) -> None:
        """An authorization ran out: if the text is still on the clipboard it is flagged again."""
        cur = self.backend.read()
        if cur:
            self.handle(cur)                                # still holds the expired text: blocked again
        self.policy.prune()
        nxt = self.policy.next_expiry()
        if nxt:
            self._arm(nxt)

    def flush_status(self, alive: bool = True) -> None:
        try:
            guard._save_json(STATUS_FILE, {"pid": os.getpid() if alive else 0, "backend": self.backend.name, "blocked": self.blocked,
                                           "authorized": self.authorized, "last_block": self.last_block, "time": int(time.time()),
                                           "authorize_minutes": self.conf["authorize_minutes"]})
        except OSError:
            pass

    def run(self) -> int:
        threading.Thread(target=self.worker, daemon=True).start()
        self.flush_status()
        initial = self.backend.read()                      # whatever is already on the clipboard when we start
        if initial:
            self.handle(initial)
        try:
            self.backend.watch(self.handle, self.stop)
        finally:
            self.flush_status(alive=False)
        return 0


def run_daemon() -> int:
    conf = load_conf()
    if not conf["enabled"]:
        print("clipboard guard is disabled (ironclad_clipguard.py enable)")
        return 0
    CACHE.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock = open(str(CACHE / "clipguard.lock"), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("another clipboard guard is already running")
        return 1
    try:
        os.nice(10)
    except OSError:
        pass
    backend = pick_backend()
    if backend is None:
        print("no usable clipboard tool: install wl-clipboard (Wayland) or xclip (X11); GNOME on Wayland is not supported")
        return 2
    g = Guard(backend, conf)
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: (g.stop.set(), sys.exit(0)))
    print(f"clipboard guard running ({backend.name})", flush=True)
    return g.run()


# ---------------------------------------------------------------------------------------------- user setup
def unit_text() -> str:
    return ("[Unit]\nDescription=IRONCLAD clipboard guard\nPartOf=graphical-session.target\nAfter=graphical-session.target\n\n"
            f"[Service]\nExecStart={sys.executable} {os.path.realpath(__file__)} run\nRestart=on-failure\nRestartSec=5\nNice=10\n\n"
            "[Install]\nWantedBy=graphical-session.target\n")


def autostart_path() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "autostart" / "ironclad-clipguard.desktop"


def setup() -> List[str]:
    msgs: List[str] = []
    if not CONF_FILE.exists():
        save_conf(dict(DEFAULTS))
    me = f"{sys.executable} {os.path.realpath(__file__)} run"
    auto = autostart_path()
    auto.parent.mkdir(parents=True, exist_ok=True)
    auto.write_text("[Desktop Entry]\nType=Application\nName=IRONCLAD clipboard guard\n"
                    f"Exec={me}\nX-GNOME-Autostart-enabled=true\nNoDisplay=true\n")
    msgs.append("Clipboard guard: autostart entry installed.")
    if os.environ.get("HYPRLAND_INSTANCE_SIGNATURE"):
        msgs.append(f"Hyprland does not run autostart entries by itself. Add this line to hyprland.conf:  exec-once = {me}")
    if (os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DISPLAY")) and pick_backend() is not None:
        subprocess.Popen([sys.executable, os.path.realpath(__file__), "run"], start_new_session=True,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        msgs.append("Clipboard guard started.")
    elif not (shutil.which("wl-paste") or shutil.which("xclip") or shutil.which("xsel")):
        msgs.append("Clipboard guard needs wl-clipboard (Wayland) or xclip (X11): install one and run setup again.")
    return msgs


def remove() -> List[str]:
    try:
        autostart_path().unlink()
    except OSError:
        pass
    try:
        pid = int(json.loads(STATUS_FILE.read_text()).get("pid", 0))
        if pid > 0:
            os.kill(pid, signal.SIGTERM)
    except (OSError, ValueError, TypeError):
        pass
    return ["Clipboard guard removed."]


def main(argv: List[str]) -> int:
    cmd = argv[1] if len(argv) > 1 else "status"
    if cmd == "run":
        return run_daemon()
    if cmd == "popup":
        print(show_popup(json.loads(sys.stdin.read())))
        return 0
    if cmd in ("enable", "disable"):
        conf = load_conf()
        conf["enabled"] = cmd == "enable"
        save_conf(conf)
        print(f"clipboard guard {cmd}d (takes effect when it next starts)")
        return 0
    if cmd == "setup-user":
        print("\n".join(setup()))
        return 0
    if cmd == "remove-user":
        print("\n".join(remove()))
        return 0
    try:
        print(json.dumps(json.loads(STATUS_FILE.read_text()), indent=2))
    except (OSError, ValueError):
        print("{}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
