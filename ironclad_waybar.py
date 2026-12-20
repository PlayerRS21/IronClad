#!/usr/bin/env python3
"""
ironclad_waybar.py - Waybar integration for IRONCLAD

    ironclad_waybar.py status      -> JSON for the Waybar custom module (Waybar runs this)
    ironclad_waybar.py install     -> add the module + CSS to YOUR Waybar config (with a backup)
    ironclad_waybar.py uninstall   -> remove exactly what install added
    ironclad_waybar.py snippet     -> print the config block, change nothing

HOW THE BAR STAYS CURRENT WITHOUT POLLING
  The watcher sends a real-time signal (pkill -RTMIN+N waybar) the moment it raises or clears an alert, and
  Waybar re-runs `status` on that signal. A slow 120 s refresh additionally notices if the watcher has died.

SAFETY OF THE CONFIG EDIT
  * your config is backed up once (config.ironclad-backup-<time>);
  * everything we add sits between IRONCLAD-BEGIN / IRONCLAD-END comment markers (JSONC allows comments);
  * after editing we parse the result; if it is not valid JSON we restore your original untouched;
  * uninstall removes exactly the marked pieces, leaving the rest of your file byte-for-byte as it was.
This file's `status` command only imports json/os/html so it starts in a few milliseconds.
"""
import html
import json
import os
import re
import sys
import time

HOME = os.path.expanduser("~")
CONFIG_HOME = os.environ.get("XDG_CONFIG_HOME", os.path.join(HOME, ".config"))
CACHE_HOME = os.environ.get("XDG_CACHE_HOME", os.path.join(HOME, ".cache"))
WAYBAR_DIR = os.path.join(CONFIG_HOME, "waybar")
IC_CONFIG = os.path.join(CONFIG_HOME, "ironclad", "waybar.json")
STATUS_FILE = os.path.join(CACHE_HOME, "ironclad", "status.json")
ALERTS_FILE = os.path.join(CACHE_HOME, "ironclad", "alerts.json")
HERE = os.path.dirname(os.path.realpath(__file__))
BEGIN, END = "// IRONCLAD-BEGIN", "// IRONCLAD-END"
INLINE = '/* IRONCLAD */ "custom/ironclad",'
CSS_NAME = "ironclad.css"
IMPORT_LINE = '@import "ironclad.css"; /* IRONCLAD */\n'


# ==========================================================================
# 1. STATUS (what Waybar displays)
# ==========================================================================
def _load(path, default):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def _pid_alive(pid):
    try:
        os.kill(int(pid), 0)
        return True
    except (OSError, ValueError, TypeError):
        return False


def status():
    st = _load(STATUS_FILE, {})
    alerts = [a for a in _load(ALERTS_FILE, []) if a.get("status") != "dismissed"]
    running = _pid_alive(st.get("pid"))
    sev = {"high": 3, "medium": 2, "low": 1}
    if alerts:
        top = max(alerts, key=lambda a: (sev.get(a.get("severity"), 0), a.get("time", 0)))
        lines = [f"{len(alerts)} security alert(s)"]
        for a in sorted(alerts, key=lambda a: -a.get("time", 0))[:5]:
            lines.append(f"[{a['severity'].upper()}] {a['rule']}: {html.escape(os.path.basename(a['path']))} ({a['action']})")
        lines.append("")
        lines.append("Click to review and act (fingerprint/password required)")
        return {"text": f"⚠ {len(alerts)}", "alt": "alert", "class": "alert", "tooltip": "\n".join(lines),
                "percentage": 100 if top.get("severity") == "high" else 60}
    if not running:
        return {"text": "⛨ off", "alt": "off", "class": "off",
                "tooltip": "IRONCLAD real-time protection is NOT running.\nStart it with: systemctl --user start ironclad-watch"}
    tip = [f"IRONCLAD protection active", f"Known-bad hashes: {st.get('signatures', 0):,}",
           f"ClamAV: {'connected' if st.get('clamd') else 'not running (hash + heuristics only)'}",
           f"Watching {st.get('watches', 0):,} folders (limit {st.get('watch_limit', 0):,})",
           f"Files checked: {st.get('files_checked', 0):,}"]
    return {"text": "⛨", "alt": "ok", "class": "ok", "tooltip": "\n".join(tip), "percentage": 0}


# ==========================================================================
# 2. CONFIG EDITING
# ==========================================================================
def find_config():
    for name in ("config.jsonc", "config", "config.json"):
        p = os.path.join(WAYBAR_DIR, name)
        if os.path.isfile(p):
            return p
    return None


def strip_jsonc(text):
    """Remove // and /* */ comments (outside strings) and trailing commas, so json.loads can validate."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 1
        else:
            out.append(c)
        i += 1
    return re.sub(r",(\s*[\]}])", r"\1", "".join(out))


def first_brace(text):
    """Index of the first '{' that is outside comments and strings."""
    i, n, in_str = 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            if c == "\\":
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 1
        elif c == "{":
            return i
        i += 1
    return -1


def pick_signal(text):
    """A real-time signal number no other module of yours uses (Waybar: SIGRTMIN+N)."""
    used = {int(x) for x in re.findall(r'"signal"\s*:\s*(\d+)', strip_jsonc(text))}
    saved = _load(IC_CONFIG, {}).get("signal")
    if saved and saved not in used - {saved}:
        return saved
    return next(n for n in range(9, 31) if n not in used)


def module_block(signal):
    py = sys.executable or "/usr/bin/python3"
    launcher = "/usr/local/bin/ironclad" if os.path.exists("/usr/local/bin/ironclad") else os.path.join(HOME, ".local/bin/ironclad")
    return (f'  {BEGIN} (managed block; removed by the IRONCLAD uninstaller)\n'
            f'  "custom/ironclad": {{\n'
            f'    "exec": "{py} {os.path.join(HERE, "ironclad_waybar.py")} status",\n'
            f'    "return-type": "json",\n'
            f'    "format": "{{}}",\n'
            f'    "interval": 120,\n'
            f'    "signal": {signal},\n'
            f'    "tooltip": true,\n'
            f'    "on-click": "{launcher} --tab SECURITY"\n'
            f'  }},\n'
            f'  {END}\n')


CSS = """/* IRONCLAD Waybar module (managed file) */
#custom-ironclad { padding: 0 10px; }
#custom-ironclad.ok { color: #10B981; }
#custom-ironclad.off { color: #8A99B5; }
@keyframes ironclad-blink { to { background-color: #ffffff; color: #000000; } }
#custom-ironclad.alert {
    background-color: #F43F5E;
    color: #ffffff;
    animation-name: ironclad-blink;
    animation-duration: 1s;
    animation-timing-function: steps(12);
    animation-iteration-count: infinite;
    animation-direction: alternate;
}
"""


def patch_text(text, signal):
    """Return the config text with the IRONCLAD module added (idempotent). Raises ValueError if impossible."""
    text = remove_text(text)                       # refresh instead of duplicating
    brace = first_brace(text)
    if brace < 0:
        raise ValueError("no top-level '{' found in the Waybar config")
    text = text[:brace + 1] + "\n" + module_block(signal) + text[brace + 1:]
    for key in ("modules-right", "modules-center", "modules-left"):
        m = re.search(r'"' + key + r'"\s*:\s*\[', text)
        if m:
            return text[:m.end()] + " " + INLINE + text[m.end():]
    raise ValueError("no modules-right/center/left list found")


def remove_text(text):
    text = re.sub(r"\n?[ \t]*" + re.escape(BEGIN) + r".*?" + re.escape(END) + r"[ \t]*\n?", "", text, flags=re.S)
    text = text.replace(" " + INLINE, "").replace(INLINE, "")
    return text


def install(config_path=None):
    """Returns (ok, messages)."""
    msgs = []
    cfg = config_path or find_config()
    if not cfg:
        return False, [f"No Waybar config found in {WAYBAR_DIR}. Use 'snippet' and add it by hand."]
    original = open(cfg).read()
    try:
        signal = pick_signal(original)
        new = patch_text(original, signal)
        json.loads(strip_jsonc(new))               # must still be valid
    except (ValueError, StopIteration) as exc:
        return False, [f"Could not edit {cfg} safely ({exc}). Nothing changed. Run 'snippet' and add it by hand."]
    if "IRONCLAD-BEGIN" not in original:
        backup = f"{cfg}.ironclad-backup-{time.strftime('%Y%m%d-%H%M%S')}"
        with open(backup, "w") as fh:
            fh.write(original)
        msgs.append(f"Backup of your config: {backup}")
    with open(cfg, "w") as fh:
        fh.write(new)
    os.makedirs(os.path.dirname(IC_CONFIG), exist_ok=True)
    with open(IC_CONFIG, "w") as fh:
        json.dump({"signal": signal}, fh)
    with open(os.path.join(WAYBAR_DIR, CSS_NAME), "w") as fh:
        fh.write(CSS)
    style = os.path.join(WAYBAR_DIR, "style.css")
    if os.path.isfile(style):
        css = open(style).read()
        if "ironclad.css" not in css:
            with open(style, "w") as fh:
                fh.write(IMPORT_LINE + css)
    else:
        msgs.append("No style.css found: add  @import \"ironclad.css\";  to your Waybar stylesheet.")
    msgs.append(f"Module 'custom/ironclad' added to {cfg} (signal {signal}).")
    msgs.append(reload_waybar())
    return True, msgs


def uninstall():
    msgs = []
    cfg = find_config()
    if cfg:
        text = open(cfg).read()
        new = remove_text(text)
        if new != text:
            with open(cfg, "w") as fh:
                fh.write(new)
            msgs.append(f"Removed the IRONCLAD module from {cfg}")
    style = os.path.join(WAYBAR_DIR, "style.css")
    if os.path.isfile(style):
        css = open(style).read()
        if IMPORT_LINE in css:
            with open(style, "w") as fh:
                fh.write(css.replace(IMPORT_LINE, ""))
    try:
        os.unlink(os.path.join(WAYBAR_DIR, CSS_NAME))
    except OSError:
        pass
    msgs.append(reload_waybar())
    return True, msgs


def waybar_pids():
    pids = []
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            try:
                with open(f"/proc/{entry}/comm") as fh:
                    if fh.read().strip() == "waybar":
                        pids.append(int(entry))
            except OSError:
                pass
    return pids


def reload_waybar():
    import signal as sig
    pids = waybar_pids()
    for pid in pids:
        try:
            os.kill(pid, sig.SIGUSR2)              # Waybar reloads its config on SIGUSR2
        except OSError:
            pass
    return "Waybar reloaded." if pids else "Waybar is not running; the module appears next time it starts."


def poke_waybar():
    """Called by the watcher: tell Waybar to re-run `status` right now."""
    import signal as sig
    n = _load(IC_CONFIG, {}).get("signal")
    if not n:
        return
    for pid in waybar_pids():
        try:
            os.kill(pid, sig.SIGRTMIN + int(n))
        except OSError:
            pass


def main(argv):
    cmd = argv[1] if len(argv) > 1 else "status"
    if cmd == "status":
        print(json.dumps(status()))
    elif cmd == "install":
        ok, msgs = install(argv[2] if len(argv) > 2 else None)
        print("\n".join(msgs))
        return 0 if ok else 1
    elif cmd == "uninstall":
        print("\n".join(uninstall()[1]))
    elif cmd == "snippet":
        print(module_block(pick_signal("")) + "\n/* add \"custom/ironclad\" to modules-right */\n\n" + CSS)
    else:
        print(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
