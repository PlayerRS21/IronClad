#!/usr/bin/env python3
"""
ironclad_settings.py - the "Linux settings" backend (no GUI code here).

Every function either READS the system (no root) or returns a PLAN for the validated root helper.
Everything is detected from /sys, /proc and standard tools, and anything the machine does not support
simply returns None / [] so the GUI can show an honest "not available on this hardware" message.
Nothing assumes a distro, a desktop environment or systemd.
"""
import glob
import json
import os
import re
import shutil
import socket
import subprocess
from pathlib import Path

import ironclad_core as core
from ironclad_core import read

CONFIG_DIR = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "ironclad"
UI_FILE = CONFIG_DIR / "ui.json"
VM_CONF = core.SYSCTL_DIR / "99-ironclad-vm.conf"


def sh(cmd, timeout=4) -> str:
    """Run a read-only command, return stdout ('' on any failure)."""
    if not shutil.which(cmd[0]):
        return ""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def has_systemd() -> bool:
    return os.path.isdir("/run/systemd/system")


# ==========================================================================
# APP UI PREFERENCES
# ==========================================================================
def load_ui() -> dict:
    ui = {"theme": "dark", "scale": 0}          # scale 0 = automatic
    try:
        ui.update(json.loads(UI_FILE.read_text()))
    except (OSError, ValueError):
        pass
    return ui


def save_ui(ui: dict) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    UI_FILE.write_text(json.dumps(ui))


# ==========================================================================
# DISPLAY
# ==========================================================================
def backlight():
    """The best backlight device: {path, cur, max, pct} or None. Prefers the 'raw' hardware interface."""
    best = None
    for d in glob.glob("/sys/class/backlight/*"):
        try:
            mx, cur = int(read(d + "/max_brightness")), int(read(d + "/brightness"))
        except ValueError:
            continue
        rank = {"raw": 0, "platform": 1, "firmware": 2}.get(read(d + "/type"), 3)
        if mx > 0 and (best is None or rank < best[0]):
            best = (rank, {"path": d, "cur": cur, "max": mx, "pct": round(100 * cur / mx)})
    return best[1] if best else None


def brightness_plan(bl, pct):
    value = max(bl["max"] // 50, round(bl["max"] * pct / 100), 1)     # never fully black
    return [core.a_sysfs(bl["path"] + "/brightness", value)]


# ==========================================================================
# POWER
# ==========================================================================
def charge_limit():
    """Battery charge limit (extends battery life): {path, value} or None. Needs firmware/driver support."""
    for b in sorted(glob.glob("/sys/class/power_supply/*")):
        if read(b + "/type") != "Battery":
            continue
        for name in ("charge_control_end_threshold", "charge_stop_threshold"):
            if os.path.exists(f"{b}/{name}") and os.stat(f"{b}/{name}").st_mode & 0o200:
                try:
                    return {"path": f"{b}/{name}", "value": int(read(f"{b}/{name}")), "battery": os.path.basename(b)}
                except ValueError:
                    continue
    return None


def charge_plan(info, value):
    return [core.a_sysfs(info["path"], value)]


def smt():
    """Hyper-threading: 'on' / 'off' / None (not controllable)."""
    v = read("/sys/devices/system/cpu/smt/control")
    return v if v in ("on", "off") else None


def smt_plan(on):
    return [core.a_sysfs("/sys/devices/system/cpu/smt/control", "on" if on else "off")]


def lid_action():
    """Not handled: depends on the init system and desktop. Shown as information only."""
    return None


# ==========================================================================
# SOUND  (user level: PipeWire/PulseAudio via wpctl or pactl, ALSA via amixer)
# ==========================================================================
class Audio:
    def __init__(self, kind):              # kind: "sink" (speakers) or "source" (microphone)
        self.kind = kind
        self.wp = {"sink": "@DEFAULT_AUDIO_SINK@", "source": "@DEFAULT_AUDIO_SOURCE@"}[kind]
        self.pa = {"sink": "@DEFAULT_SINK@", "source": "@DEFAULT_SOURCE@"}[kind]
        self.tool = next((t for t in ("wpctl", "pactl", "amixer") if shutil.which(t)), None)
        self.mixer = "Master" if kind == "sink" else "Capture"

    def get(self):
        """(percent, muted) or None."""
        try:
            if self.tool == "wpctl":
                out = sh(["wpctl", "get-volume", self.wp])
                m = re.search(r"([0-9.]+)", out)
                return (round(float(m.group(1)) * 100), "[MUTED]" in out) if m else None
            if self.tool == "pactl":
                sub = "sink" if self.kind == "sink" else "source"
                vol = re.search(r"(\d+)%", sh(["pactl", f"get-{sub}-volume", self.pa]))
                mute = "yes" in sh(["pactl", f"get-{sub}-mute", self.pa]).lower()
                return (int(vol.group(1)), mute) if vol else None
            if self.tool == "amixer":
                out = sh(["amixer", "get", self.mixer])
                m = re.search(r"\[(\d+)%\]", out)
                return (int(m.group(1)), "[off]" in out) if m else None
        except ValueError:
            pass
        return None

    def _run(self, cmd):
        try:
            subprocess.run(cmd, capture_output=True, timeout=4)
        except (OSError, subprocess.SubprocessError):
            pass

    def set_volume(self, pct):
        pct = max(0, min(150, int(pct)))
        if self.tool == "wpctl":
            self._run(["wpctl", "set-volume", self.wp, f"{pct / 100:.2f}"])
        elif self.tool == "pactl":
            self._run(["pactl", f"set-{'sink' if self.kind == 'sink' else 'source'}-volume", self.pa, f"{pct}%"])
        elif self.tool == "amixer":
            self._run(["amixer", "set", self.mixer, f"{min(pct, 100)}%"])

    def set_mute(self, mute):
        if self.tool == "wpctl":
            self._run(["wpctl", "set-mute", self.wp, "1" if mute else "0"])
        elif self.tool == "pactl":
            self._run(["pactl", f"set-{'sink' if self.kind == 'sink' else 'source'}-mute", self.pa, "1" if mute else "0"])
        elif self.tool == "amixer":
            self._run(["amixer", "set", self.mixer, "mute" if mute else "unmute"])


# ==========================================================================
# NETWORK
# ==========================================================================
def network_info() -> dict:
    info = {"hostname": socket.gethostname(), "interfaces": [], "ssid": "", "dns": [], "gateway_if": ""}
    for line in read("/proc/net/route").splitlines()[1:]:
        f = line.split()
        if len(f) > 3 and f[1] == "00000000":
            info["gateway_if"] = f[0]
            break
    for line in sh(["ip", "-o", "-4", "addr", "show"]).splitlines():
        m = re.match(r"\d+:\s+(\S+)\s+inet\s+(\S+)", line)
        if m and m.group(1) != "lo":
            name = m.group(1)
            info["interfaces"].append({"name": name, "ip": m.group(2), "mac": read(f"/sys/class/net/{name}/address"),
                                       "wifi": os.path.isdir(f"/sys/class/net/{name}/wireless")})
    ssid = ""
    for line in sh(["nmcli", "-t", "-f", "ACTIVE,SSID", "dev", "wifi"]).splitlines():
        if line.startswith("yes:"):
            ssid = line[4:]
    info["ssid"] = ssid or sh(["iwgetid", "-r"]).strip()
    info["dns"] = re.findall(r"^nameserver\s+(\S+)", read("/etc/resolv.conf"), re.M)[:3]
    return info


def hostname_plan(name):
    return [core.a_setting("hostname", name)]


def valid_hostname(name) -> bool:
    return re.match(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", name) is not None


# ==========================================================================
# TIME & LANGUAGE
# ==========================================================================
def timezone_now() -> str:
    try:
        target = os.path.realpath("/etc/localtime")
        return target.split("zoneinfo/", 1)[1] if "zoneinfo/" in target else read("/etc/timezone", "unknown")
    except OSError:
        return "unknown"


def timezones() -> list:
    out = sh(["timedatectl", "list-timezones"]).split()
    if out:
        return out
    zones = []
    root = "/usr/share/zoneinfo"
    for region in sorted(os.listdir(root)) if os.path.isdir(root) else []:
        p = os.path.join(root, region)
        if os.path.isdir(p) and region[0].isupper():
            zones += [f"{region}/{z}" for z in sorted(os.listdir(p)) if not z.endswith((".tab", ".zi")) and os.path.isfile(os.path.join(p, z))]
    return zones


def ntp_enabled():
    out = sh(["timedatectl", "show", "-p", "NTP", "--value"]).strip()
    return {"yes": True, "no": False}.get(out)


def keymap_now() -> str:
    m = re.search(r"VC Keymap:\s*(\S+)", sh(["localectl", "status"]))
    return m.group(1) if m else ""


def keymaps() -> list:
    return sh(["localectl", "list-keymaps"]).split()


def setting_plan(name, value):
    return [core.a_setting(name, value)]


# ==========================================================================
# MEMORY & STORAGE
# ==========================================================================
def vm_value(key):
    try:
        return int(read("/proc/sys/" + key.replace(".", "/")))
    except ValueError:
        return None


def vm_plan(key, value, persist):
    """Returns (plan, scope). Temporary changes use the light 'tune' scope; permanent ones need admin approval."""
    if not persist:
        return [core.a_sysctl(key, value)], "tune"
    current = {}
    for line in read(VM_CONF).splitlines():
        m = re.match(r"\s*([\w.]+)\s*=\s*(\d+)", line)
        if m:
            current[m.group(1)] = m.group(2)
    current[key] = str(value)
    text = core.HEADER + "".join(f"{k} = {v}\n" for k, v in sorted(current.items()))
    return [core.a_write(VM_CONF, text), core.a_sysctl(key, value)], "apply"


def vm_persisted(key) -> bool:
    return re.search(rf"^\s*{re.escape(key)}\s*=", read(VM_CONF), re.M) is not None


def io_schedulers() -> list:
    """[{dev, path, current, options}] for physical disks."""
    out = []
    for d in sorted(glob.glob("/sys/block/*")):
        name = os.path.basename(d)
        raw = read(d + "/queue/scheduler")
        if re.match(r"^(sd[a-z]+|nvme\d+n\d+|vd[a-z]+|mmcblk\d+)$", name) and raw:
            opts = re.findall(r"\[?([\w\-]+)\]?", raw)
            cur = re.search(r"\[([\w\-]+)\]", raw)
            out.append({"dev": name, "path": d + "/queue/scheduler", "current": cur.group(1) if cur else "",
                        "options": opts, "rotational": read(d + "/queue/rotational") == "1"})
    return out


def scheduler_plan(info, choice):
    return [core.a_sysfs(info["path"], choice)]


def trim_plan():
    return [core.a_run(["fstrim", "-av"])]


def restore_service_state() -> str:
    """How remembered settings get re-applied at boot: 'systemd', 'cron' or 'none'."""
    if has_systemd() and sh(["systemctl", "is-enabled", "ironclad-restore.service"]).strip() == "enabled":
        return "systemd"
    return "cron" if os.path.exists("/etc/cron.d/ironclad-restore") else "none"


def trim_timer_enabled():
    return sh(["systemctl", "is-enabled", "fstrim.timer"]).strip() == "enabled"


# ==========================================================================
# STARTUP & SERVICES
# ==========================================================================
USER_AUTOSTART = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "autostart"
SYSTEM_AUTOSTART = Path("/etc/xdg/autostart")


def _desktop_value(text, key):
    m = re.search(rf"^{key}=(.*)$", text, re.M)
    return m.group(1).strip() if m else ""


def autostart_entries() -> list:
    """Programs started at login. User entries override system entries of the same file name."""
    found = {}
    for folder, source in ((SYSTEM_AUTOSTART, "system"), (USER_AUTOSTART, "user")):
        for f in sorted(folder.glob("*.desktop")) if folder.is_dir() else []:
            text = read(f)
            enabled = (_desktop_value(text, "Hidden").lower() != "true"
                       and _desktop_value(text, "X-GNOME-Autostart-enabled").lower() != "false")
            found[f.name] = {"file": f.name, "name": _desktop_value(text, "Name") or f.stem,
                             "exec": _desktop_value(text, "Exec"), "enabled": enabled, "source": source}
    return sorted(found.values(), key=lambda e: e["name"].lower())


def autostart_set(file, enabled) -> None:
    """Enable/disable one entry for YOUR user only (writes ~/.config/autostart, never touches system files)."""
    USER_AUTOSTART.mkdir(parents=True, exist_ok=True)
    target = USER_AUTOSTART / file
    text = read(target) or read(SYSTEM_AUTOSTART / file)
    if not text:
        return
    flag = "false" if enabled else "true"
    if re.search(r"^Hidden=", text, re.M):
        text = re.sub(r"^Hidden=.*$", f"Hidden={flag}", text, flags=re.M)
    else:
        text = text.replace("[Desktop Entry]", f"[Desktop Entry]\nHidden={flag}", 1)
    target.write_text(text if text.endswith("\n") else text + "\n")


def failed_services() -> list:
    out = []
    for scope in ([], ["--user"]):
        for line in sh(["systemctl"] + scope + ["--failed", "--no-legend", "--plain"]).splitlines():
            if line.strip():
                out.append(("user: " if scope else "") + line.split()[0])
    return out


# ==========================================================================
# ABOUT THIS COMPUTER
# ==========================================================================
def _os_release() -> dict:
    out = {}
    for line in read("/etc/os-release").splitlines():
        k, _, v = line.partition("=")
        out[k] = v.strip('"')
    return out


def _cpu() -> str:
    text = read("/proc/cpuinfo")
    for key in ("model name", "Model", "Hardware", "cpu model"):
        m = re.search(rf"^{key}\s*:\s*(.+)$", text, re.M)
        if m:
            return f"{m.group(1)}  ({os.cpu_count()} threads)"
    return f"{os.cpu_count()} threads"


def _gpus() -> list:
    names = []
    for line in sh(["lspci", "-mm"]).splitlines():
        if re.search(r"VGA|3D|Display", line):
            parts = re.findall(r'"([^"]*)"', line)
            if len(parts) >= 3:
                names.append(f"{parts[1]} {parts[2]}")
    if names:
        return names
    for d in sorted(glob.glob("/sys/class/drm/card[0-9]/device")):
        drv = os.path.basename(os.path.realpath(d + "/driver")) if os.path.islink(d + "/driver") else "unknown"
        names.append(f"driver {drv} (vendor {read(d + '/vendor')})")
    return names


def _init_system() -> str:
    if has_systemd():
        return "systemd"
    try:
        name = os.path.basename(os.path.realpath("/sbin/init"))
    except OSError:
        return "unknown"
    return "systemd installed but not the running init" if name == "systemd" else name


def package_manager() -> str:
    return next((pm for pm in ("pacman", "apt-get", "dnf", "yum", "zypper", "apk", "xbps-install", "emerge", "nix-env")
                 if shutil.which(pm)), "unknown")


def system_info() -> list:
    """[(label, value)] for the About page."""
    osr, u = _os_release(), os.uname()
    mem = re.search(r"MemTotal:\s+(\d+)", read("/proc/meminfo"))
    root = os.statvfs("/")
    rows = [
        ("Operating system", osr.get("PRETTY_NAME", u.sysname)),
        ("Kernel", f"{u.release}  ({u.machine})"),
        ("Computer", " ".join(x for x in (read("/sys/class/dmi/id/sys_vendor"), read("/sys/class/dmi/id/product_name")) if x) or "unknown"),
        ("Firmware (BIOS/UEFI)", read("/sys/class/dmi/id/bios_version") or ("UEFI" if os.path.isdir("/sys/firmware/efi") else "legacy BIOS")),
        ("Processor", _cpu()),
        ("Graphics", "; ".join(_gpus()) or "unknown"),
        ("Memory", f"{int(mem.group(1)) // 1024:,} MB" if mem else "unknown"),
        ("System disk", f"{root.f_blocks * root.f_frsize / 2 ** 30:.0f} GB, {100 * (1 - root.f_bavail / root.f_blocks):.0f}% used"),
        ("Hostname", socket.gethostname()),
        ("Session", f"{os.environ.get('XDG_SESSION_TYPE', 'unknown')} / {os.environ.get('XDG_CURRENT_DESKTOP', 'unknown')}"),
        ("Init system", _init_system()),
        ("Package manager", package_manager()),
        ("Language", os.environ.get("LANG", "unknown")),
    ]
    return rows
