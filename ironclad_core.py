#!/usr/bin/env python3
"""
ironclad_core.py  -  IRONCLAD v10  (no GUI code in this file)

WHAT THIS FILE DOES
  1. PROBES hardware by reading /sys and /proc (no root needed).
  2. DESCRIBES each protection as a "Feature" object that can build a PLAN.
     A plan is just a list of small dictionaries ("actions"), for example:
         {"op": "write", "path": "/etc/modprobe.d/ironclad_camera.conf", "content": "..."}
  3. EXECUTES plans as root through a tiny helper that VALIDATES every action
     (this is the secure replacement for building long shell strings).

HOW IT RUNS
  * ironclad_gui.py imports this file and runs as your normal user.
  * To change the system, the GUI starts THIS FILE as root:
        pkexec python3 -I ironclad_core.py --apply '<json plan>'
  * You can also use it from a terminal:
        python3 ironclad_core.py --status            # JSON report, no root
        sudo python3 ironclad_core.py --apply '[]' --dry-run

WHY "PLANS" INSTEAD OF SHELL STRINGS?
  Shell strings break on quotes, are hard to roll back, and are dangerous when
  run as root. A plan is data: we can check it, preview it, and undo it.
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

VERSION = "12.18"
CORE_PATH = os.path.realpath(__file__)

# --------------------------------------------------------------------------
# Where we are allowed to write persistent configuration
# --------------------------------------------------------------------------
MODPROBE_DIR = Path("/etc/modprobe.d")
UDEV_DIR = Path("/etc/udev/rules.d")
SYSCTL_DIR = Path("/etc/sysctl.d")
NM_CONF_DIR = Path("/etc/NetworkManager/conf.d")
STATE_FILE = Path("/var/lib/ironclad/state.json")  # remembers original values
DEVICES_FILE = Path("/var/lib/ironclad/devices.json")   # append-only, hash-chained device registry
SECRET_FILE = Path("/var/lib/ironclad/secret.key")      # root-only (0600) key used for HMACs
INSTALL_DIR = "/opt/ironclad"
MIRROR_DIR = Path("/etc/ironclad")                   # second copy of the registry+key: survives a wiped /var/lib
SETTINGS_FILE = MIRROR_DIR / "settings.json"         # choices to re-apply at every boot and every resume

USB_TRUST_RULE = UDEV_DIR / "98-ironclad-usb-trust.rules"   # runs first: marks trusted devices
USB_LOCK_RULE = UDEV_DIR / "99-ironclad-usb-lockdown.rules"  # runs second: blocks the rest

ALLOWED_CONF_DIRS = {MODPROBE_DIR, UDEV_DIR, SYSCTL_DIR, NM_CONF_DIR}
HEADER = "# Managed by IRONCLAD - manual edits will be overwritten.\n"


# ==========================================================================
# 1. SMALL READ-ONLY HELPERS
# ==========================================================================
def read(path, default=""):
    """Read a small text file safely. Always closes the file (the old code leaked handles)."""
    try:
        with open(path, "r", errors="replace") as fh:
            return fh.read().strip()
    except OSError:
        return default


@lru_cache(maxsize=None)
def module_available(name: str) -> bool:
    """True if a kernel module is loaded, built in, or installed on disk."""
    if os.path.isdir(f"/sys/module/{name}"):
        return True
    if not shutil.which("modinfo"):
        return False
    try:
        return subprocess.run(["modinfo", "-n", name], capture_output=True, timeout=5).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def module_loaded(name: str) -> bool:
    return os.path.isdir(f"/sys/module/{name}")


def module_is_builtin(name: str) -> bool:
    """Loadable modules have /sys/module/<name>/initstate; built-in ones do not."""
    return os.path.isdir(f"/sys/module/{name}") and not os.path.exists(f"/sys/module/{name}/initstate")


def load_settings() -> dict:
    try:
        data = json.loads(SETTINGS_FILE.read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def load_state() -> dict:
    try:
        return json.loads(STATE_FILE.read_text())
    except (OSError, ValueError):
        return {}


@dataclass(frozen=True)
class Binding:
    """A device bound to a kernel driver, e.g. USB interface '1-5:1.0' bound to 'uvcvideo'."""
    driver: str
    bus: str       # usb, pci, ...
    bus_id: str    # 1-5:1.0  or  0000:00:0d.2
    module: str    # kernel module name ("" if unknown)

    @property
    def bound(self) -> bool:
        return os.path.exists(f"/sys/bus/{self.bus}/drivers/{self.driver}/{self.bus_id}")


def find_binding(dev_path: str):
    """
    Walk UP the sysfs tree from a device until we find a 'driver' symlink.
    This is how we discover the REAL driver instead of hard-coding names.
    """
    current = os.path.realpath(dev_path)
    for _ in range(6):
        link = os.path.join(current, "driver")
        if os.path.islink(link):
            target = os.path.realpath(link)                       # /sys/bus/usb/drivers/uvcvideo
            driver = os.path.basename(target)
            bus = os.path.basename(os.path.dirname(os.path.dirname(target)))  # -> "usb"
            mod_link = os.path.join(target, "module")             # points to /sys/module/<name>
            module = os.path.basename(os.path.realpath(mod_link)) if os.path.islink(mod_link) else ""
            return Binding(driver, bus, os.path.basename(current), module)
        parent = os.path.dirname(current)
        if parent in (current, "/sys"):
            break
        current = parent
    return None


def unique_bindings(items):
    seen, out = set(), []
    for b in items:
        if b and b.driver not in seen:
            seen.add(b.driver)
            out.append(b)
    return out


# ==========================================================================
# 2. USB DEVICES
# ==========================================================================
# Fixed: 0x0d is "Content Security", NOT biometric (the old table was wrong).
USB_CLASS_NAMES = {
    "00": "Composite", "01": "Audio", "02": "Network (CDC)", "03": "HID (Keyboard/Mouse)",
    "05": "Physical", "06": "Imaging", "07": "Printer", "08": "Mass Storage",
    "09": "Hub", "0a": "CDC-Data", "0b": "Smart Card", "0d": "Content Security",
    "0e": "Video/Webcam", "0f": "Healthcare", "10": "Audio/Video", "11": "Billboard",
    "dc": "Diagnostic", "e0": "Wireless/Bluetooth", "ef": "Miscellaneous",
    "fe": "Application", "ff": "Vendor-Specific",
}


@dataclass
class UsbDevice:
    bus_path: str
    sysfs: str
    vid: str
    pid: str
    serial: str
    name: str
    classes: tuple
    authorized: bool
    removable: str

    @property
    def is_hub(self) -> bool:
        return "09" in self.classes

    @property
    def class_label(self) -> str:
        return " + ".join(USB_CLASS_NAMES.get(c, f"Class 0x{c}") for c in self.classes) or "Unknown"

    @property
    def suspicious(self) -> bool:
        """A keyboard-type device that ALSO looks like storage/network/wireless is the classic BadUSB shape."""
        return "03" in self.classes and bool(set(self.classes) & {"08", "02", "0a", "e0"})


def enumerate_usb_devices() -> list:
    devices = []
    for d in sorted(glob.glob("/sys/bus/usb/devices/*")):
        name = os.path.basename(d)
        if ":" in name or name.startswith("usb"):   # skip interfaces and root hubs
            continue
        vid, pid = read(f"{d}/idVendor").lower(), read(f"{d}/idProduct").lower()
        if not vid or not pid:
            continue
        dev_class = read(f"{d}/bDeviceClass").lower() or "00"
        if dev_class == "00":  # composite: the real classes live on the interfaces
            found = [read(f).lower() for f in sorted(glob.glob(f"{d}/{name}:*/bInterfaceClass"))]
            classes = tuple(dict.fromkeys(c for c in found if c))
        else:
            classes = (dev_class,)
        label = f"{read(d + '/manufacturer')} {read(d + '/product')}".strip() or f"USB device {vid}:{pid}"
        devices.append(UsbDevice(
            bus_path=name, sysfs=d, vid=vid, pid=pid, serial=read(f"{d}/serial"),
            name=label, classes=classes,
            authorized=read(f"{d}/authorized", "1") == "1",
            removable=read(f"{d}/removable", "unknown"),
        ))
    return devices


def usb_root_hub_files() -> list:
    return sorted(glob.glob("/sys/bus/usb/devices/usb*/authorized_default"))


# ---- Authorized-device registry ------------------------------------------
# Every permanently trusted USB device receives an AUTH ID.
#   * The ID is an HMAC of the device fingerprint, keyed with a secret that lives in a
#     root-only file. Nobody - not even a program running as you - can invent or change an ID.
#   * The same device always gives the same ID, and a second enrollment of the same
#     fingerprint is refused, so an ID cannot be duplicated.
#   * The registry is an append-only CHAIN: each event stores the MAC of the previous one.
#     Edit or delete anything and the chain breaks; the helper then ignores the broken tail
#     (fail closed: fewer trusted devices, never more).
# Honest limit: a hostile USB gadget can LIE about its serial number. The registry stops
# casual and accidental trust; it cannot make a spoofable descriptor unforgeable.
ZERO_MAC = "0" * 64


def device_fp(vid: str, pid: str, serial: str) -> str:
    return hashlib.sha256(f"{vid}|{pid}|{serial}".encode()).hexdigest()


def _read_events_strict(path) -> list:
    """Read a registry file without silently converting corruption into an empty registry."""
    path = Path(path)
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read USB device registry {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("events"), list):
        raise ValueError(f"USB device registry {path} has an invalid structure")
    return data["events"]


def _read_events(path) -> list:
    # Non-privileged UI views are best-effort; privileged writes use the strict reader.
    try:
        return _read_events_strict(path)
    except (OSError, ValueError):
        return []


def registry_load() -> list:
    """Read the event list (UNVERIFIED - only root holds the key). Falls back to the /etc mirror."""
    return _read_events(DEVICES_FILE) or _read_events(MIRROR_DIR / "devices.json")


def registry_active(events: list) -> dict:
    """Replay well-shaped events -> {fingerprint: enroll-event} for currently trusted devices."""
    active = {}
    if not isinstance(events, list):
        return active
    for event in events:
        if not isinstance(event, dict):
            continue
        fp = event.get("fp")
        if not isinstance(fp, str) or not re.fullmatch(r"[0-9a-f]{64}", fp):
            continue
        if event.get("type") == "enroll" and isinstance(event.get("auth_id"), str):
            active[fp] = event
        elif event.get("type") == "revoke":
            active.pop(fp, None)
    return active


def _event_mac(key: bytes, event: dict) -> str:
    body = json.dumps({k: v for k, v in event.items() if k != "mac"}, sort_keys=True)
    return hmac.new(key, body.encode(), hashlib.sha256).hexdigest()


def auth_id_for(key: bytes, fp: str) -> str:
    h = hmac.new(key, ("id|" + fp).encode(), hashlib.sha256).hexdigest()[:20].upper()
    return "IC-" + "-".join(h[i:i + 5] for i in range(0, 20, 5))


def registry_verify(events: list, key: bytes):
    """Validate event schemas and the HMAC chain; stop at the first malformed event."""
    good, prev = [], ZERO_MAC
    if not isinstance(events, list):
        return good, "event list is not an array"
    for i, event in enumerate(events):
        if not isinstance(event, dict):
            return good, f"event #{i + 1} is not an object"
        seq, timestamp = event.get("seq"), event.get("time")
        mac, link = event.get("mac"), event.get("prev")
        fp, auth_id = event.get("fp"), event.get("auth_id")
        vid, pid = event.get("vid"), event.get("pid")
        bind, port, serial = event.get("bind"), event.get("port"), event.get("serial")
        label, kind = event.get("label"), event.get("type")
        valid = (
            isinstance(seq, int) and not isinstance(seq, bool) and seq == i + 1
            and isinstance(timestamp, int) and not isinstance(timestamp, bool) and timestamp > 0
            and isinstance(mac, str) and re.fullmatch(r"[0-9a-f]{64}", mac) is not None
            and isinstance(link, str) and re.fullmatch(r"[0-9a-f]{64}", link) is not None and link == prev
            and isinstance(fp, str) and re.fullmatch(r"[0-9a-f]{64}", fp) is not None
            and isinstance(auth_id, str) and AUTH_ID_RE.fullmatch(auth_id) is not None
            and isinstance(vid, str) and re.fullmatch(r"[0-9a-f]{4}", vid) is not None
            and isinstance(pid, str) and re.fullmatch(r"[0-9a-f]{4}", pid) is not None
            and isinstance(serial, str) and len(serial) <= 255 and serial == _clean(serial)
            and isinstance(port, str) and isinstance(label, str) and len(label) <= 40
            and label == _clean(label) and kind in ("enroll", "revoke")
            and ((bind == "serial" and bool(serial) and port == "" and fp == device_fp(vid, pid, serial))
                 or (bind == "port" and serial == "" and BUS_PATH_RE.fullmatch(port) is not None
                     and fp == device_fp(vid, pid, "port:" + port)))
            and auth_id == auth_id_for(key, fp)
        )
        if not valid:
            return good, f"event #{i + 1} has an invalid schema or identity"
        try:
            expected = _event_mac(key, event)
        except (TypeError, ValueError):
            return good, f"event #{i + 1} cannot be authenticated"
        if not hmac.compare_digest(mac, expected):
            return good, f"event #{i + 1} failed verification"
        good.append(event)
        prev = mac
    return good, ""


def registry_records() -> list:
    """Active enrolled devices for the GUI (display only)."""
    return sorted(registry_active(registry_load()).values(), key=lambda e: e.get("label", ""))


def dev_identity(dev):
    """('serial'|'port', fingerprint). A device WITHOUT a usable serial is bound to its physical port instead,
    so every device - keyboard, mouse, pendrive - can be authorized forever."""
    if dev.serial and dev.serial == _clean(dev.serial):
        return "serial", device_fp(dev.vid, dev.pid, dev.serial)
    return "port", device_fp(dev.vid, dev.pid, "port:" + dev.bus_path)


def enrolled_record_for(dev):
    return registry_active(registry_load()).get(dev_identity(dev)[1])


def unenrolled_connected() -> list:
    """Connected external USB devices that are NOT enrolled (they would be blocked by lockdown)."""
    active = registry_active(registry_load())
    return [d for d in enumerate_usb_devices()
            if not d.is_hub and d.removable != "fixed" and dev_identity(d)[1] not in active]


def _clean(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._:\- ]", "", text)


def render_trust_rules(devices: list) -> str:
    """
    udev rule file 98, generated ONLY from the registry: it tags trusted devices with
    IRONCLAD_TRUSTED=1 and authorizes them. File 99 blocks every other external device.
    """
    lines = [
        HEADER.strip(),
        "# Generated from the IRONCLAD device registry. Do not edit by hand.",
        "# Hubs are trusted; the devices plugged into them are checked individually.",
        'ACTION=="add", SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", ATTR{bDeviceClass}=="09", '
        'ENV{IRONCLAD_TRUSTED}="1", ATTR{authorized}="1"',
    ]
    for d in devices:
        lines.append(f"# {d['auth_id']}  {_clean(d.get('label', ''))}")
        match = f'KERNEL=="{d["port"]}"' if d.get("bind") == "port" else f'ATTR{{serial}}=="{d["serial"]}"'
        lines.append(
            f'ACTION=="add", SUBSYSTEM=="usb", ENV{{DEVTYPE}}=="usb_device", ATTR{{idVendor}}=="{d["vid"]}", '
            f'ATTR{{idProduct}}=="{d["pid"]}", {match}, ENV{{IRONCLAD_TRUSTED}}="1", ATTR{{authorized}}="1"')
    return "\n".join(lines) + "\n"


LOCK_RULE_TEXT = (
    HEADER
    + "# 1. Every USB controller starts new devices BLOCKED - also at boot, before anything can talk to them.\n"
    + 'ACTION=="add", SUBSYSTEM=="usb", KERNEL=="usb[0-9]*", ATTR{authorized_default}="0"\n'
    + "# 2. Devices soldered inside the laptop stay allowed.\n"
    + 'ACTION=="add", SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", ATTR{removable}=="fixed", ATTR{authorized}="1"\n'
    + "# 3. Everything else must be enrolled (rule file 98 marks enrolled devices trusted and authorizes them).\n"
    + 'ACTION=="add", SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", ATTR{removable}!="fixed", '
      'ENV{IRONCLAD_TRUSTED}!="1", ATTR{authorized}="0"\n'
)


# ==========================================================================
# 3. PLAN ACTIONS (pure data - built by features, executed by the helper)
# ==========================================================================
def _a(op, **kw):
    return {"op": op, **kw}


def a_write(path, content):
    return _a("write", path=str(path), content=content)


def a_remove(path):
    return _a("remove", path=str(path))


def a_sysfs(path, value, soft=False):
    return _a("sysfs", path=str(path), value=str(value), soft=soft)


def a_modprobe(module, remove, soft=True):
    return _a("modprobe", module=module, remove=remove, soft=soft)


def a_sysctl(key, value):
    return _a("sysctl", key=key, value=str(value))


def a_sysctl_restore(key, fallback):
    return _a("sysctl_restore", key=key, fallback=str(fallback))


def a_run(argv, soft=False):
    return _a("run", argv=list(argv), soft=soft)


def a_state(key, value):
    return _a("state_set", key=key, value=value)


RELOAD_UDEV = a_run(["udevadm", "control", "--reload-rules"])


def a_device_enroll(bus_path, label):
    return _a("device_enroll", bus_path=bus_path, label=label)


def a_device_revoke(auth_id):
    return _a("device_revoke", auth_id=auth_id)


def a_trust_sync():
    return _a("trust_sync")


def a_remember(key, actions):
    """Store these (already validated) actions so they are re-applied at every boot and resume."""
    return _a("remember", key=key, actions=list(actions))


def a_forget(key):
    return _a("forget", key=key)


def a_setting(name, value):
    return _a("setting", name=name, value=str(value))


def a_smart(dev):
    return _a("smart", dev=dev, soft=True)


def plan_usb_allow_once(dev: UsbDevice) -> list:
    """Session only. Forgotten when the device is unplugged."""
    return [a_sysfs(f"{dev.sysfs}/authorized", "1")]


def plan_usb_enroll(dev: UsbDevice, label: str) -> list:
    """Permanent trust. The helper reads the descriptor itself and mints the AUTH ID."""
    return [a_device_enroll(dev.bus_path, label), RELOAD_UDEV, a_sysfs(f"{dev.sysfs}/authorized", "1")]


def plan_usb_revoke(dev: UsbDevice) -> list:
    plan = [a_sysfs(f"{dev.sysfs}/authorized", "0")]
    rec = enrolled_record_for(dev)
    if rec:
        plan = [a_device_revoke(rec["auth_id"]), RELOAD_UDEV] + plan
    return plan


# ==========================================================================
# 4. FEATURES  (one class per KIND of protection)
# ==========================================================================
@dataclass
class FeatureState:
    exposed: bool     # True  = attack surface is OPEN
    persisted: bool   # True  = the lock survives a reboot


class Feature:
    """Base class. Subclasses implement state(), lock_plan() and unlock_plan()."""
    needs_root = True       # False -> handled in user space (microphone mute)
    has_manager = False     # True  -> card shows a MANAGE button (USB)
    blocker_globs = ()      # device nodes whose users should be warned about before locking

    def __init__(self, id, category, tag, title, subtitle, what, attack, impact, *, warning="", disruptive=False):
        self.id, self.category, self.tag, self.title = id, category, tag, title
        self.subtitle, self.what, self.attack, self.impact = subtitle, what, attack, impact
        self.warning = warning          # shown in a confirmation dialog before locking
        self.disruptive = disruptive    # cuts your network/input -> skipped by "LOCK ALL"

    def state(self) -> FeatureState:
        raise NotImplementedError

    def lock_plan(self) -> list:
        raise NotImplementedError

    def unlock_plan(self) -> list:
        raise NotImplementedError

    def apply_user(self, lock: bool) -> bool:   # only used when needs_root is False
        raise NotImplementedError

    def get_warning(self) -> str:
        return self.warning


class DriverFeature(Feature):
    """Blocks a kernel driver: blacklist for next boot + unbind/unload right now."""

    def __init__(self, *, conf, bindings, modules, blocker_globs=(), **meta):
        super().__init__(**meta)
        self.conf_path = MODPROBE_DIR / conf
        self.bindings = bindings
        self.modules = modules              # order matters: dependants first
        self.blocker_globs = blocker_globs

    def state(self):
        loaded = any(module_loaded(m) and not module_is_builtin(m) for m in self.modules)
        return FeatureState(any(b.bound for b in self.bindings) or loaded, self.conf_path.exists())

    def lock_plan(self):
        text = HEADER + "".join(f"blacklist {m}\ninstall {m} /bin/false\n" for m in self.modules)
        plan = [a_write(self.conf_path, text)]
        for b in self.bindings:   # detach live devices (soft: may already be detached)
            plan.append(a_sysfs(f"/sys/bus/{b.bus}/drivers/{b.driver}/unbind", b.bus_id, soft=True))
        plan += [a_modprobe(m, remove=True) for m in self.modules]
        return plan

    def unlock_plan(self):
        plan = [a_remove(self.conf_path)]
        plan += [a_modprobe(m, remove=False) for m in reversed(self.modules)]
        for b in self.bindings:
            plan.append(a_sysfs(f"/sys/bus/{b.bus}/drivers/{b.driver}/bind", b.bus_id, soft=True))
        return plan


class ThunderboltFeature(DriverFeature):
    """Same as DriverFeature, but also remembers the PCI addresses so the card survives a reboot."""

    def lock_plan(self):
        return super().lock_plan() + [a_state("thunderbolt", [b.bus_id for b in self.bindings])]


@dataclass(frozen=True)
class Param:
    key: str
    secure: int
    higher_is_safer: bool
    fallback: int       # used on restore only if we never saved the original value

    @property
    def path(self):
        return "/proc/sys/" + self.key.replace(".", "/")

    def is_secure(self) -> bool:
        try:
            cur = int(read(self.path).split()[0])
        except (ValueError, IndexError):
            return True    # unreadable -> don't count it against the user
        return cur >= self.secure if self.higher_is_safer else cur <= self.secure


class SysctlFeature(Feature):
    """Kernel parameters. Original values are saved on lock and restored on unlock."""

    def __init__(self, *, conf, params, **meta):
        super().__init__(**meta)
        self.conf_path = SYSCTL_DIR / conf
        self.params = params

    def state(self):
        return FeatureState(any(not p.is_secure() for p in self.params), self.conf_path.exists())

    def lock_plan(self):
        text = HEADER + "".join(f"{p.key} = {p.secure}\n" for p in self.params)
        return [a_write(self.conf_path, text)] + [a_sysctl(p.key, p.secure) for p in self.params]

    def unlock_plan(self):
        return [a_remove(self.conf_path)] + [a_sysctl_restore(p.key, p.fallback) for p in self.params]


class RfkillFeature(Feature):
    """Soft-blocks a radio (wifi / wwan) with the kernel rfkill switch."""

    def __init__(self, *, rf_type, **meta):
        super().__init__(**meta)
        self.rf_type = rf_type   # "wifi" or "wwan"

    def state(self):
        wanted = {"wifi": "wlan", "wwan": "wwan"}[self.rf_type]
        blocked = False
        for d in glob.glob("/sys/class/rfkill/rfkill*"):
            if read(f"{d}/type") == wanted and (read(f"{d}/soft") == "1" or read(f"{d}/hard") == "1"):
                blocked = True
        return FeatureState(not blocked, False)

    def lock_plan(self):
        plan = [a_run(["rfkill", "block", self.rf_type])]
        return plan + [a_remember("rfkill_" + self.rf_type, plan)]

    def unlock_plan(self):
        return [a_run(["rfkill", "unblock", self.rf_type]), a_forget("rfkill_" + self.rf_type)]


class NetLinkFeature(Feature):
    """Brings a wired network interface down (session only; NetworkManager may bring it back up)."""

    def __init__(self, *, ifaces, **meta):
        super().__init__(**meta)
        self.ifaces = ifaces

    def state(self):
        up = False
        for i in self.ifaces:
            try:
                up = up or bool(int(read(f"/sys/class/net/{i}/flags", "0"), 16) & 0x1)   # IFF_UP
            except ValueError:
                pass
        return FeatureState(up, False)

    def lock_plan(self):
        return [a_run(["ip", "link", "set", i, "down"]) for i in self.ifaces]

    def unlock_plan(self):
        return [a_run(["ip", "link", "set", i, "up"]) for i in self.ifaces]


class MicFeature(Feature):
    """
    Software mute through the sound server. Runs as YOUR user (no root).
    Honest limitation: any process running as you can unmute it again, so this
    is a convenience switch, not a security boundary.
    """
    needs_root = False

    @staticmethod
    def _tool():
        for t in ("wpctl", "pactl", "amixer"):
            if shutil.which(t):
                return t
        return None

    def state(self):
        t = self._tool()
        try:
            if t == "wpctl":
                out = subprocess.run(["wpctl", "get-volume", "@DEFAULT_AUDIO_SOURCE@"], capture_output=True, text=True, timeout=3).stdout
                return FeatureState("[MUTED]" not in out, False)
            if t == "pactl":
                out = subprocess.run(["pactl", "get-source-mute", "@DEFAULT_SOURCE@"], capture_output=True, text=True, timeout=3).stdout
                return FeatureState("yes" not in out.lower(), False)
            if t == "amixer":
                out = subprocess.run(["amixer", "get", "Capture"], capture_output=True, text=True, timeout=3).stdout
                return FeatureState("[off]" not in out.lower(), False)
        except (OSError, subprocess.SubprocessError):
            pass
        return FeatureState(True, False)

    def apply_user(self, lock):
        t, flag = self._tool(), ("1" if lock else "0")
        cmd = {"wpctl": ["wpctl", "set-mute", "@DEFAULT_AUDIO_SOURCE@", flag],
               "pactl": ["pactl", "set-source-mute", "@DEFAULT_SOURCE@", flag],
               "amixer": ["amixer", "set", "Capture", "nocap" if lock else "cap"]}.get(t)
        if not cmd:
            return False
        return subprocess.run(cmd, capture_output=True, timeout=5).returncode == 0


class UsbLockdownFeature(Feature):
    """
    Charge-only mode. NOTHING is trusted automatically.
      NOW  : root hubs get authorized_default=0, so NEW devices start blocked.
      BOOT : udev rule 99 deauthorizes every external device that is not in the registry.
    You enroll devices yourself (USB DEVICES -> ENROLL); each gets a unique AUTH ID.
    """
    has_manager = True

    def state(self):
        exposed = any(read(f) == "1" for f in usb_root_hub_files())
        return FeatureState(exposed, USB_LOCK_RULE.exists())

    def get_warning(self):
        risky = unenrolled_connected()
        text = ("Nothing is trusted automatically. New USB data devices stay blocked until you ENROLL them "
                "in USB DEVICES.")
        if risky:
            text += "\n\nConnected now but NOT enrolled (will be deauthorized immediately and blocked after replug/reboot):\n"
            text += "\n".join(f"  - {d.name} [{d.class_label}]" for d in risky)
            if any("03" in d.classes for d in risky):
                text += "\n\nWARNING: this includes a keyboard or mouse. Enroll it first or you may lose input."
        return text + "\n\nContinue?"

    def lock_plan(self):
        plan = [a_trust_sync(), a_write(USB_LOCK_RULE, LOCK_RULE_TEXT), RELOAD_UDEV]
        plan += [a_sysfs(path, "0") for path in usb_root_hub_files()]
        # authorized_default only affects devices added later. Explicitly deauthorize
        # currently connected, untrusted external devices as part of enabling lockdown.
        plan += [a_sysfs(f"{device.sysfs}/authorized", "0")
                 for device in unenrolled_connected() if device.authorized]
        return plan

    def unlock_plan(self):
        plan = [a_remove(USB_LOCK_RULE), RELOAD_UDEV]
        plan += [a_sysfs(f, "1") for f in usb_root_hub_files()]
        plan += [a_sysfs(f"{d.sysfs}/authorized", "1", soft=True) for d in enumerate_usb_devices() if not d.authorized]
        return plan


class FingerprintFeature(Feature):
    """Deauthorizes the USB fingerprint reader (the sensor itself, not just the login method)."""

    def __init__(self, *, devices, **meta):
        super().__init__(**meta)
        self.devices = devices
        self.rule = UDEV_DIR / "99-ironclad-fingerprint.rules"

    def state(self):
        live = [d for d in enumerate_usb_devices() if (d.vid, d.pid) in {(x.vid, x.pid) for x in self.devices}]
        return FeatureState(any(d.authorized for d in live), self.rule.exists())

    def lock_plan(self):
        rules = [HEADER.strip()] + [
            f'ACTION=="add", SUBSYSTEM=="usb", ENV{{DEVTYPE}}=="usb_device", '
            f'ATTR{{idVendor}}=="{d.vid}", ATTR{{idProduct}}=="{d.pid}", ATTR{{authorized}}="0"'
            for d in self.devices]
        return ([a_write(self.rule, "\n".join(rules) + "\n"), RELOAD_UDEV]
                + [a_sysfs(f"{d.sysfs}/authorized", "0", soft=True) for d in self.devices])

    def unlock_plan(self):
        return ([a_remove(self.rule), RELOAD_UDEV]
                + [a_sysfs(f"{d.sysfs}/authorized", "1", soft=True) for d in self.devices])


class MacRandomFeature(Feature):
    """NetworkManager: use a random MAC per connection so networks cannot track your hardware."""

    def __init__(self, **meta):
        super().__init__(**meta)
        self.conf = NM_CONF_DIR / "99-ironclad-mac.conf"

    def state(self):
        return FeatureState(not self.conf.exists(), self.conf.exists())

    def lock_plan(self):
        text = (HEADER + "[device]\nwifi.scan-rand-mac-address=yes\n\n"
                "[connection]\nwifi.cloned-mac-address=random\nethernet.cloned-mac-address=random\n")
        return [a_write(self.conf, text), a_run(["systemctl", "reload", "NetworkManager"], soft=True)]

    def unlock_plan(self):
        return [a_remove(self.conf), a_run(["systemctl", "reload", "NetworkManager"], soft=True)]


# ==========================================================================
# 5. DISCOVERY - one small builder function per protection
# ==========================================================================
def _modules_from_conf(conf: str) -> list:
    """Re-read modules we blacklisted earlier, so the card still shows after a reboot."""
    out = []
    for line in read(MODPROBE_DIR / conf).splitlines():
        m = re.match(r"blacklist\s+(\S+)", line)
        if m:
            out.append(m.group(1))
    return out


def _resolve_modules(bindings, conf, fallback):
    mods = [b.module for b in bindings if b.module] + _modules_from_conf(conf)
    if not mods:
        mods = [m for m in fallback if module_available(m)]
    return list(dict.fromkeys(mods))   # de-duplicate, keep order


def _f_camera():
    bindings = unique_bindings(find_binding(v) for v in sorted(glob.glob("/sys/class/video4linux/video*")))
    conf = "ironclad_camera.conf"
    mods = _resolve_modules(bindings, conf, ["uvcvideo"])
    if not mods:
        return None
    return DriverFeature(
        id="camera", category="SENSORS", tag="OPTICAL", title="Webcam / Optical Sensor",
        subtitle=f"Unbinds and blacklists: {', '.join(mods)}",
        what="Detaches the webcam driver from the kernel so /dev/video* disappears.",
        attack="Remote-access trojans or hijacked browser tabs recording you without consent.",
        impact="Video-call apps report 'no camera' until you switch this back to OPEN.",
        conf=conf, bindings=bindings, modules=mods, blocker_globs=("/dev/video*",))


def _f_microphone():
    if not glob.glob("/dev/snd/pcm*c") or not MicFeature._tool():
        return None
    return MicFeature(
        id="microphone", category="SENSORS", tag="ACOUSTIC", title="Microphone Mute",
        subtitle="Mutes the default capture source in your sound server (software mute)",
        what="Mutes the default audio input through PipeWire / PulseAudio / ALSA.",
        attack="Apps listening in the background, or ultrasonic cross-device tracking beacons.",
        impact="Calls and recordings go silent; speakers and headphones keep working. "
               "Note: software mute can be undone by any program running as you.")


def _f_bluetooth():
    bindings = unique_bindings(find_binding(h) for h in sorted(glob.glob("/sys/class/bluetooth/hci*")))
    conf = "ironclad_bluetooth.conf"
    mods = _resolve_modules(bindings, conf, ["btusb"])
    if not mods:
        return None
    return DriverFeature(
        id="bluetooth", category="SENSORS", tag="RF-SHORT", title="Bluetooth Transceiver",
        subtitle=f"Unbinds and blacklists: {', '.join(mods)}",
        what="Unbinds the Bluetooth controller driver so the radio is no longer visible to the kernel.",
        attack="Wireless exploits against the Bluetooth stack, rogue keyboards, and BLE tracking.",
        impact="Bluetooth mice, headsets and transfers disconnect until re-enabled.",
        warning="If your only keyboard or mouse is Bluetooth, you will lose it. Continue?",
        conf=conf, bindings=bindings, modules=mods)


def _f_fingerprint():
    # v12.18: one detector for detection and control (ironclad_bio). It matches USB ids
    # against libfprint's own supported-ID list (an authoritative list, shipped as udev
    # rules) and falls back to descriptor names - never to vendor guesses, which used to
    # match touchpads. The old code only looked in two rule directories.
    try:
        import ironclad_bio
        found_ids = {d["bus_path"] for d in ironclad_bio.detect_from_sysfs()["devices"]}
    except Exception:
        found_ids = set()
    if not found_ids:
        return None
    found = [d for d in enumerate_usb_devices() if d.bus_path in found_ids and d.authorized]
    if not found:
        # The reader is seen but already deauthorized: the card must still exist so it
        # can be switched back on. (Hide only when it has disappeared entirely.)
        found = [d for d in enumerate_usb_devices() if d.bus_path in found_ids]
    if not found:
        return None
    return FingerprintFeature(
        id="fingerprint", category="SENSORS", tag="BIOMETRIC", title="Fingerprint Reader",
        subtitle=f"Deauthorizes: {', '.join(d.name for d in found)}",
        what="Cuts the kernel's authorization (authorized=0) for the USB fingerprint sensor.",
        attack="Forced unlock while you are unconscious or coerced, lifted prints, and firmware attacks on the sensor.",
        impact="Login and sudo fall back to your password.",
        devices=found)


def _f_rfkill():
    types = {read(f"{d}/type") for d in glob.glob("/sys/class/rfkill/rfkill*")}
    if not shutil.which("rfkill"):
        return None
    out = []
    if "wlan" in types:
        out.append(RfkillFeature(
            id="wifi", category="SENSORS", tag="RF-WIFI", title="Wi-Fi Radio", rf_type="wifi", disruptive=True,
            subtitle="Kernel rfkill cut-off for every wireless LAN card",
            what="Soft-blocks all Wi-Fi radios through the kernel rfkill switch.",
            attack="Evil-twin access points, probe-request tracking, over-the-air driver bugs.",
            impact="All wireless networking stops immediately. Wired Ethernet is unaffected.",
            warning="This cuts your Wi-Fi connection right now. Continue?"))
    if "wwan" in types:
        out.append(RfkillFeature(
            id="wwan", category="SENSORS", tag="RF-CELL", title="Cellular Modem (WWAN)", rf_type="wwan", disruptive=True,
            subtitle="Kernel rfkill cut-off for the built-in LTE/5G modem",
            what="Soft-blocks the cellular modem.",
            attack="Network-side tracking and baseband attack surface.",
            impact="Mobile data stops until re-enabled."))
    return out


def detect_thunderbolt() -> list:
    """Find the PCI addresses of Thunderbolt/USB4 host controllers (NHI)."""
    bdf_re = re.compile(r"^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$")
    found = {os.path.basename(p) for p in glob.glob("/sys/bus/pci/drivers/thunderbolt/*:*")}
    for dom in glob.glob("/sys/bus/thunderbolt/devices/domain*"):      # a domain lives UNDER its NHI
        parent = os.path.basename(os.path.dirname(os.path.realpath(dom)))
        if bdf_re.match(parent):
            found.add(parent)
    for dev in glob.glob("/sys/bus/pci/devices/*"):
        if read(f"{dev}/class").lower().startswith("0x0c0340"):        # PCI class "USB4 host interface"
            found.add(os.path.basename(dev))
    for bdf in load_state().get("thunderbolt", []):                    # remembered from an earlier lock
        if bdf_re.match(str(bdf)) and os.path.isdir(f"/sys/bus/pci/devices/{bdf}"):
            found.add(bdf)
    return sorted(found)


def iommu_summary() -> str:
    on = bool(glob.glob("/sys/kernel/iommu_groups/*"))
    passthrough = bool(re.search(r"\biommu=pt\b", read("/proc/cmdline")))
    if not on:
        return "IOMMU OFF"
    return "IOMMU on (passthrough!)" if passthrough else "IOMMU on"


def _f_thunderbolt():
    bdfs = detect_thunderbolt()
    if not bdfs:
        return None
    return ThunderboltFeature(
        id="thunderbolt", category="PORTS", tag="PCIe-DMA", title="Thunderbolt / USB4 DMA Shield",
        subtitle=f"Unbinds controller {', '.join(bdfs)}  |  {iommu_summary()}",
        what="Unbinds the Thunderbolt/USB4 host controller from the kernel and blacklists its driver.",
        attack="'Thunderspy'-style DMA attacks: a malicious device on the port reads or writes RAM, "
               "which can expose disk-encryption keys or bypass the lock screen.",
        impact="Plain USB-C charging and normal USB devices keep working. Thunderbolt docks and eGPUs stop.",
        conf="ironclad_thunderbolt.conf", modules=["thunderbolt"],
        bindings=[Binding("thunderbolt", "pci", b, "thunderbolt") for b in bdfs])


def _f_firewire():
    bindings = [Binding("firewire_ohci", "pci", os.path.basename(p), "firewire_ohci")
                for p in glob.glob("/sys/bus/pci/drivers/firewire_ohci/*:*")]
    conf = "ironclad_firewire.conf"
    mods = _resolve_modules(bindings, conf, ["firewire_ohci", "firewire_core"])
    if not mods:
        return None
    return DriverFeature(
        id="firewire", category="PORTS", tag="1394-DMA", title="FireWire / IEEE-1394 DMA Shield",
        subtitle=f"Blacklists: {', '.join(mods)}",
        what="Unloads and blacklists the FireWire host drivers.",
        attack="Classic FireWire DMA attacks that dump physical memory through an exposed port.",
        impact="Legacy FireWire audio interfaces and camcorders will not appear.",
        conf=conf, bindings=bindings, modules=mods)


def _f_usb_lockdown():
    if not usb_root_hub_files():
        return None
    return UsbLockdownFeature(
        id="usb_lockdown", category="PORTS", tag="USB-GUARD", title="USB Port Lockdown (Charge-Only)",
        subtitle="New USB data devices are blocked until you approve them; charging still works",
        what="Sets authorized_default=0 on every USB host controller now, and installs udev rules so the "
             "protection survives reboots. Only devices you enrolled (each with a unique AUTH ID) are allowed.",
        attack="BadUSB / Rubber Ducky / O.MG cables: gadgets that pretend to be a keyboard and type commands.",
        impact="Phones and power banks still charge. New data devices must be enrolled in MANAGE.")


def _f_usb_storage():
    conf = "ironclad_usb_storage.conf"
    mods = _resolve_modules([], conf, ["uas", "usb_storage"])
    if not mods:
        return None
    bindings = unique_bindings(find_binding(p) for p in glob.glob("/sys/bus/usb/drivers/usb-storage/*:*"))
    return DriverFeature(
        id="usb_storage", category="PORTS", tag="USB-DISK", title="USB Mass-Storage Blocker",
        subtitle="Blocks flash drives and external disks; keyboards and mice keep working",
        what="Blacklists the usb_storage and uas block drivers.",
        attack="Rigged flash drives, malicious files and filesystem-parser exploits; data theft onto a pendrive.",
        impact="USB keyboards, mice, headsets and security keys keep working; storage devices do not mount.",
        conf=conf, bindings=bindings, modules=mods)


def _root_on_mmc() -> bool:
    return any(line.split()[0].startswith("/dev/mmcblk") and line.split()[1] in ("/", "/boot")
               for line in read("/proc/mounts").splitlines() if len(line.split()) > 1)


def _f_sdcard():
    # Safety: many tablets/cheap laptops boot from eMMC on the SAME controller family.
    if _root_on_mmc():
        return None
    emmc_drivers, candidates = set(), []
    for host in glob.glob("/sys/class/mmc_host/mmc*"):
        b = find_binding(host)
        if not b:
            continue
        if "MMC" in [read(t) for t in glob.glob(f"{host}/mmc*:*/type")]:
            emmc_drivers.add(b.driver)   # an eMMC chip uses this driver: leave it alone
        else:
            candidates.append(b)
    bindings = [b for b in unique_bindings(candidates) if b.driver not in emmc_drivers]
    if not bindings:
        return None
    conf = "ironclad_sdcard.conf"
    mods = _resolve_modules(bindings, conf, [])
    return DriverFeature(
        id="sdcard", category="PORTS", tag="SD-CARD", title="SD / MMC Card Reader Blocker",
        subtitle=f"Blacklists card-reader driver: {', '.join(mods)}",
        what="Unbinds and blacklists the card-reader controller driver (never touches internal eMMC/SSD).",
        attack="A rigged SD card that triggers file-manager thumbnailers or filesystem bugs.",
        impact="The SD/microSD slot stops working. Internal storage is unaffected.",
        conf=conf, bindings=bindings, modules=mods)


def _f_ethernet():
    ifaces = []
    for d in sorted(glob.glob("/sys/class/net/*")):
        name = os.path.basename(d)
        if name == "lo" or os.path.exists(f"{d}/wireless") or read(f"{d}/type") != "1":
            continue
        if os.path.islink(f"{d}/device") and "/virtual/" not in os.path.realpath(d):
            ifaces.append(name)
    if not ifaces or not shutil.which("ip"):
        return None
    return NetLinkFeature(
        id="ethernet", category="PORTS", tag="RJ45-LAN", title="Wired Ethernet Isolation",
        subtitle=f"Brings interface(s) DOWN: {', '.join(ifaces)} (session only)", ifaces=ifaces, disruptive=True,
        what="Sets the physical Ethernet interface to DOWN.",
        attack="Rogue DHCP servers, ARP poisoning, and implants on hotel/office jacks or USB-C docks.",
        impact="Wired LAN stops. NetworkManager may bring it back after a reboot or replug.",
        warning="This cuts your wired network right now. Continue?")


def _sysctl_feature(id, tag, title, subtitle, what, attack, impact, conf, params, category="KERNEL"):
    avail = [p for p in params if os.path.exists(p.path)]
    if not avail:
        return None
    return SysctlFeature(id=id, category=category, tag=tag, title=title, subtitle=subtitle,
                         what=what, attack=attack, impact=impact, conf=conf, params=avail)


def _f_stealth():
    return _sysctl_feature(
        "kernel_stealth", "SYSCTL", "Kernel Pointer & Stealth Network Hardening",
        "Hides kernel addresses, locks dmesg, ignores ping and ICMP redirects",
        "kptr_restrict=2, dmesg_restrict=1, icmp_echo_ignore_all=1, accept_redirects=0.",
        "Local exploits that read kernel addresses from /proc/kallsyms or dmesg; LAN scanners that ping you.",
        "Normal apps are unaffected. Non-root users cannot read kernel logs, and the machine ignores ping.",
        "99-ironclad-stealth.conf",
        [Param("kernel.kptr_restrict", 2, True, 1), Param("kernel.dmesg_restrict", 1, True, 0),
         Param("net.ipv4.icmp_echo_ignore_all", 1, True, 0), Param("net.ipv4.conf.all.accept_redirects", 0, False, 1)])


def _f_memguard():
    return _sysctl_feature(
        "memory_guard", "MEM-LOCK", "Process Memory & Core-Dump Shield",
        "Blocks ptrace snooping between processes and SUID core dumps",
        "yama.ptrace_scope=2 (root-only ptrace) and fs.suid_dumpable=0.",
        "A compromised program attaching to your browser or password manager to steal cookies and passwords.",
        "Apps are unaffected. gdb/strace on a running process need sudo.",
        "99-ironclad-memguard.conf",
        [Param("kernel.yama.ptrace_scope", 2, True, 1), Param("fs.suid_dumpable", 0, False, 2)])


def _f_ipv6():
    return _sysctl_feature(
        "ipv6_privacy", "IPv6-SEC", "IPv6 Rogue-RA & Anti-Tracking Shield",
        "Ignores rogue Router Advertisements and uses rotating temporary addresses",
        "accept_ra=0 and use_tempaddr=2 for all and default interfaces.",
        "MITM6 / rogue-RA attacks on public Wi-Fi, and long-term tracking by a stable IPv6 address.",
        "Safer on public networks. If your ISP relies on IPv6 SLAAC at home, switch this back to OPEN there. "
        "Reconnect your network after toggling.",
        "99-ironclad-ipv6.conf",
        [Param("net.ipv6.conf.all.accept_ra", 0, False, 1), Param("net.ipv6.conf.default.accept_ra", 0, False, 1),
         Param("net.ipv6.conf.all.use_tempaddr", 2, True, 0), Param("net.ipv6.conf.default.use_tempaddr", 2, True, 0)])


def _f_kernel_surface():
    return _sysctl_feature(
        "kernel_surface", "ATK-SURF", "Kernel Attack-Surface Reduction",
        "Restricts unprivileged BPF, hardens the BPF JIT, stops TTY line-discipline autoload",
        "unprivileged_bpf_disabled=2, bpf_jit_harden=2, ldisc_autoload=0. "
        "(Value 2 stays reversible; value 1 would lock until reboot.)",
        "Local privilege-escalation exploits that abuse unprivileged BPF or autoloaded TTY line disciplines.",
        "Almost never noticeable. Some unprivileged eBPF tools need sudo.",
        "99-ironclad-surface.conf",
        [Param("kernel.unprivileged_bpf_disabled", 2, True, 0), Param("net.core.bpf_jit_harden", 2, True, 0),
         Param("dev.tty.ldisc_autoload", 0, False, 1)])


def _f_mac_random():
    if not os.path.isdir("/etc/NetworkManager"):
        return None
    return MacRandomFeature(
        id="mac_random", category="KERNEL", tag="MAC-RAND", title="MAC Address Randomization",
        subtitle="NetworkManager uses a random hardware address for each connection",
        what="Writes a NetworkManager config so Wi-Fi and Ethernet use randomized MAC addresses.",
        attack="Venues, hotspots and trackers recognising your laptop by its permanent hardware address.",
        impact="Networks that whitelist your MAC address will not recognise you. Reconnect to apply.")


BUILDERS = (_f_camera, _f_microphone, _f_bluetooth, _f_fingerprint, _f_rfkill, _f_thunderbolt, _f_firewire,
            _f_usb_lockdown, _f_usb_storage, _f_sdcard, _f_ethernet, _f_stealth, _f_memguard, _f_ipv6,
            _f_kernel_surface, _f_mac_random)


def discover_features() -> list:
    features = []
    for build in BUILDERS:
        try:
            result = build()
        except Exception as exc:   # one broken probe must never crash the whole app
            print(f"[ironclad] probe {build.__name__} failed: {exc}", file=sys.stderr)
            continue
        if result:
            features.extend(result if isinstance(result, list) else [result])
    return features


def usb_lockdown_feature():
    """The charge-only lockdown feature, or None when this computer exposes no USB controllers.

    Built directly (not through discover_features) so a page can refresh one state cheaply
    without probing every other protection.
    """
    try:
        return _f_usb_lockdown()
    except Exception:
        logging.exception("USB lockdown feature could not be built")
        return None


def fingerprint_feature():
    """The fingerprint-reader lock feature, or None when no reader is present."""
    try:
        return _f_fingerprint()
    except Exception:
        logging.exception("fingerprint feature could not be built")
        return None


# ==========================================================================
# 6. READ-ONLY SYSTEM POSTURE CHECKS
# ==========================================================================
def posture_checks() -> list:
    """Things you cannot toggle from a GUI but should know. Each item: title, level(ok|warn|info), detail, hint."""
    out = []

    def add(title, level, detail, hint=""):
        out.append({"title": title, "level": level, "detail": detail, "hint": hint})

    # Secure Boot (last byte of the EFI variable is the value)
    if not os.path.isdir("/sys/firmware/efi"):
        add("Secure Boot", "info", "Booted in legacy BIOS mode (no UEFI).")
    else:
        value = None
        for p in glob.glob("/sys/firmware/efi/efivars/SecureBoot-*"):
            try:
                with open(p, "rb") as fh:
                    value = fh.read()[-1]
            except (OSError, IndexError):
                pass
        if value == 1:
            add("Secure Boot", "ok", "Enabled.")
        else:
            add("Secure Boot", "warn", "Disabled or unreadable.", "Arch: set it up with 'sbctl' (pacman -S sbctl).")

    # IOMMU
    summary = iommu_summary()
    if summary == "IOMMU on":
        add("IOMMU / DMA protection", "ok", "Active.")
    else:
        add("IOMMU / DMA protection", "warn", summary + ".",
            "Add intel_iommu=on (Intel) or amd_iommu=on (AMD) to the kernel command line; avoid iommu=pt.")

    # Kernel lockdown
    raw = read("/sys/kernel/security/lockdown")
    mode = re.search(r"\[(\w+)\]", raw)
    if not raw:
        add("Kernel lockdown", "info", "Not exposed by this kernel.")
    elif mode and mode.group(1) != "none":
        add("Kernel lockdown", "ok", f"Mode: {mode.group(1)}.")
    else:
        add("Kernel lockdown", "warn", "Mode: none.", "Add lockdown=integrity to the kernel command line.")

    # Thunderbolt security level
    levels = [read(f"{d}/security") for d in glob.glob("/sys/bus/thunderbolt/devices/domain*")]
    if levels:
        bad = [lv for lv in levels if lv == "none"]
        add("Thunderbolt security level", "warn" if bad else "ok", f"Level: {', '.join(levels)}.",
            "Set 'User' or 'Secure' connection in the firmware (BIOS) menu." if bad else "")

    # Disk encryption (device-mapper UUIDs start with CRYPT- for LUKS)
    crypt = [p for p in glob.glob("/sys/block/dm-*/dm/uuid") if read(p).startswith("CRYPT-")]
    if crypt:
        add("Disk encryption (LUKS)", "ok", f"{len(crypt)} encrypted volume(s) active.")
    else:
        add("Disk encryption (LUKS)", "warn", "No encrypted volume detected.", "A stolen laptop exposes all data. Use LUKS.")

    # Firewall: only query systemd when it is actually running. Containers,
    # chroots and non-systemd distros must not produce noisy false warnings.
    active = []
    systemd_running = os.path.isdir("/run/systemd/system")
    if systemd_running and shutil.which("systemctl"):
        for svc in ("nftables", "ufw", "firewalld"):
            try:
                result = subprocess.run(["systemctl", "is-active", "--quiet", svc],
                                        capture_output=True, text=True, timeout=3)
                if result.returncode == 0:
                    active.append(svc)
            except (OSError, subprocess.SubprocessError):
                continue
    if active:
        add("Firewall", "ok", f"Active: {', '.join(active)}.")
    elif systemd_running:
        add("Firewall", "warn", "No firewall service is active.", "Arch: sudo pacman -S ufw && sudo systemctl enable --now ufw")
    else:
        add("Firewall", "info", "Service-manager firewall status unavailable (systemd is not running).")

    # CPU vulnerabilities
    vuln = [os.path.basename(p) for p in glob.glob("/sys/devices/system/cpu/vulnerabilities/*")
            if read(p).startswith("Vulnerable")]
    if vuln:
        add("CPU vulnerability mitigations", "warn", f"Unmitigated: {', '.join(vuln)}.", "Update the kernel and CPU microcode (intel-ucode / amd-ucode).")
    else:
        add("CPU vulnerability mitigations", "ok", "No unmitigated vulnerabilities reported.")
    return out


# ==========================================================================
# 7. THE ROOT HELPER: validate -> execute -> roll back on failure
# ==========================================================================
IFACE_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,15}$")
MODULE_RE = re.compile(r"^[A-Za-z0-9_\-]+$")
SYSCTL_RE = re.compile(r"^[a-z0-9_]+(\.[a-z0-9_\-]+)+$")
BUS_PATH_RE = re.compile(r"^[0-9]+-[0-9]+(\.[0-9]+)*$")
AUTH_ID_RE = re.compile(r"^IC-[0-9A-F]{5}(-[0-9A-F]{5}){3}$")
SMART_DEV_RE = re.compile(r"^/dev/(sd[a-z]{1,2}|nvme[0-9]+n[0-9]+|hd[a-z])$")
STATE_KEYS = {"thunderbolt"}


def _in(*allowed):
    return lambda v, p=None: v in allowed


def _word(v, p=None):
    return re.match(r"^[a-z0-9_\-]{1,40}$", v) is not None


def _pwm_ok(v, p=None):
    """A fan may never be commanded below ~40% (102/255): overheating protection."""
    return v.isdigit() and 102 <= int(v) <= 255


def _percent(lo, hi):
    return lambda v, p=None: v.isdigit() and lo <= int(v) <= hi


def _backlight_ok(v, p=None):
    """Never below ~2% (a black screen is hard to recover from) and never above the hardware maximum."""
    try:
        top = int(read(os.path.join(os.path.dirname(p), "max_brightness")))
    except (ValueError, TypeError):
        return False
    return v.isdigit() and max(1, top // 50) <= int(v) <= top


def _kbd_top(p):
    try:
        return int(read(os.path.join(os.path.dirname(p), "max_brightness")))
    except (ValueError, TypeError):
        return None


def _kbd_led_ok(v, p=None):
    """Keyboard backlight: 0 (off) up to the LED's own max_brightness. Off is harmless, so unlike the screen it is allowed."""
    top = _kbd_top(p)
    return top is not None and top > 0 and v.isdigit() and int(v) <= top


def _kbd_rgb_ok(v, p=None):
    """Multicolour keyboard LED: 1-4 channel intensities, each 0..max_brightness."""
    top = _kbd_top(p)
    parts = v.split(" ")
    return (top is not None and top > 0 and 1 <= len(parts) <= 4
            and all(x.isdigit() and len(x) <= 5 and int(x) <= top for x in parts))


# (regex on the REAL path, value check(value, real_path), allowed in the low-privilege "tune" scope?)
# This table is the ONLY way the helper writes to /sys or /proc.
SAFE_WRITES = [
    (r"^/sys/bus/[a-z0-9_]+/drivers/[A-Za-z0-9_.\-]+/(bind|unbind)$",
     lambda v, p=None: re.match(r"^[0-9A-Za-z:.\-]{1,64}$", v) is not None, False),
    (r"^/sys/devices/.+/authorized$", _in("0", "1"), False),
    (r"^/sys/devices/.+/authorized_default$", _in("0", "1", "2"), False),
    (r"^/sys/devices/system/cpu/(cpu[0-9]+/cpufreq|cpufreq/policy[0-9]+)/scaling_governor$", _word, True),
    (r"^/sys/devices/system/cpu/(cpu[0-9]+/cpufreq|cpufreq/policy[0-9]+)/energy_performance_preference$", _word, True),
    (r"^/sys/devices/system/cpu/intel_pstate/no_turbo$", _in("0", "1"), True),
    (r"^/sys/devices/system/cpu/cpufreq/boost$", _in("0", "1"), True),
    (r"^/sys/devices/system/cpu/smt/control$", _in("on", "off"), True),
    (r"^/sys/firmware/acpi/platform_profile$", _word, True),
    (r"^/sys/devices/.+/hwmon/hwmon[0-9]+/pwm[0-9]+$", _pwm_ok, True),
    (r"^/sys/devices/.+/hwmon/hwmon[0-9]+/pwm[0-9]+_enable$", _in("1", "2", "5"), True),
    (r"^/sys/devices/.+/backlight/[^/]+/brightness$", _backlight_ok, True),
    (r"^/sys/devices/.+/leds/[^/]*(kbd|keyboard)[^/]*/brightness$", _kbd_led_ok, True),
    (r"^/sys/devices/.+/leds/[^/]*(kbd|keyboard)[^/]*/multi_intensity$", _kbd_rgb_ok, True),
    (r"^/sys/devices/.+/power_supply/[^/]+/charge_(control_end_threshold|stop_threshold)$", _percent(50, 100), True),
    (r"^/sys/devices/.+/power_supply/[^/]+/charge_(control_start_threshold|start_threshold)$", _percent(0, 99), True),
    (r"^/sys/devices/.+/(conservation_mode|battery_life_extender)$", _in("0", "1"), True),
    (r"^/sys/devices/.+/queue/scheduler$", _word, True),
    (r"^/proc/acpi/ibm/fan$", lambda v, p=None: re.match(r"^level (auto|[2-7]|full-speed)$", v) is not None, True),
]
TUNE_SYSCTL = {"vm.swappiness": (0, 200), "vm.vfs_cache_pressure": (10, 500)}


def _check_write(path: str, value: str, scope: str) -> str:
    # Resolve the parent but never resolve/follow the final sysfs/procfs node.
    # The final component is opened with O_NOFOLLOW by _write_raw, closing the
    # symlink gap between validation and the actual privileged write.
    parent = os.path.realpath(os.path.dirname(path))
    real = os.path.join(parent, os.path.basename(path))
    for pattern, check, tune_ok in SAFE_WRITES:
        if re.match(pattern, real) and check(value, real):
            if scope == "tune" and not tune_ok:
                raise ValueError("this path is not allowed in the tune scope")
            if os.path.islink(real):
                raise ValueError("refusing to write through a symlinked sysfs/procfs attribute")
            return real
    raise ValueError(f"refusing to write {value!r} to {path}")


def _conf_path(p) -> Path:
    path = Path(os.path.normpath(p))
    if path.parent not in ALLOWED_CONF_DIRS or path.parent.resolve() != path.parent:
        raise ValueError(f"refusing to touch {p}: configuration directory is not canonical")
    if "ironclad" not in path.name:
        raise ValueError(f"refusing to touch {p}")
    if path == USB_TRUST_RULE:
        raise ValueError("the USB trust file is generated from the device registry only")
    return path


def _sysctl_path(key) -> str:
    if not SYSCTL_RE.match(key):
        raise ValueError(f"bad sysctl key {key}")
    return "/proc/sys/" + key.replace(".", "/")


def _validate(a: dict, scope: str = "apply") -> None:
    """Reject anything not on the allow-list BEFORE a single change is made."""
    op = a.get("op")
    if op == "sysfs":
        _check_write(a["path"], str(a["value"]), scope)
        return
    if scope == "tune" and op == "sysctl":
        bounds = TUNE_SYSCTL.get(a["key"])
        if not bounds or not str(a["value"]).isdigit() or not bounds[0] <= int(a["value"]) <= bounds[1]:
            raise ValueError("this sysctl value is not allowed in the tune scope")
        return
    if op in ("remember", "forget"):
        if not re.match(r"^[a-z0-9_:\-]{1,40}$", str(a.get("key", ""))):
            raise ValueError("bad settings key")
        if op == "remember":
            inner = a.get("actions")
            if not isinstance(inner, list) or not inner or len(inner) > 200:
                raise ValueError("nothing to remember")
            for x in inner:
                if x.get("op") not in ("sysfs", "sysctl", "run"):
                    raise ValueError(f"cannot remember operation {x.get('op')}")
                _validate(x, scope)          # exactly the same rules, in the same scope, as running it now
        return
    if scope != "apply" and op != "smart":
        raise ValueError(f"operation '{op}' is not allowed in the {scope} scope")
    if op in ("write", "remove"):
        _conf_path(a["path"])
        if op == "write" and not isinstance(a.get("content"), str):
            raise ValueError("write needs text content")
    elif op == "modprobe":
        if not MODULE_RE.match(a["module"]):
            raise ValueError("bad module name")
    elif op in ("sysctl", "sysctl_restore"):
        _sysctl_path(a["key"])
        if not re.match(r"^-?[0-9]+$", str(a.get("value", a.get("fallback")))):
            raise ValueError("bad sysctl value")
    elif op == "state_set":
        if a["key"] not in STATE_KEYS:
            raise ValueError("bad state key")
    elif op == "device_enroll":
        if not BUS_PATH_RE.match(a["bus_path"]) or not isinstance(a.get("label"), str):
            raise ValueError("bad device reference")
    elif op == "device_revoke":
        if not AUTH_ID_RE.match(a["auth_id"]):
            raise ValueError("bad auth id")
    elif op == "smart":
        if not SMART_DEV_RE.match(a["dev"]):
            raise ValueError("bad disk device")
    elif op == "trust_sync":
        pass
    elif op == "setting":
        name, value = a.get("name"), str(a.get("value", ""))
        ok = ((name == "hostname" and re.match(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", value))
              or (name == "timezone" and re.match(r"^[A-Za-z0-9_+\-]+(/[A-Za-z0-9_+\-]+){0,2}$", value)
                  and os.path.isfile("/usr/share/zoneinfo/" + value))
              or (name == "ntp" and value in ("true", "false"))
              or (name == "keymap" and re.match(r"^[A-Za-z0-9_.\-]{1,40}$", value)))
        if not ok:
            raise ValueError(f"bad value for {name}")
    elif op == "pam":
        if a.get("module") not in PAM_MODULES or a.get("target") not in PAM_SERVICES or not isinstance(a.get("enable"), bool):
            raise ValueError("bad PAM request")
    elif op == "howdy":
        kind = a.get("kind")
        if kind not in ("add", "remove", "clear", "list", "camera") or not USER_RE.match(str(a.get("user", ""))):
            raise ValueError("bad face-unlock request")
        if kind == "remove" and not re.fullmatch(r"\d{1,6}", str(a.get("id", ""))):
            raise ValueError("bad face model id")
        if kind == "camera" and not re.fullmatch(r"/dev/video\d{1,3}|/dev/v4l/by-(?:path|id)/[A-Za-z0-9:._+\-]{1,160}-video-index\d", str(a.get("device", ""))):
            raise ValueError("bad camera device")
    elif op == "run":
        v = a["argv"]
        ok = (v == ["udevadm", "control", "--reload-rules"] or v == ["fstrim", "-av"]
              or v == ["systemctl", "reload", "NetworkManager"]
              or (len(v) == 3 and v[0] == "rfkill" and v[1] in ("block", "unblock") and v[2] in ("wifi", "wwan"))
              or (len(v) == 5 and v[:3] == ["ip", "link", "set"] and IFACE_RE.match(v[3]) and v[4] in ("up", "down"))
              or (len(v) == 3 and v[0] == "pam-auth-update" and v[1] in ("--enable", "--disable") and v[2] in ("fprintd", "howdy"))
              or (len(v) == 3 and v[0] == "authselect" and v[1] in ("enable-feature", "disable-feature")
                  and v[2] == "with-fingerprint")
              or (len(v) == 3 and v[0] == "systemctl" and v[1] in ("restart", "reset-failed")
                  and re.fullmatch(r"[A-Za-z0-9:_.@-]{1,100}\.(service|timer|socket|mount|automount|path|swap)", v[2])))
        if not ok:
            raise ValueError(f"command not allowed: {v}")
    else:
        raise ValueError(f"unknown operation: {op}")


# --- biometrics (v12.19): PAM lines and Howdy, both strictly table-driven ---------------------------------------
PAM_MODULES = {"fprintd": "pam_fprintd.so", "howdy": "pam_howdy.so"}
PAM_SERVICES = {
    "sudo": ("sudo", "sudo-i"),
    "login": ("login", "gdm-password", "sddm", "lightdm", "lxdm", "greetd", "ly", "kde", "cosmic-greeter", "polkit-1",
              "swaylock", "hyprlock", "i3lock", "i3lock-color", "gtklock", "waylock", "xscreensaver",
              "cinnamon-screensaver", "mate-screensaver", "xfce4-screensaver"),
}
PAM_MARK = "# ironclad-bio"
PAM_DIR = Path("/etc/pam.d")
PAM_VENDOR_DIRS = (Path("/usr/lib/pam.d"), Path("/usr/etc/pam.d"))   # openSUSE / Arch-style vendor defaults
PAM_BACKUP_DIR = Path("/var/lib/ironclad/pam-backup")
HOWDY_CONFIG = Path("/etc/howdy/config.ini")
USER_RE = re.compile(r"^[a-z_][a-z0-9_\-]{0,31}$")


def describe(a: dict) -> str:
    op = a["op"]
    return {
        "write": lambda: f"write {a.get('path')}",
        "remove": lambda: f"remove {a.get('path')}",
        "sysfs": lambda: f"echo {a.get('value')} > {a.get('path')}",
        "modprobe": lambda: f"modprobe {'-r ' if a.get('remove') else ''}{a.get('module')}",
        "sysctl": lambda: f"sysctl {a.get('key')}={a.get('value')}",
        "sysctl_restore": lambda: f"restore sysctl {a.get('key')}",
        "state_set": lambda: f"remember {a.get('key')}",
        "device_enroll": lambda: f"enroll USB device {a.get('bus_path')}",
        "device_revoke": lambda: f"revoke {a.get('auth_id')}",
        "trust_sync": lambda: "regenerate USB trust rules from registry",
        "smart": lambda: f"smartctl health check {a.get('dev')}",
        "setting": lambda: f"set {a.get('name')} = {a.get('value')}",
        "remember": lambda: f"remember '{a.get('key')}' for every boot",
        "forget": lambda: f"forget '{a.get('key')}'",
        "run": lambda: " ".join(a.get("argv", [])),
        "pam": lambda: f"{'enable' if a.get('enable') else 'disable'} {a.get('module')} for {a.get('target')} authentication",
        "howdy": lambda: f"face unlock: {a.get('kind')}",
    }[op]()


def _atomic_write(path: Path, content: str, mode=0o644) -> None:
    """Atomically replace a file using a unique, exclusive, no-follow temp file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(12)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(tmp), flags, mode)
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(str(tmp), mode)
        os.replace(str(tmp), str(path))
        # Persist the directory entry as well as the file contents.
        dir_fd = os.open(str(path.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _write_raw(path: str, value: str) -> None:
    """Write one already-validated procfs/sysfs attribute without following a leaf symlink."""
    flags = os.O_WRONLY | os.O_TRUNC | getattr(os, "O_CLOEXEC", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"refusing to write non-regular kernel attribute: {path}")
        with os.fdopen(fd, "w", closefd=False) as fh:
            fh.write(value)
            fh.flush()
    finally:
        os.close(fd)


def _unlink(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def _restore_file(path: Path, old) -> None:
    if old is None:
        _unlink(path)
    else:
        _atomic_write(path, old)


def _write_with_undo(path: Path, content: str, undo: list) -> None:
    old = path.read_text() if path.exists() else None
    _atomic_write(path, content)
    undo.append(lambda: _restore_file(path, old))


def _copy_secure(src: Path, dst: Path, mode: int) -> None:
    """Copy a trusted file through an exclusive temporary file; never follow a temp symlink."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(f".{dst.name}.{secrets.token_hex(12)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(tmp), flags, mode)
    try:
        with os.fdopen(fd, "wb") as out, open(src, "rb") as inp:
            shutil.copyfileobj(inp, out, 1024 * 1024)
            out.flush()
            os.fsync(out.fileno())
        os.chmod(str(tmp), mode)
        os.replace(str(tmp), str(dst))
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _heal_from_mirror() -> None:
    """If /var/lib/ironclad was wiped but the /etc/ironclad copy survives, bring the key and registry back."""
    for name, dest, mode in (("secret.key", SECRET_FILE, 0o600), ("devices.json", DEVICES_FILE, 0o644)):
        src = MIRROR_DIR / name
        if not dest.exists() and src.exists():
            _copy_secure(src, dest, mode)


def _secret() -> bytes:
    """Machine secret for registry HMACs. Created once, readable by root only (0600)."""
    _heal_from_mirror()
    try:
        return SECRET_FILE.read_bytes()
    except OSError:
        if os.geteuid() != 0:
            raise PermissionError("the registry key is root-only")
        SECRET_FILE.parent.mkdir(parents=True, exist_ok=True)
        key = secrets.token_bytes(32)
        fd = os.open(str(SECRET_FILE), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(key)
        return key


def _verified_registry():
    """Verify the registry. If the primary copy is damaged but the mirror is intact (and newer), repair from it."""
    key = _secret()
    primary_problem = ""
    try:
        primary_events = _read_events_strict(DEVICES_FILE)
        good, problem = registry_verify(primary_events, key)
    except ValueError as exc:
        good, problem = [], str(exc)
        primary_problem = problem
    if problem:
        try:
            mirror_events = _read_events_strict(MIRROR_DIR / "devices.json")
            mgood, mproblem = registry_verify(mirror_events, key)
        except ValueError as exc:
            mgood, mproblem = [], str(exc)
        if not mproblem and (primary_problem or len(mgood) > len(good)):
            _copy_secure(MIRROR_DIR / "devices.json", DEVICES_FILE, 0o644)
            return key, mgood
        raise ValueError(f"device registry integrity check failed ({problem}). "
                         "Run 'ironclad_core.py --registry-reset' as root after investigating.")
    return key, good


def _append_event(key, good, event, undo):
    event.update({"seq": len(good) + 1, "prev": good[-1]["mac"] if good else ZERO_MAC, "time": int(time.time())})
    event["mac"] = _event_mac(key, event)
    events = good + [event]
    blob = json.dumps({"events": events}, indent=1)
    _write_with_undo(DEVICES_FILE, blob, undo)
    _write_with_undo(MIRROR_DIR / "devices.json", blob, undo)            # backup copy that survives /var/lib being wiped
    if not (MIRROR_DIR / "secret.key").exists():
        _copy_secure(SECRET_FILE, MIRROR_DIR / "secret.key", 0o600)
    _sync_trust(events, undo)


def _sync_trust(events, undo):
    _write_with_undo(USB_TRUST_RULE, render_trust_rules(list(registry_active(events).values())), undo)


def _op_device_enroll(a, undo):
    d = f"/sys/bus/usb/devices/{a['bus_path']}"
    vid, pid, serial = read(d + "/idVendor").lower(), read(d + "/idProduct").lower(), read(d + "/serial")
    if not vid or not pid:
        raise ValueError("USB device not found")
    if serial and serial == _clean(serial):
        bind, port, fp = "serial", "", device_fp(vid, pid, serial)
    else:       # no usable serial number: bind the trust to the physical port
        bind, port, serial, fp = "port", a["bus_path"], "", device_fp(vid, pid, "port:" + a["bus_path"])
    key, good = _verified_registry()
    existing = registry_active(good).get(fp)
    if existing:
        raise ValueError(f"already enrolled as {existing['auth_id']} (IDs cannot be duplicated)")
    label = _clean(a["label"])[:40] or f"{vid}:{pid}"
    _append_event(key, good, {"type": "enroll", "auth_id": auth_id_for(key, fp), "fp": fp, "vid": vid, "pid": pid,
                              "serial": serial, "bind": bind, "port": port, "label": label}, undo)


def _op_device_revoke(a, undo):
    key, good = _verified_registry()
    target = [e for e in registry_active(good).values() if e["auth_id"] == a["auth_id"]]
    if not target:
        raise ValueError("that AUTH ID is not currently enrolled")
    e = target[0]
    _append_event(key, good, {"type": "revoke", "auth_id": e["auth_id"], "fp": e["fp"],
                              "vid": e["vid"], "pid": e["pid"], "serial": e["serial"], "bind": e.get("bind", "serial"),
                              "port": e.get("port", ""), "label": e["label"]}, undo)


def _pam_module_found(so: str) -> bool:
    dirs = ["/lib/security", "/lib64/security", "/usr/lib/security", "/usr/lib64/security"]
    dirs += glob.glob("/lib/*/security") + glob.glob("/usr/lib/*/security")
    return any(os.path.isfile(os.path.join(d, so)) for d in dirs)


def _pam_strip(text: str, so: str) -> str:
    return "".join(l for l in text.splitlines(True) if not (PAM_MARK in l and so in l))


def _pam_insert(text: str, line: str):
    """Put `line` just before the first auth / @include line, so it is tried first. None = no auth stack found."""
    lines = text.splitlines(True)
    stack = re.compile(r"\s*(@include\b|auth\s+\S+\s+(include|substack)\b|auth\b.*\bpam_(unix|sss|ldap|krb5|winbind|systemd_home)\.so)")
    at = next((i for i, l in enumerate(lines) if stack.match(l)), None)       # just before the real password check ...
    if at is None:
        at = next((i for i, l in enumerate(lines) if re.match(r"\s*auth\b", l)), None)   # ... else before the first auth line
    if at is None:
        return None
    return "".join(lines[:at] + [line + "\n"] + lines[at:])


def _op_pam(a: dict, undo: list, outputs: list) -> None:
    """Add or remove ONE marked 'auth sufficient' line (password stays the fallback) in the listed PAM service files.
    Only plain files are touched (never symlinks, e.g. authselect-managed ones); the first original is kept as a backup."""
    so, enable = PAM_MODULES[a["module"]], a["enable"]
    if enable and not _pam_module_found(so):
        raise RuntimeError(f"{so} is not installed, so it cannot be enabled (install the PAM package first)")
    changed, seen = [], 0
    for svc in PAM_SERVICES[a["target"]]:
        path = PAM_DIR / svc
        if path.is_symlink():
            continue                                    # managed elsewhere (authselect, NixOS): never edited in place
        src = path
        if not path.exists():                           # vendor default only: write an /etc override of it
            src = next((d / svc for d in PAM_VENDOR_DIRS if (d / svc).is_file() and not (d / svc).is_symlink()), None)
            if src is None:
                continue
        elif not path.is_file():
            continue
        seen += 1
        existed = path.exists()
        old = src.read_text()
        new = _pam_strip(old, so)
        if enable:
            new = _pam_insert(new, f"auth       sufficient   {so}   {PAM_MARK}")
            if new is None:
                continue
        if new == old:
            continue
        backup = PAM_BACKUP_DIR / (svc + ".orig")
        if not backup.exists():
            _atomic_write(backup, old, 0o600)
        mode = stat.S_IMODE(src.stat().st_mode)
        _atomic_write(path, new, mode)
        undo.append(lambda p=path, o=old, m=mode, e=existed: _atomic_write(p, o, m) if e else _unlink(p))
        changed.append(svc)
    if enable and not seen:
        raise RuntimeError("no editable PAM service file was found for this target; use your distribution's own tool")
    outputs.append({"pam": a["target"], "module": so, "enable": enable, "changed": changed})


def _op_howdy(a: dict, undo: list, outputs: list) -> None:
    import pwd
    kind, user = a["kind"], a["user"]
    try:
        entry = pwd.getpwnam(user)
    except KeyError:
        raise ValueError(f"unknown user {user}")
    if entry.pw_uid < 1000:
        raise ValueError("face unlock is only managed for normal user accounts")
    if kind == "camera":
        if not HOWDY_CONFIG.is_file():
            raise RuntimeError("Howdy is not configured (/etc/howdy/config.ini was not found)")
        old = HOWDY_CONFIG.read_text()
        new, n = re.subn(r"(?m)^(device_path\s*=\s*).*$", lambda m: m.group(1) + a["device"], old, count=1)
        if not n:
            raise RuntimeError("device_path was not found in the Howdy configuration")
        mode = stat.S_IMODE(HOWDY_CONFIG.stat().st_mode)
        _atomic_write(HOWDY_CONFIG, new, mode)
        undo.append(lambda: _atomic_write(HOWDY_CONFIG, old, mode))
        outputs.append({"howdy": "camera", "rc": 0, "text": a["device"]})
        return
    exe = shutil.which("howdy")
    if not exe:
        raise RuntimeError("Howdy is not installed")
    tail = {"add": ["add"], "remove": ["remove", str(a.get("id"))], "clear": ["clear"], "list": ["list"]}[kind]
    cmd = [exe, "-U", user] + (["-y"] if kind != "list" else []) + tail
    env = dict(os.environ, SUDO_USER=user, SUDO_UID=str(entry.pw_uid), SUDO_GID=str(entry.pw_gid), PKEXEC_UID=str(entry.pw_uid), LC_ALL="C")
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL, env=env)
    text = ((res.stdout or "") + (res.stderr or ""))[-4000:]
    outputs.append({"howdy": kind, "rc": res.returncode, "text": text})
    if res.returncode != 0:
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        if "Average darkness" in text:
            m = re.search(r"Average darkness:\s*([\d.]+).*?Threshold:\s*([\d.]+)", text, re.S)
            nums = f" ({float(m.group(1)):.0f}% of the picture was black, the limit is {float(m.group(2)):.0f}%)" if m else ""
            raise RuntimeError("Howdy's camera picture was almost completely black" + nums + ". With an infrared camera this means its "
                               "emitter (the red light) is not switching on. Use 'Set up IR emitter' once on the Camera card "
                               "(sudo linux-enable-ir-emitter configure). With a colour camera, check the lens is uncovered and the room is lit.")
        if "no face detected" in text.lower():
            raise RuntimeError("No face was found: look straight at the camera in good light and try again.")
        if "as root" in text:
            raise RuntimeError(f"Howdy refused to run (euid {os.geteuid()}): " + " ".join(lines)[:240])
        raise RuntimeError((" | ".join(lines) if lines else f"howdy exited {res.returncode}")[:300])


def _execute(a: dict, undo: list, state: dict, outputs: list, scope: str = "apply") -> None:
    """Run one validated action and register how to UNDO it."""
    op = a["op"]
    if op == "write":
        _write_with_undo(_conf_path(a["path"]), a["content"], undo)
    elif op == "remove":
        path = _conf_path(a["path"])
        old = path.read_text() if path.exists() else None
        _unlink(path)
        undo.append(lambda: _restore_file(path, old) if old is not None else None)
    elif op == "sysfs":
        path = _check_write(a["path"], str(a["value"]), scope)
        undoable = not re.search(r"/(bind|unbind)$", path) and not path.startswith("/proc/")
        old = read(path, None) if undoable else None
        _write_raw(path, str(a["value"]))
        if old is not None:
            undo.append(lambda: _write_raw(path, old))
    elif op == "modprobe":
        cmd = ["modprobe"] + (["-r"] if a["remove"] else []) + ["--", a["module"]]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if res.returncode != 0:
            raise RuntimeError(res.stderr.strip() or f"modprobe exited {res.returncode}")
    elif op == "sysctl":
        path = _sysctl_path(a["key"])
        old = read(path)
        state.setdefault("sysctl", {}).setdefault(a["key"], old)   # remember the ORIGINAL only once
        _write_raw(path, str(a["value"]))
        undo.append(lambda: _write_raw(path, old))
    elif op == "sysctl_restore":
        path = _sysctl_path(a["key"])
        current = read(path)
        target = state.get("sysctl", {}).pop(a["key"], a["fallback"])
        _write_raw(path, str(target))
        undo.append(lambda: _write_raw(path, current))
    elif op == "state_set":
        state[a["key"]] = a["value"]
    elif op == "device_enroll":
        _op_device_enroll(a, undo)
    elif op == "device_revoke":
        _op_device_revoke(a, undo)
    elif op == "trust_sync":
        _, good = _verified_registry()
        _sync_trust(good, undo)
    elif op in ("remember", "forget"):
        data = load_settings()
        if op == "remember":
            data[a["key"]] = {"scope": scope, "actions": a["actions"], "time": int(time.time())}
        else:
            data.pop(a["key"], None)
        _write_with_undo(SETTINGS_FILE, json.dumps(data, indent=1), undo)
    elif op == "setting":
        tool = {"hostname": ["hostnamectl", "set-hostname"], "timezone": ["timedatectl", "set-timezone"],
                "ntp": ["timedatectl", "set-ntp"], "keymap": ["localectl", "set-keymap"]}[a["name"]]
        res = subprocess.run(tool + [str(a["value"])], capture_output=True, text=True, timeout=30)
        if res.returncode != 0:
            raise RuntimeError(res.stderr.strip() or f"{tool[0]} exited {res.returncode} (is systemd in use?)")
    elif op == "smart":
        res = subprocess.run(["smartctl", "-H", "-A", "-i", a["dev"]], capture_output=True, text=True, timeout=60)
        outputs.append({"dev": a["dev"], "rc": res.returncode, "text": (res.stdout or res.stderr)[-6000:]})
    elif op == "pam":
        _op_pam(a, undo, outputs)
    elif op == "howdy":
        _op_howdy(a, undo, outputs)
    elif op == "run":
        v = a["argv"]
        if v[:1] == ["systemctl"] and len(v) == 3:       # recovery only ever touches a unit that is FAILED right now
            chk = subprocess.run(["systemctl", "is-failed", "--quiet", v[2]], capture_output=True, timeout=15)
            if chk.returncode != 0:
                raise RuntimeError(f"{v[2]} is not in a failed state, so IRONCLAD will not touch it")
        res = subprocess.run(a["argv"], capture_output=True, text=True, timeout=60,
                             env=dict(os.environ, DEBIAN_FRONTEND="noninteractive"))
        if res.returncode != 0:
            raise RuntimeError(res.stderr.strip() or f"{a['argv'][0]} exited {res.returncode}")


def apply_plan(plan: list, dry_run: bool = False, scope: str = "apply") -> dict:
    """
    Validate the WHOLE plan first (all-or-nothing). Then execute step by step.
    If a non-soft step fails, every file/sysfs/sysctl/registry change made so far is rolled back.
    'soft' steps (e.g. unloading a busy module) only produce a warning.
    """
    os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    steps, warnings, undo, outputs = [], [], [], []
    state = load_state()
    try:
        if scope not in ("apply", "tune"):
            raise ValueError("invalid privilege scope")
        if not isinstance(plan, list) or len(plan) > 200:
            raise ValueError("plan must be a list containing at most 200 actions")
        for action in plan:
            if not isinstance(action, dict):
                raise ValueError("every plan action must be an object")
            if "soft" in action and not isinstance(action["soft"], bool):
                raise ValueError("soft must be a boolean")
            _validate(action, scope)
        for action in plan:
            steps.append(describe(action))
            if dry_run:
                continue
            try:
                _execute(action, undo, state, outputs, scope)
            except Exception as exc:
                if action.get("soft"):
                    warnings.append(f"{describe(action)}: {exc}")
                else:
                    raise
        if not dry_run and scope == "apply":
            _atomic_write(STATE_FILE, json.dumps(state, indent=2))
    except Exception as exc:
        rollback_errors = []
        for fn in reversed(undo):
            try:
                fn()
            except Exception as rollback_exc:
                rollback_errors.append(str(rollback_exc))
                logging.exception("IRONCLAD rollback operation failed")
        if rollback_errors:
            warnings.append("Rollback was incomplete: " + "; ".join(rollback_errors[:5]))
        return {"ok": False, "error": str(exc), "warnings": warnings, "steps": steps, "outputs": []}
    return {"ok": True, "warnings": warnings, "steps": steps, "outputs": outputs}


def restore_all() -> dict:
    """
    Run by the boot/resume service as root. Re-applies every remembered choice (each one is validated again,
    in its original scope, exactly like a live request) and rebuilds the USB trust rules from the registry.
    One failing item never blocks the others, and nothing here can ever stop the computer from booting.
    """
    results = {}
    for key, item in sorted(load_settings().items()):
        try:
            scope = "tune" if item.get("scope") == "tune" else "apply"
            res = apply_plan(item.get("actions", []), scope=scope)
            results[key] = "ok" if res["ok"] else res["error"]
        except Exception as exc:
            results[key] = f"skipped: {exc}"
    if registry_load():
        res = apply_plan([a_trust_sync()])                       # the rebuild must stand even if udev cannot reload
        results["usb-trust"] = "ok" if res["ok"] else res["error"]
        apply_plan([dict(RELOAD_UDEV, soft=True)])               # rules are also read at the next device event
    return results


# ==========================================================================
# 8. PRIVILEGE BROKER (used by the GUI): root -> pkexec -> sudo
# ==========================================================================
class PrivilegeBroker:
    """
    Chooses the safest way to become root and runs the helper through it.

    Installed system-wide (production) there are THREE tiny root-owned entry points, each bound
    to its own polkit action, so each gets the right level of protection:
        ironclad-helper  -> org.ironclad.apply   admin password/fingerprint EVERY time
        ironclad-tune    -> org.ironclad.tune    fan + performance only, remembered for a few minutes
        ironclad-verify  -> org.ironclad.verify  "is this really you?" (your own password/fingerprint)
    Not installed (development): falls back to 'pkexec python3 ironclad_core.py' or sudo.
    """

    AGENT_HINTS = ("polkit", "policykit", "gnome-shell", "plasmashell", "cosmic")

    def __init__(self):
        self._password = None   # only used for the sudo fallback; wiped by forget()

    @classmethod
    def polkit_agent_running(cls) -> bool:
        """A polkit AGENT is the program that shows the password popup (not polkitd, the daemon)."""
        for comm in glob.glob("/proc/[0-9]*/comm"):
            name = read(comm).lower()
            if name != "polkitd" and any(h in name for h in cls.AGENT_HINTS):
                return True
        return False

    def method(self):
        if os.geteuid() == 0:
            return "root"
        if shutil.which("pkexec") and self.polkit_agent_running():
            return "pkexec"
        return "sudo" if shutil.which("sudo") else None

    def needs_password(self) -> bool:
        return self.method() == "sudo" and self._password is None

    def set_password(self, pw: str) -> None:
        self._password = pw

    def forget(self) -> None:
        self._password = None

    @staticmethod
    def _root_owned(path) -> bool:
        try:
            st = os.stat(path)
        except OSError:
            return False
        return st.st_uid == 0 and not st.st_mode & 0o022

    @classmethod
    def installed(cls) -> bool:
        """True when the root-owned system install is present (the production layout)."""
        return (cls._root_owned(INSTALL_DIR) and cls._root_owned(os.path.join(INSTALL_DIR, "ironclad-helper"))
                and cls._root_owned(os.path.join(INSTALL_DIR, "ironclad_core.py")))

    @classmethod
    def helper_is_trusted(cls) -> bool:
        return cls.installed()

    def _helper_cmd(self, scope: str) -> list:
        wrapper = os.path.join(INSTALL_DIR, "ironclad-tune" if scope == "tune" else "ironclad-helper")
        if self.installed() and os.path.exists(wrapper):
            return [wrapper]
        return [sys.executable, "-I", CORE_PATH] + (["--scope", "tune"] if scope == "tune" else [])

    def apply(self, plan: list, scope: str = "apply") -> dict:
        method = self.method()
        if method == "root":
            return apply_plan(plan, scope=scope)
        if method is None:
            return {"ok": False, "error": "Neither pkexec nor sudo is installed.", "warnings": [], "steps": [], "outputs": []}
        helper = self._helper_cmd(scope) + ["--apply", json.dumps(plan)]
        if method == "pkexec":
            cmd, stdin = ["pkexec"] + helper, None
        else:   # -S read password from stdin, -p '' no prompt text
            cmd, stdin = ["sudo", "-S", "-p", "", "--"] + helper, (self._password or "") + "\n"
        try:
            proc = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=300)
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": "Timed out waiting for authorization.", "warnings": [], "steps": [], "outputs": []}
        except OSError as exc:
            return {"ok": False, "error": f"Could not start privileged helper: {exc}", "warnings": [], "steps": [], "outputs": []}
        except subprocess.SubprocessError as exc:
            return {"ok": False, "error": f"Privileged helper failed: {exc}", "warnings": [], "steps": [], "outputs": []}
        return self._parse(proc, method)

    def polkit_verify_available(self) -> bool:
        return bool(shutil.which("pkexec")) and self.polkit_agent_running()

    def polkit_verify(self) -> bool:
        """Ask polkit to confirm the user's identity (it uses fingerprint or password per the PAM setup)."""
        if not self.polkit_verify_available():
            return False
        verify = os.path.join(INSTALL_DIR, "ironclad-verify")
        cmd = ["pkexec", verify] if (self.installed() and os.path.exists(verify)) else \
              ["pkexec", sys.executable, "-I", CORE_PATH, "--auth-check"]
        try:
            return subprocess.run(cmd, capture_output=True, timeout=300).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    @staticmethod
    def _parse(proc, method) -> dict:
        base = {"warnings": [], "steps": [], "outputs": []}
        lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
        if lines:
            try:
                payload = json.loads(lines[-1])   # the helper prints exactly one JSON line
                if isinstance(payload, dict) and isinstance(payload.get("ok"), bool):
                    for key in ("warnings", "steps", "outputs"):
                        if not isinstance(payload.get(key, []), list):
                            payload[key] = []
                        else:
                            payload.setdefault(key, [])
                    return payload
            except (ValueError, TypeError):
                pass
        err = (proc.stderr or "").strip()
        if method == "pkexec" and proc.returncode in (126, 127):
            return dict(base, ok=False, cancelled=True, error="Authorization cancelled.")
        if method == "sudo" and re.search(r"incorrect password|try again|no password|password is required|Sorry", err, re.I):
            return dict(base, ok=False, auth_failed=True, error="Incorrect password.")
        return dict(base, ok=False, error=err.splitlines()[-1] if err else f"helper exited {proc.returncode}")


def processes_using(globs) -> list:
    """[(pid, name)] of YOUR processes that have these device files open (no 'fuser' needed)."""
    wanted = {os.path.realpath(p) for g in globs for p in glob.glob(g)}
    found = {}
    if not wanted:
        return []
    for fd in glob.glob("/proc/[0-9]*/fd/*"):
        try:
            if os.path.realpath(fd) in wanted:
                pid = int(fd.split("/")[2])
                found[pid] = read(f"/proc/{pid}/comm", "?")
        except (OSError, ValueError):
            continue
    return sorted(found.items())


# ==========================================================================
# 9. COMMAND LINE
# ==========================================================================
def main(forced_scope=None) -> int:
    ap = argparse.ArgumentParser(description="IRONCLAD core: status report and root helper")
    ap.add_argument("--status", action="store_true", help="print JSON status (no root needed)")
    ap.add_argument("--apply", metavar="JSON", help="execute a JSON plan (root only)")
    ap.add_argument("--scope", choices=("apply", "tune"), default="apply", help="privilege scope for --apply")
    ap.add_argument("--dry-run", action="store_true", help="validate and list steps without changing anything")
    ap.add_argument("--auth-check", action="store_true", help="exit 0 (used only to trigger a polkit prompt)")
    ap.add_argument("--registry-reset", action="store_true", help="(root) archive a broken device registry")
    ap.add_argument("--restore", action="store_true", help="(root) re-apply remembered settings and USB trust rules")
    args = ap.parse_args()
    scope = forced_scope or args.scope

    if args.auth_check:
        print(json.dumps({"ok": True}))
        return 0

    if args.restore:
        if os.geteuid() != 0:
            print("must run as root")
            return 2
        for key, outcome in restore_all().items():
            print(f"{key}: {outcome}")
        return 0                                  # never fail the boot

    if args.registry_reset:
        if os.geteuid() != 0:
            print("must run as root")
            return 2
        if DEVICES_FILE.exists():
            dest = DEVICES_FILE.with_name(f"devices.json.archived-{int(time.time())}")
            os.replace(str(DEVICES_FILE), str(dest))
            print(f"archived to {dest}; all devices are now un-enrolled")
        return 0

    if args.status:
        report = []
        for f in discover_features():
            s = f.state()
            report.append({"id": f.id, "title": f.title, "category": f.category,
                           "exposed": s.exposed, "persisted": s.persisted})
        print(json.dumps({"version": VERSION, "features": report, "posture": posture_checks()}, indent=2))
        return 0

    if args.apply is not None:
        if os.geteuid() != 0 and not args.dry_run:
            print(json.dumps({"ok": False, "error": "helper must run as root"}))
            return 2
        try:
            plan = json.loads(args.apply)
            if not isinstance(plan, list):
                raise ValueError("plan must be a JSON list")
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": f"bad plan: {exc}"}))
            return 2
        result = apply_plan(plan, dry_run=args.dry_run, scope=scope)
        print(json.dumps(result))
        return 0 if result["ok"] else 1

    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
