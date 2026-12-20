#!/usr/bin/env python3
"""Keyboard lighting for EVERY keyboard (new in v12.19). No GTK.

No single Linux interface covers every keyboard, so two independent routes are used:

1. SYSFS LEDs (/sys/class/leds/*kbd*, *keyboard*): a laptop's built-in backlight (ThinkPad, ASUS, Dell, HP,
   Apple, System76, ChromeOS, TUXEDO ...). Brightness, and colour where the kernel exposes a multicolour LED
   (multi_intensity). Writes need root, so they are returned as PLANS for ironclad_core and run by the
   helper only when the user clicks (tune scope; ironclad_core re-checks every value).
2. OpenRGB (the `openrgb` command, run as YOU, no root): external and gaming keyboards with per-key RGB
   (Corsair, Razer, Logitech, SteelSeries, Keychron, ASUS Aura ...). Your account needs hidraw access
   (OpenRGB's udev rules).

HONEST LIMITS
  * The OpenRGB route parses `openrgb --list-devices` and sends `--device N --mode M --color A,B,C...`.
    It follows the documented CLI but was NOT run against real OpenRGB hardware in the build sandbox. A
    mismatch surfaces as OpenRGB's own error text, never as a fake success.
  * A USB keyboard whose backlight has neither a kernel LED nor OpenRGB support cannot be driven from
    software. It is listed as detected, with that reason.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import ironclad_core as core

PRESENT, ABSENT, UNKNOWN = "PRESENT", "ABSENT", "UNKNOWN"

LED_NAME = re.compile(r"(kbd|keyboard)", re.I)
_VENDORS = {"tpacpi": "ThinkPad", "thinkpad": "ThinkPad", "asus": "ASUS", "dell": "Dell", "hp": "HP",
            "smc": "Apple", "apple": "Apple", "system76": "System76", "system76_acpi": "System76",
            "chromeos": "ChromeOS", "samsung": "Samsung", "msi": "MSI", "tuxedo": "TUXEDO", "lenovo": "Lenovo",
            "rgb": "RGB", "white": "White", "platform": "Platform"}

RGB = Tuple[int, int, int]


# --------------------------------------------------------------------------- tiny readers
def _read(path, default="", limit=512):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as stream:
            return stream.read(limit).strip()
    except (OSError, ValueError, TypeError):
        return default


def _int(text) -> Optional[int]:
    try:
        return int(str(text).split()[0])
    except (ValueError, IndexError):
        return None


def _clean(text, limit=120) -> str:
    return " ".join(re.sub(r"[\x00-\x1f\x7f]", " ", str(text or "")).split())[:limit]


# =========================================================================== #
# Route 1: sysfs LEDs
# =========================================================================== #
def pretty_name(name: str) -> str:
    prefix = re.split(r":+", name)[0].lower()
    vendor = _VENDORS.get(prefix)
    return f"{vendor} keyboard backlight" if vendor else f"Keyboard backlight ({name})"


def discover_leds(root="/") -> Dict[str, Any]:
    """Keyboard LEDs the kernel exposes. state: PRESENT / ABSENT (leds enumerated, none match) / UNKNOWN."""
    leds = Path(root) / "sys/class/leds"
    devices: List[Dict[str, Any]] = []
    try:
        entries = sorted(leds.glob("*")) if leds.is_dir() else []
    except OSError:
        entries = []
    for d in entries:
        if not LED_NAME.search(d.name):
            continue
        top = _int(_read(d / "max_brightness"))
        if top is None or top <= 0:
            continue
        channels = [c.lower() for c in _read(d / "multi_index").split()]
        intensity = [_int(x) for x in _read(d / "multi_intensity").split()]
        rgb = bool(channels) and len(channels) == len(intensity) and all(i is not None for i in intensity)
        devices.append({"id": d.name, "name": d.name, "label": pretty_name(d.name), "path": str(d),
                        "brightness": _int(_read(d / "brightness")), "max": top, "rgb": rgb,
                        "channels": channels if rgb else [], "intensity": intensity if rgb else []})
    if devices:
        state, reason = PRESENT, f"{len(devices)} keyboard backlight LED(s) found"
    elif leds.is_dir():
        state, reason = ABSENT, ("/sys/class/leds was enumerated and holds no keyboard LED. A USB keyboard with its own "
                                 "lighting is handled by OpenRGB below, not by the kernel.")
    else:
        state, reason = UNKNOWN, "/sys/class/leds is not visible, so a backlight cannot be ruled out."
    return {"schema": 1, "read_only": True, "state": state, "reason": reason, "devices": devices}


def levels(dev: Dict[str, Any]) -> List[Tuple[str, int]]:
    """Buttons for a brightness control: every level when there are few, quarter steps otherwise."""
    top = dev["max"]
    if top <= 6:
        return [("Off" if i == 0 else str(i), i) for i in range(top + 1)]
    return [("Off", 0)] + [(f"{p}%", max(1, round(top * p / 100))) for p in (25, 50, 75, 100)]


def current_label(dev: Dict[str, Any]) -> str:
    b, top = dev.get("brightness"), dev["max"]
    if b is None:
        return "unknown"
    return f"level {b} of {top}" if top <= 6 else f"{round(100 * b / top)}%"


def channel_rgb(dev: Dict[str, Any]) -> Optional[RGB]:
    """Current colour (0-255 per channel) of a multicolour LED, or None."""
    if not dev.get("rgb"):
        return None
    vals = dict(zip(dev["channels"], dev["intensity"]))
    top = dev["max"]
    one = lambda name: max(0, min(255, round((vals.get(name) or 0) * 255 / top)))
    return (one("red"), one("green"), one("blue"))


def rgb_to_intensities(channels: Sequence[str], rgb: Sequence[int], top: int) -> List[int]:
    """Scale 0-255 colour to the LED's own 0..max_brightness range, in the order the kernel lists its channels."""
    want = {"red": rgb[0], "green": rgb[1], "blue": rgb[2]}
    return [max(0, min(top, round(want.get(c.lower(), 0) * top / 255))) for c in channels]


def brightness_plan(dev: Dict[str, Any], level) -> list:
    return [core.a_sysfs(dev["path"] + "/brightness", str(max(0, min(dev["max"], int(level)))))]


def color_plan(dev: Dict[str, Any], rgb: Sequence[int]) -> list:
    if not dev.get("rgb"):
        raise ValueError(f"{dev['name']} has no colour control")
    values = rgb_to_intensities(dev["channels"], [max(0, min(255, int(c))) for c in rgb], dev["max"])
    return [core.a_sysfs(dev["path"] + "/multi_intensity", " ".join(str(v) for v in values))]


def remember_key(dev: Dict[str, Any]) -> str:
    return ("kbd_" + re.sub(r"[^a-z0-9_]", "_", dev["id"].lower()))[:40]       # ironclad_core: ^[a-z0-9_:\-]{1,40}$


def apply_plan(dev: Dict[str, Any], level=None, rgb=None, remember: bool = False) -> list:
    """One plan for brightness and/or colour. With remember=True the same actions are re-applied at every boot."""
    actions: list = []
    if level is not None:
        actions += brightness_plan(dev, level)
    if rgb is not None:
        actions += color_plan(dev, rgb)
    if not actions:
        return []
    return actions + ([core.a_remember(remember_key(dev), actions)] if remember else [])


def forget_plan(dev: Dict[str, Any]) -> list:
    return [core.a_forget(remember_key(dev))]


def is_remembered(dev: Dict[str, Any], settings: Optional[Dict[str, Any]] = None) -> bool:
    data = settings if settings is not None else core.load_settings()
    return isinstance(data, dict) and remember_key(dev) in data


# =========================================================================== #
# Route 2: OpenRGB (per-key RGB for external keyboards)
# =========================================================================== #
_HEADER = re.compile(r"^(\d+):\s+(.+?)\s*$")
_FIELD = re.compile(r"^ {2}([A-Za-z][A-Za-z ]*?):\s*(.*)$")
_TOKEN = re.compile(r"'([^']*)'|\[([^\]]+)\]")


def _tokens(text: str) -> List[str]:
    out = []
    for quoted, bracket in _TOKEN.findall(text or ""):
        name = (quoted or bracket).strip()
        if name:
            out.append(name)
    return out


def parse_openrgb_list(text: str) -> List[Dict[str, Any]]:
    """Parse `openrgb --list-devices`. Tolerant on purpose: modes/zones/LEDs may be on one line or continue on
    indented lines, and the active mode may be written in brackets. Unknown lines are ignored."""
    raw: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    field: Optional[str] = None
    for line in str(text or "").splitlines():
        line = line.rstrip()
        if not line.strip():
            continue
        head = _HEADER.match(line)
        if head and not line.startswith(" "):
            cur = {"index": int(head.group(1)), "name": _clean(head.group(2)), "f": {}}
            raw.append(cur)
            field = None
            continue
        if cur is None:
            continue
        m = _FIELD.match(line)
        if m:
            field = m.group(1).strip().lower()
            cur["f"][field] = m.group(2)
        elif field is not None and line.startswith("    "):
            cur["f"][field] = cur["f"].get(field, "") + " " + line.strip()
    devices = []
    for d in raw:
        f = d["f"]
        modes = list(dict.fromkeys(_tokens(f.get("modes", ""))))
        leds = _tokens(f.get("leds", ""))
        devices.append({"index": d["index"], "name": d["name"], "type": _clean(f.get("type", "")).lower(),
                        "location": _clean(f.get("location", "")), "serial": _clean(f.get("serial", "")),
                        "modes": modes, "zones": _tokens(f.get("zones", "")), "leds": leds, "led_count": len(leds)})
    return devices


def pick_mode(modes: Sequence[str], wanted: Sequence[str]) -> Optional[str]:
    for w in wanted:
        for m in modes:
            if m.lower() == w:
                return m
    return None


def supports_per_key(dev: Dict[str, Any]) -> bool:
    return dev.get("led_count", 0) > 0 and pick_mode(dev.get("modes", []), ("direct", "custom")) is not None


PRESET_COLORS = (("White", (255, 255, 255)), ("Warm", (255, 170, 80)), ("Red", (255, 0, 0)), ("Orange", (255, 110, 0)),
                 ("Yellow", (255, 220, 0)), ("Green", (0, 220, 70)), ("Cyan", (0, 220, 220)), ("Blue", (30, 80, 255)),
                 ("Purple", (150, 50, 255)), ("Pink", (255, 70, 170)))


def parse_hex(text) -> Optional[RGB]:
    """'#FF8800', 'ff8800' or '#f80' -> (255, 136, 0). Anything else -> None (the dialog says why)."""
    m = re.fullmatch(r"\s*#?([0-9a-fA-F]{6}|[0-9a-fA-F]{3})\s*", str(text or ""))
    if not m:
        return None
    h = m.group(1)
    if len(h) == 3:
        h = "".join(c * 2 for c in h)
    return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))


def readable_fg(rgb: Sequence[int]) -> str:
    """Black or white text, whichever reads better on this colour."""
    r, g, b = (max(0, min(255, int(c))) for c in rgb)
    return "#000000" if (0.299 * r + 0.587 * g + 0.114 * b) > 140 else "#FFFFFF"


def hex_of(rgb: Sequence[int]) -> str:
    return "%02X%02X%02X" % tuple(max(0, min(255, int(c))) for c in rgb)


def argv_whole(binary: str, dev: Dict[str, Any], rgb: Sequence[int]) -> List[str]:
    argv = [binary, "--device", str(dev["index"])]
    mode = pick_mode(dev.get("modes", []), ("direct", "static", "custom"))
    if mode:
        argv += ["--mode", mode]
    return argv + ["--color", hex_of(rgb)]


def argv_keys(binary: str, dev: Dict[str, Any], colors: Sequence[Sequence[int]]) -> List[str]:
    """One colour for EVERY LED, in the device's own LED order (so nothing depends on OpenRGB repeating colours)."""
    mode = pick_mode(dev.get("modes", []), ("direct", "custom"))
    if mode is None or dev.get("led_count", 0) <= 0:
        raise ValueError("this keyboard offers no Direct/Custom mode or no per-key LEDs through OpenRGB")
    if len(colors) != dev["led_count"]:
        raise ValueError("a colour is needed for every key")
    return [binary, "--device", str(dev["index"]), "--mode", mode, "--color", ",".join(hex_of(c) for c in colors)]


def argv_mode(binary: str, dev: Dict[str, Any], mode: str) -> List[str]:
    if mode not in dev.get("modes", []):
        raise ValueError(f"{mode!r} is not a mode of {dev['name']}")
    return [binary, "--device", str(dev["index"]), "--mode", mode]


def argv_brightness(binary: str, dev: Dict[str, Any], percent) -> List[str]:
    return [binary, "--device", str(dev["index"]), "--brightness", str(max(0, min(100, int(percent))))]


_SHORT = {"escape": "Esc", "backspace": "Bksp", "caps lock": "Caps", "left shift": "LShift", "right shift": "RShift",
          "left control": "LCtrl", "right control": "RCtrl", "left alt": "LAlt", "right alt": "RAlt",
          "left windows": "LWin", "right windows": "RWin", "left fn": "Fn", "space": "Space", "enter": "Enter",
          "return": "Enter", "delete": "Del", "insert": "Ins", "page up": "PgUp", "page down": "PgDn",
          "print screen": "PrtSc", "scroll lock": "ScrLk", "num lock": "NumLk", "menu": "Menu", "tab": "Tab"}


def key_label(name: str) -> str:
    text = re.sub(r"^(key|keyboard)\s*:\s*", "", str(name), flags=re.I).strip()
    return _SHORT.get(text.lower()) or text[:7] or "?"


def openrgb_setup(which: Callable[[str], Optional[str]] = shutil.which) -> List[str]:
    for tool, command in (("pacman", "sudo pacman -S --needed openrgb"), ("apt-get", "sudo apt install openrgb"),
                          ("dnf", "sudo dnf install openrgb"), ("zypper", "sudo zypper install openrgb"),
                          ("xbps-install", "sudo xbps-install OpenRGB")):
        if which(tool):
            return [command, "# then install OpenRGB's udev rules (package openrgb-udev-rules on some distros) and replug the keyboard"]
    return ["Install OpenRGB with your package manager, plus its udev rules, then replug the keyboard."]


def _call(argv: Sequence[str], run: Optional[Callable], timeout: float) -> Tuple[int, str, str]:
    if run is not None:
        return run(list(argv))
    proc = subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def run_openrgb(argv: Sequence[str], run: Optional[Callable] = None, timeout: float = 25) -> Tuple[bool, str]:
    """Run one OpenRGB command as the user. Returns (ok, one line of text). Never raises."""
    try:
        code, out, err = _call(argv, run, timeout)
    except FileNotFoundError:
        return False, "openrgb is not installed"
    except subprocess.TimeoutExpired:
        return False, f"openrgb did not answer within {timeout:g} s"
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"{type(exc).__name__}: {exc}"
    text = (err.strip() or out.strip())
    first = text.splitlines()[0][:200] if text else ""
    return code == 0, first or ("done" if code == 0 else f"openrgb exited {code}")


def list_openrgb(run: Optional[Callable] = None, which: Callable[[str], Optional[str]] = shutil.which,
                 timeout: float = 25) -> Dict[str, Any]:
    """Everything the OpenRGB card shows. keyboards = devices of type Keyboard; hidden = other RGB devices."""
    binary = which("openrgb")
    out: Dict[str, Any] = {"installed": bool(binary), "binary": binary, "devices": [], "keyboards": [],
                           "hidden": 0, "detail": "", "setup": []}
    if not binary:
        out["detail"] = "OpenRGB is not installed, so per-key lighting of external keyboards is not available."
        out["setup"] = openrgb_setup(which)
        return out
    ok, text = False, ""
    try:
        code, stdout, stderr = _call([binary, "--list-devices"], run, timeout)
        ok, text = code == 0, stdout
        if not ok:
            out["detail"] = "OpenRGB failed: " + ((stderr.strip().splitlines() or [f"exit {code}"])[0][:160])
    except subprocess.TimeoutExpired:
        out["detail"] = f"OpenRGB did not answer within {timeout:g} s."
    except (OSError, subprocess.SubprocessError) as exc:
        out["detail"] = f"OpenRGB could not run: {type(exc).__name__}: {exc}"
    if ok:
        devices = parse_openrgb_list(text)
        out["devices"] = devices
        out["keyboards"] = [d for d in devices if d["type"] == "keyboard"]
        out["hidden"] = len(devices) - len(out["keyboards"])
        if not devices:
            out["detail"] = ("OpenRGB sees no RGB device. Install its udev rules, replug the keyboard and make sure "
                             "the model is supported.")
        elif not out["keyboards"]:
            out["detail"] = f"OpenRGB sees {len(devices)} RGB device(s), none of them a keyboard."
    return out


# =========================================================================== #
# Which keyboards can be controlled (for the "Detected keyboards" card)
# =========================================================================== #
def _similar(a: str, b: str) -> bool:
    wa = {w for w in re.findall(r"[a-z0-9]{3,}", a.lower())}
    wb = {w for w in re.findall(r"[a-z0-9]{3,}", b.lower())}
    return len(wa & wb) >= 2 or a.lower() in b.lower() or b.lower() in a.lower()


def keyboards_overview(inputs: Any, leds: Any, rgb: Any) -> List[Tuple[str, str]]:
    names = [d["name"] for d in ((inputs or {}).get("devices") or []) if isinstance(d, dict) and d.get("kind") == "keyboard"]
    backlights = [d["label"] for d in ((leds or {}).get("devices") or [])]
    rgb_devs = (rgb or {}).get("keyboards") or []
    rows = []
    for name in names:
        match = next((d for d in rgb_devs if _similar(name, d["name"])), None)
        builtin = bool(re.search(r"at translated|internal|built-?in", name, re.I))
        if match:
            rows.append((name, f"per-key RGB through OpenRGB ({match['name']})"))
        elif builtin and backlights:
            rows.append((name, "backlight control: " + ", ".join(backlights)))
        else:
            rows.append((name, "no software lighting control found (no kernel LED, not listed by OpenRGB)"))
    return rows
