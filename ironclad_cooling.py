#!/usr/bin/env python3
"""Fan discovery and fan-control plans for the GTK Cooling & Fans page (new in v12.19). No GTK.

Discovery only READS sysfs/procfs (pass root= in tests). Every change is returned as a PLAN for
ironclad_core (validated as a whole, undoable where the kernel allows it, executed as root by the helper
only when the user clicks). Nothing in this file runs a plan.

Safety floor (enforced AGAIN by ironclad_core's allow-list, so a bug here cannot lower it):
  * no fan is ever commanded below 40 % duty (pwm 102) or ThinkPad level 2;
  * Auto (driver / firmware control) is always one click away;
  * manual speeds are never remembered across reboots (nothing here uses a_remember).

Control routes, in the order they are offered
  1. ThinkPad ACPI  (/proc/acpi/ibm/fan)       needs the driver option fan_control=1
  2. hwmon PWM      (pwmN + pwmN_enable)       desktop boards, some laptops (nct6775, it87, dell-smm ...)
  3. platform profile (/sys/firmware/acpi/platform_profile)  a firmware cooling/performance profile. This is
     NOT a fan speed and is labelled as a firmware profile everywhere.

Run `python3 ironclad_cooling.py` for a read-only JSON report of what this computer exposes.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import ironclad_core as core

PRESENT, ABSENT, UNKNOWN = "PRESENT", "ABSENT", "UNKNOWN"

MIN_PERCENT = 40            # ironclad_core._pwm_ok refuses anything below 102/255
MIN_TP_LEVEL = 2            # ironclad_core allows 'level auto|2..7|full-speed' only
HOT_C = 85.0                # a manual fan with a sensor this hot gets a warning in the UI
TP_FAN = "/proc/acpi/ibm/fan"
PLATFORM_PROFILE = "/sys/firmware/acpi/platform_profile"
TP_CONF = core.MODPROBE_DIR / "ironclad_thinkpad_fan.conf"
DELL_CONF = core.MODPROBE_DIR / "ironclad_dell_fan.conf"
DELL_MODULE = "dell_smm_hwmon"

# (key, label, percent). Nothing here is below MIN_PERCENT (a test enforces it).
PWM_PRESETS = (("quiet", "Quiet", 40), ("medium", "Medium", 60), ("high", "High", 80), ("max", "Max", 100))
# (key, label, command written to /proc/acpi/ibm/fan). Level 2 is the quietest allowed.
THINKPAD_PRESETS = (("auto", "Auto", "level auto"),
                    ("2", "2 (quietest)", "level 2"), ("3", "3", "level 3"), ("4", "4", "level 4"),
                    ("5", "5", "level 5"), ("6", "6", "level 6"), ("7", "7 (maximum)", "level 7"))


# --------------------------------------------------------------------------- tiny readers
def _read(path, default="", limit=4096):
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


def _glob(base, pattern):
    """Matches in natural order (fan2 before fan10, hwmon2 before hwmon10)."""
    try:
        return sorted(Path(base).glob(pattern), key=lambda p: [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", p.name)])
    except OSError:
        return []


def _clean(text, limit=80) -> str:
    return " ".join(re.sub(r"[\x00-\x1f\x7f]", " ", str(text or "")).split())[:limit]


# --------------------------------------------------------------------------- discovery
def discover(root="/") -> Dict[str, Any]:
    """Fans that can be read, the controls that really exist, and why a missing control is missing.

    Result is JSON-serialisable:
      {"state", "vendor", "fans": [...], "controllers": [...], "blockers": [...]}
    state follows the project rule: PRESENT = a fan speed is readable, ABSENT = hwmon was enumerated and no
    fan speed is exposed, UNKNOWN = hwmon is not visible at all. "No control" is an empty controller list plus
    a blocker that explains why; it is never a fake switch.
    """
    root = Path(root)
    hwmon_dir = root / "sys/class/hwmon"
    chips = _glob(hwmon_dir, "hwmon*") if hwmon_dir.is_dir() else []

    tp_file = root / TP_FAN.lstrip("/")
    tp_present = tp_file.exists()
    tp_param = _read(root / "sys/module/thinkpad_acpi/parameters/fan_control").upper()
    tp_control = tp_present and tp_param in ("Y", "1")
    tp_text = _read(tp_file)

    fans: List[Dict[str, Any]] = []
    pwms: List[Dict[str, Any]] = []
    for chip in chips:
        chip_name = _clean(_read(chip / "name") or chip.name, 40)
        chip_fans: Dict[int, Dict[str, Any]] = {}
        for path in _glob(chip, "fan[0-9]*_input"):
            m = re.fullmatch(r"fan(\d+)_input", path.name)
            rpm = _int(_read(path))
            if not m or rpm is None or rpm < 0:
                continue
            n = int(m.group(1))
            entry = {"chip": chip_name, "hwmon": chip.name, "index": n, "name": f"fan{n}",
                     "label": _clean(_read(chip / f"fan{n}_label")) or f"fan{n}", "rpm": rpm}
            fans.append(entry)
            chip_fans[n] = entry
        for path in _glob(chip, "pwm[0-9]*"):
            m = re.fullmatch(r"pwm(\d+)", path.name)
            if not m:
                continue
            n = int(m.group(1))
            enable = chip / f"pwm{n}_enable"
            try:                                  # owner-write bit = root's write access (the helper is root)
                writable = bool(path.stat().st_mode & 0o200)
            except OSError:
                continue
            has_enable = enable.exists()          # some drivers have no pwmN_enable: the speed file alone is the control
            if has_enable:
                try:
                    writable = writable and bool(enable.stat().st_mode & 0o200)
                except OSError:
                    continue
            if not writable:
                continue
            value = _int(_read(path))
            if value is not None and not 0 <= value <= 255:
                value = None
            pwms.append({"id": f"{chip.name}:pwm{n}", "chip": chip_name, "hwmon": chip.name, "index": n,
                         "path": str(path), "enable_path": str(enable) if has_enable else None,
                         "enable": _read(enable) if has_enable else "", "chip_fans": [f["index"] for f in chip_fans.values()],
                         "value": value,
                         "percent": None if value is None else round(value * 100 / 255),
                         "fan": chip_fans.get(n)})

    controllers: List[Dict[str, Any]] = []
    if tp_control:
        m = re.search(r"^level:\s*(\S+)", tp_text, re.M)
        controllers.append({"id": "thinkpad", "kind": "thinkpad", "label": "ThinkPad fan (thinkpad_acpi)",
                            "level": _clean(m.group(1), 20) if m else "unknown", "path": TP_FAN})
    for pwm in pwms:
        if tp_control and pwm["chip"] == "thinkpad":
            continue                                   # the proc interface is the reliable one there
        fan = pwm["fan"]
        controllers.append({"id": pwm["id"], "kind": "pwm",
                            "label": f"{pwm['chip']} / {(fan or {}).get('label') or 'pwm' + str(pwm['index'])}",
                            "entry": pwm})

    # which fan does each control move? pwmN <-> fanN; a chip with more fans than pwm switches shares them
    by_id = {c["id"]: c for c in controllers}
    for c in controllers:
        if c["kind"] == "pwm":
            e = c["entry"]
            chip_pwms = [p for p in pwms if p["hwmon"] == e["hwmon"]]
            chip_all = [f for f in fans if f["hwmon"] == e["hwmon"]]
            if len(chip_pwms) == 1 and len(chip_all) > 1:      # one speed switch for several fans: it moves them all
                mine = chip_all
                e["shared"] = True
            else:
                mine = [f for f in chip_all if f["index"] == e["index"]]
                e["shared"] = False
            for f in mine:
                f["control"] = c["id"]
    if tp_control:
        for f in fans:
            if f["chip"] == "thinkpad" and not f.get("control"):
                f["control"] = "thinkpad"
    for f in fans:
        f.setdefault("control", None)

    pp_path = root / PLATFORM_PROFILE.lstrip("/")
    choices = [c for c in _read(str(pp_path) + "_choices").split() if re.fullmatch(r"[a-z0-9_\-]{1,40}", c)]
    if choices:
        controllers.append({"id": "profile", "kind": "profile", "label": "Firmware thermal profile",
                            "choices": choices, "current": _clean(_read(pp_path), 40) or "unknown"})

    vendor = _clean(_read(root / "sys/class/dmi/id/sys_vendor"), 40)
    blockers: List[Dict[str, Any]] = []
    if tp_present and not tp_control:
        conf_present = (root / str(TP_CONF).lstrip("/")).exists()
        blockers.append({
            "id": "thinkpad-fan-control", "fix": "thinkpad", "conf_present": conf_present,
            "title": "ThinkPad fan control is switched off in the kernel driver",
            "detail": ("The fan speed is readable, but thinkpad_acpi only lets software set it when it is loaded "
                       "with fan_control=1. " +
                       ("That option is already written to /etc/modprobe.d; it applies after the driver reloads "
                        "or at the next boot." if conf_present else
                        "IRONCLAD can write that option for you and reload the driver now."))})
    has_speed_control = any(c["kind"] in ("pwm", "thinkpad") for c in controllers)
    if "dell" in vendor.lower() and not has_speed_control:
        conf_present = (root / str(DELL_CONF).lstrip("/")).exists()
        blockers.append({
            "id": "dell-fan-control", "fix": "dell", "conf_present": conf_present,
            "title": "Dell fan control is not unlocked",
            "detail": ("Dell laptops expose fan control through the dell-smm-hwmon kernel driver, which is read-only unless it "
                       "is loaded with restricted=0. IRONCLAD can write that option and reload the driver. Models the "
                       "driver does not know may need extra options (see the kernel's dell-smm-hwmon documentation); "
                       "if it fails to load, nothing is changed." +
                       (" The option is already written; it applies after the driver reloads or at the next boot." if conf_present else ""))})
    if fans and not has_speed_control and not tp_present:
        blockers.append({"id": "no-writable-fan", "fix": None, "conf_present": False,
                         "title": "No writable fan interface is exposed by this computer",
                         "detail": "Fan speed is readable but the kernel offers no pwm switch for it. " + vendor_hint(vendor)})
    if not fans and not tp_present and chips:
        blockers.append({"id": "no-fan-speed", "fix": None, "conf_present": False,
                         "title": "No fan speed is exposed",
                         "detail": "The kernel reports sensors but no fan tachometer, so there is nothing to show "
                                   "or control. " + vendor_hint(vendor)})

    state = PRESENT if fans else (ABSENT if hwmon_dir.is_dir() else UNKNOWN)
    return {"schema": 1, "read_only": True, "state": state, "vendor": vendor or None, "fans": fans,
            "controllers": controllers, "blockers": blockers}


def vendor_hint(vendor) -> str:
    v = (vendor or "").lower()
    if "dell" in v:
        return "Dell: the dell-smm-hwmon driver (modprobe dell-smm-hwmon restricted=0) exposes fan control on many models."
    if "lenovo" in v:
        return ("Lenovo IdeaPad/Legion/ThinkBook: use the firmware thermal profile when it is listed; "
                "ThinkPads need thinkpad_acpi fan_control=1.")
    if "asus" in v:
        return "ASUS: recent kernels expose fan curves through asus-nb-wmi; the asusctl tool covers older models."
    if v.startswith("hp") or "hewlett" in v:
        return "HP: newer kernels expose a thermal profile through hp-wmi."
    return "Desktop boards usually need the it87 or nct6775 driver (run sensors-detect to see which)."


def is_manual(controller: Dict[str, Any]) -> bool:
    """True when software currently holds the fan (so a hot sensor deserves a warning)."""
    kind = controller.get("kind")
    if kind == "pwm":
        return (controller.get("entry") or {}).get("enable") == "1"
    if kind == "thinkpad":
        return str(controller.get("level") or "").lower() not in ("auto", "unknown", "")
    return False


# --------------------------------------------------------------------------- remembered 'auto' values
def _state_file() -> Path:
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    return Path(base) / "ironclad" / "fan_auto.json"


def _load_auto() -> Dict[str, str]:
    try:
        data = json.loads(_state_file().read_text())
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {k: v for k, v in data.items() if isinstance(k, str) and v in ("2", "5")}


def remember_auto(enable_path: str, current: str) -> None:
    """Save the fan's own automatic-mode value (2 or 5) once, so Auto restores exactly what the driver used."""
    if current not in ("2", "5"):
        return
    data = _load_auto()
    if enable_path in data:
        return
    data[enable_path] = current
    try:
        path = _state_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data))
    except OSError:
        pass


def auto_value(enable_path: str) -> str:
    return _load_auto().get(enable_path, "2")


# --------------------------------------------------------------------------- plans (never executed here)
def clamp_percent(percent) -> int:
    return max(MIN_PERCENT, min(100, int(percent)))


def custom_percent(text) -> Optional[int]:
    """'60' or '60%' -> 60. Anything outside MIN_PERCENT..100, or not a number -> None (the dialog says why)."""
    m = re.fullmatch(r"\s*(\d{1,3})\s*%?\s*", str(text or ""))
    if not m:
        return None
    value = int(m.group(1))
    return value if MIN_PERCENT <= value <= 100 else None


def pwm_plan(entry: Dict[str, Any], percent) -> list:
    pct = clamp_percent(percent)
    value = core.a_sysfs(entry["path"], str(round(pct * 255 / 100)))
    if not entry.get("enable_path"):
        return [value]
    remember_auto(entry["enable_path"], entry.get("enable") or "")
    return [core.a_sysfs(entry["enable_path"], "1"), value]


def pwm_auto_plan(entry: Dict[str, Any]) -> list:
    """Back to firmware control. A fan with no pwmN_enable has no such switch: the plan is empty (the UI hides Auto)."""
    if not entry.get("enable_path"):
        return []
    return [core.a_sysfs(entry["enable_path"], auto_value(entry["enable_path"]))]


def all_pwm_plan(entries, percent) -> list:
    """One plan that sets every given fan to the same percentage."""
    plan: list = []
    for e in entries:
        plan += pwm_plan(e, percent)
    return plan


def all_auto_plan(entries) -> list:
    plan: list = []
    for e in entries:
        plan += pwm_auto_plan(e)
    return plan


def thinkpad_plan(key: str) -> list:
    for k, _label, command in THINKPAD_PRESETS:
        if k == str(key):
            return [core.a_sysfs(TP_FAN, command)]
    raise ValueError(f"unknown ThinkPad fan level {key!r}")


def profile_plan(choice: str, choices: List[str]) -> list:
    if choice not in choices:
        raise ValueError(f"{choice!r} is not an available profile")
    return [core.a_sysfs(PLATFORM_PROFILE, choice)]


def enable_thinkpad_plan(reload_now: bool = True) -> list:
    """Write the driver option; optionally reload thinkpad_acpi so it applies now (soft: a busy driver only warns)."""
    plan = [core.a_write(TP_CONF, core.HEADER + "options thinkpad_acpi fan_control=1\n")]
    if reload_now:
        plan += [core.a_modprobe("thinkpad_acpi", remove=True), core.a_modprobe("thinkpad_acpi", remove=False)]
    return plan


def enable_dell_plan(reload_now: bool = True) -> list:
    """Unlock dell-smm-hwmon fan control (restricted=0). Reload is soft: an unsupported model only warns."""
    plan = [core.a_write(DELL_CONF, core.HEADER + "options dell-smm-hwmon restricted=0\n")]
    if reload_now:
        plan += [core.a_modprobe(DELL_MODULE, remove=True), core.a_modprobe(DELL_MODULE, remove=False)]
    return plan


def disable_dell_plan() -> list:
    return [core.a_remove(DELL_CONF)]


def disable_thinkpad_plan() -> list:
    """Remove the option file. Takes effect at the next boot (the driver is not reloaded)."""
    return [core.a_remove(TP_CONF)]


def main() -> int:
    print(json.dumps(discover(), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
