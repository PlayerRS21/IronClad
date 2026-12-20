#!/usr/bin/env python3
"""Battery charge limits for any laptop (new in v12.19). No GTK; discovery only READS sysfs (pass root= in tests).

Three kernel interfaces cover almost every maker, and only the ones this computer really exposes are offered:
  1. charge_control_end_threshold / charge_stop_threshold (+ optional start threshold): ThinkPad, ASUS, Framework, Huawei,
     LG, System76, Apple Silicon, many Lenovo and Samsung models   -> any limit from 50 % to 100 %
  2. ideapad_acpi conservation_mode (Lenovo IdeaPad / Legion / Yoga): firmware limit of about 55-60 %  -> on / off
  3. samsung-laptop battery_life_extender: firmware limit of about 80 %                               -> on / off
Dell and HP usually offer a limit only in the BIOS; the page then says so instead of showing a dead switch.
Plans go through ironclad_core's allow-list (tune scope); the 50 % floor is enforced there as well.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import ironclad_core as core

PRESENT, ABSENT, UNKNOWN = "PRESENT", "ABSENT", "UNKNOWN"
MIN_LIMIT = 50
PRESETS = (("Maximum lifespan", 60), ("Balanced", 80), ("Full charge", 100))
END_FILES = ("charge_control_end_threshold", "charge_stop_threshold")
START_FILES = ("charge_control_start_threshold", "charge_start_threshold")
TOGGLES = (("ideapad_acpi", "sys/bus/platform/drivers/ideapad_acpi/*/conservation_mode", "Conservation mode", "about 55-60 %"),
           ("samsung", "sys/devices/platform/samsung/battery_life_extender", "Battery life extender", "about 80 %"))


def _read(path, default="", limit=256) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(limit).strip()
    except (OSError, ValueError, TypeError):
        return default


def _int(text) -> Optional[int]:
    try:
        return int(str(text).split()[0])
    except (ValueError, IndexError):
        return None


def _clean(text, n=60) -> str:
    return " ".join(re.sub(r"[\x00-\x1f\x7f]", " ", str(text or "")).split())[:n]


def _writable(path: Path) -> bool:
    try:
        return bool(path.stat().st_mode & 0o200)
    except OSError:
        return False


def health_percent(d: Path) -> Optional[int]:
    for full, design in (("energy_full", "energy_full_design"), ("charge_full", "charge_full_design")):
        a, b = _int(_read(d / full)), _int(_read(d / design))
        if a and b and b > 0:
            return max(0, min(150, round(100 * a / b)))
    return None


def vendor_hint(vendor: str) -> str:
    v = (vendor or "").lower()
    if "dell" in v:
        return "Dell: set 'Primary Battery Charge Configuration' (Custom or Primary AC Use) in the BIOS, or use Dell Command | Configure."
    if v.startswith("hp") or "hewlett" in v:
        return "HP: use 'Battery Health Manager' in the BIOS (Advanced / Power Management)."
    if "lenovo" in v:
        return ("Lenovo: ThinkPads need a kernel with thinkpad_acpi charge thresholds (4.17 or newer); IdeaPad/Legion use conservation "
                "mode (ideapad_acpi); some models only offer it in the BIOS or in Lenovo Vantage.")
    if "asus" in v:
        return "ASUS: asus-nb-wmi exposes a charge limit on kernel 5.4 and newer; otherwise use the BIOS or MyASUS 'Battery Care'."
    return "This kernel exposes no charge limit for this computer; many laptops only offer one in the BIOS."


def discover(root="/") -> Dict[str, Any]:
    root = Path(root)
    base = root / "sys/class/power_supply"
    batteries: List[Dict[str, Any]] = []
    for d in sorted(base.glob("*")) if base.is_dir() else []:
        if _read(d / "type") != "Battery" or _read(d / "scope").lower() == "device":
            continue                                       # skip wireless-mouse and UPS style batteries
        end = next((d / f for f in END_FILES if (d / f).exists()), None)
        start = next((d / f for f in START_FILES if (d / f).exists()), None)
        batteries.append({
            "name": d.name, "path": str(d), "status": _clean(_read(d / "status")) or "unknown",
            "capacity": _int(_read(d / "capacity")), "health": health_percent(d), "cycles": _int(_read(d / "cycle_count")),
            "technology": _clean(_read(d / "technology")), "model": _clean(_read(d / "model_name")),
            "end_path": str(end) if end and _writable(end) else None, "end": _int(_read(end)) if end else None,
            "start_path": str(start) if start and _writable(start) else None, "start": _int(_read(start)) if start else None})
    toggles: List[Dict[str, Any]] = []
    for tid, pattern, label, approx in TOGGLES:
        for p in sorted(root.glob(pattern)):
            if p.is_file() and _writable(p):
                toggles.append({"id": tid, "label": label, "approx": approx, "path": str(p), "on": _read(p) == "1"})
    vendor = _clean(_read(root / "sys/class/dmi/id/sys_vendor"), 40)
    controllable = any(b["end_path"] for b in batteries) or bool(toggles)
    blockers = []
    if batteries and not controllable:
        blockers.append({"id": "no-limit", "title": "This computer exposes no charge limit",
                         "detail": vendor_hint(vendor)})
    state = PRESENT if batteries else (ABSENT if base.is_dir() else UNKNOWN)
    return {"schema": 1, "read_only": True, "state": state, "vendor": vendor or None, "batteries": batteries,
            "toggles": toggles, "blockers": blockers}


def clamp(limit) -> int:
    return max(MIN_LIMIT, min(100, int(limit)))


def parse_limit(text) -> Optional[int]:
    m = re.fullmatch(r"\s*(\d{1,3})\s*%?\s*", str(text or ""))
    return int(m.group(1)) if m and MIN_LIMIT <= int(m.group(1)) <= 100 else None


def remember_key(name: str) -> str:
    return ("bat_" + re.sub(r"[^a-z0-9_]", "_", str(name).lower()))[:40]


def threshold_plan(batt: Dict[str, Any], limit, remember: bool = False) -> list:
    """Set the stop threshold (and a start threshold 5 points lower, where the driver has one), in the order the
    kernel accepts: lowering the limit writes start first, raising it writes end first."""
    if not batt.get("end_path"):
        raise ValueError(f"{batt.get('name')} has no writable charge limit")
    end = clamp(limit)
    acts = [core.a_sysfs(batt["end_path"], str(end))]
    if batt.get("start_path"):
        start = core.a_sysfs(batt["start_path"], str(max(0, end - 5)))
        lowering = batt.get("end") is not None and end < batt["end"]
        acts = [start] + acts if lowering else acts + [start]
    return acts + ([core.a_remember(remember_key(batt["name"]), acts)] if remember else [])


def toggle_plan(toggle: Dict[str, Any], on: bool, remember: bool = False) -> list:
    acts = [core.a_sysfs(toggle["path"], "1" if on else "0")]
    return acts + ([core.a_remember(remember_key(toggle["id"]), acts)] if remember else [])


def forget_plan(name: str) -> list:
    return [core.a_forget(remember_key(name))]


def main() -> int:
    print(json.dumps(discover(), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
