#!/usr/bin/env python3
"""Device-control view model for the GTK application (new in v12.18). No GTK, no writes.

WHY THIS FILE EXISTS
The GTK interface was read-only for hardware. The USB trust code (registry, udev rules,
restore service) and the fingerprint lock already existed in ironclad_core, but only the
legacy Tk app could drive them. This module turns those facts into display rows and
plans that the pages can render and the audited helper can execute.

Two rules it enforces, from the product brief
---------------------------------------------
1. NOTHING HAPPENS ON ITS OWN. This module builds plans; it never runs one. Every plan
   goes to ironclad_core's validated, all-or-nothing, undoable executor after the user
   confirms and authenticates. Opening a page or switching mode can never change a
   protection.
2. A STATE IS ONLY CLAIMED WHEN IT IS TRUE. "Blocked" is shown only when the kernel
   reports authorized=0 or the boot rule exists; "protected" only when the rule is on
   disk AND the root hubs are locked AND the restore service can re-apply it at boot.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

# USB-class labels used for the "could be a keyboard" warning (ironclad_core has the
# full table; the question here is narrower).
HID_CLASSES = {"03"}
STORAGE_CLASSES = {"08"}
NETWORK_CLASSES = {"02", "0a", "e0"}


# --------------------------------------------------------------------------- #
# Boot persistence: can the setting survive a reboot?
# --------------------------------------------------------------------------- #
def restore_service_state(path_checks: Optional[Dict[str, bool]] = None) -> Dict[str, Any]:
    """Is there something that re-applies remembered settings at boot?

    systemd unit, cron @reboot, or both. ``path_checks`` lets a test inject the answers
    instead of touching /etc.
    """
    checks = path_checks or {
        "systemd_unit": _exists("/etc/systemd/system/ironclad-restore.service"),
        "cron": _exists("/etc/cron.d/ironclad-restore"),
    }
    how = []
    if checks.get("systemd_unit"):
        how.append("systemd unit ironclad-restore.service")
    if checks.get("cron"):
        how.append("cron @reboot entry")
    return {"available": bool(how), "how": how,
            "detail": ("Remembered settings are re-applied at every boot by " + " and ".join(how) + "."
                       if how else
                       "No boot restore service was found. Changes apply now and last until the next reboot; "
                       "re-run the installer (sudo sh install.sh) to add the boot service.")}


def _exists(path: str) -> bool:
    import os
    try:
        return os.path.isfile(path)
    except OSError:
        return False


# --------------------------------------------------------------------------- #
# USB lockdown: state, honest gaps, and the plan builders
# --------------------------------------------------------------------------- #
def lockdown_state(feature) -> Dict[str, Any]:
    """Read the live lockdown state. Never guesses; says which part is unknown.

    ``feature`` is ironclad_core.usb_lockdown_feature() (or None when there is no
    USB controller this kernel exposes). Returns chips-friendly fields.
    """
    if feature is None:
        return {"available": False, "locked": None, "persisted": None, "exposed": None,
                "chip": ("NO USB CONTROL", "none"),
                "summary": "This computer exposes no USB host controller that IRONCLAD can control.",
                "gaps": []}
    try:
        state = feature.state()
    except Exception as exc:
        return {"available": True, "locked": None, "persisted": None, "exposed": None,
                "chip": ("UNKNOWN", "none"),
                "summary": f"Lockdown state could not be read ({type(exc).__name__}). Nothing is claimed.",
                "gaps": []}

    locked, persisted = bool(getattr(state, "exposed", True)) is False, bool(getattr(state, "persisted", False))
    gaps = []
    if locked and not persisted:
        gaps.append("The udev rule is not on disk, so a reboot or replug can let new devices in. "
                    "Turn the switch off and on again to rewrite it (the helper does this in one plan).")
    if not locked and persisted:
        gaps.append("A udev lockdown rule is on disk from an earlier session, but the hosts are unlocked "
                    "right now. New devices could still be blocked at the next boot, so turn the switch off "
                    "to remove that rule, or on again to relock.")
    chip = ("LOCKED", "good") if locked else (("OFF", "warn") if persisted else ("ALLOWED", "none"))
    summary = ("Charge-only mode is on. New USB data devices are blocked until you authorize them; "
               "charging still works." if locked else
               "USB devices may talk to this computer freely.")
    return {"available": True, "locked": locked, "persisted": persisted, "exposed": not locked,
            "chip": chip, "summary": summary, "gaps": gaps}


def lockdown_plan(feature, lock: bool, connected=None) -> Tuple[list, Dict[str, Any]]:
    """(plan, preview) for turning charge-only mode on/off.

    The plan is exactly what ironclad_core builds for the legacy app: trust rules from
    the registry, the udev rule, the live sysfs switches, and a 'remember' entry so the
    boot service re-applies it. It is NOT executed here.

    ``connected`` (ironclad_core.enumerate_usb_devices()) is optional; when given, the
    preview also says whether an input device would stop working, so the dialog can be
    blunt about losing the keyboard or mouse.
    """
    if feature is None:
        return [], {"ok": False, "reason": "No controllable USB host controller."}
    plan = feature.lock_plan() if lock else feature.unlock_plan()
    needs_input = False
    if lock and connected is not None:
        needs_input = any(set(getattr(d, "classes", ())) & HID_CLASSES and not _is_hub(d)
                          and getattr(d, "authorized", None) is not False for d in connected)
    warning = (feature.get_warning() if lock else "") or ""
    preview = {"ok": True, "steps": len(plan), "lock": lock,
               "needs_input": needs_input or "keyboard" in warning.lower()}
    return plan, preview


def enrolment_warning(devices: List[Any]) -> str:
    """Text for the confirmation dialog before locking: what will be cut off right now."""
    risky = [d for d in devices if not _is_hub(d)]
    if not risky:
        return "Nothing external is connected, so nothing will be cut off."
    lines = [f"  - {_name(d)}  [{_classes(d)}]" for d in risky[:12]]
    text = "These connected devices are NOT authorized and will stop working immediately:\n" + "\n".join(lines)
    if len(risky) > 12:
        text += f"\n  … and {len(risky) - 12} more"
    if any(set(getattr(d, "classes", ())) & HID_CLASSES for d in risky):
        text += ("\n\nWARNING: this includes a keyboard or mouse. Authorize it first, or you may lose input.")
    return text


def _is_hub(device) -> bool:
    try:
        return bool(device.is_hub)
    except Exception:
        return "09" in getattr(device, "classes", ())


def _name(device) -> str:
    return str(getattr(device, "name", None) or getattr(device, "bus_path", "?"))


def _classes(device) -> str:
    try:
        return str(device.class_label)
    except Exception:
        return "unknown class"


# --------------------------------------------------------------------------- #
# USB device rows for the page
# --------------------------------------------------------------------------- #
def usb_rows(devices: List[Any], active: Dict[str, Any], enrolled: Dict[str, Any],
             lockdown_on: bool) -> List[Dict[str, Any]]:
    """One row per connected device, with the actions that are really available.

    active    : {fingerprint: enroll-event}  (ironclad_core.registry_active)
    enrolled  : {fingerprint: enroll-event}  (same, kept separate for readability)
    Actions are named, not implied: the page renders exactly these.
    """
    out = []
    for d in devices or []:
        try:
            fp = _identity(d)
        except Exception:
            fp = None
        rec = (active or {}).get(fp) if fp else None
        authorized = getattr(d, "authorized", None)
        if rec:
            status, chip = ("AUTHORIZED FOREVER", "good") if authorized is not False else ("AUTHORIZED", "warn")
            status += " · port-bound" if rec.get("bind") == "port" else ""
        elif authorized is False:
            status, chip = "BLOCKED", "bad"
        elif lockdown_on:
            status, chip = "ALLOWED FOR THIS SESSION", "warn"
        else:
            status, chip = "ALLOWED", "none"
        out.append({
            "bus_path": getattr(d, "bus_path", "?"),
            "name": _name(d),
            "ident": f"{getattr(d, 'vid', '?')}:{getattr(d, 'pid', '?')}",
            "classes": _classes(d),
            "serial": getattr(d, "serial", "") or "",
            "status": status, "chip": chip,
            "authorized": authorized,
            "auth_id": rec.get("auth_id") if rec else None,
            "suspicious": bool(getattr(d, "suspicious", False)),
            "is_hub": _is_hub(d),
            "can": _actions(rec, authorized, lockdown_on),
            "device": d,
        })
    return out


def _identity(device) -> str:
    import ironclad_core as core
    return core.dev_identity(device)[1]


def _actions(rec, authorized, lockdown_on) -> List[str]:
    """The buttons this row may show. Trust is always offered (it is how a device stops
    needing 'allow once'); revoke replaces everything once a device is enrolled."""
    if rec:
        return ["revoke"]
    actions = []
    if authorized is False:
        actions.append("allow_once")     # it is blocked right now: let it work until unplug
    actions.append("trust")
    if authorized is not False:
        actions.append("block")
    return actions


def usb_summary(rows: List[Dict[str, Any]], lockdown_on: bool) -> str:
    n = len(rows or [])
    blocked = sum(1 for r in rows if r["chip"] == "bad")
    trusted = sum(1 for r in rows if "AUTHORIZED" in r["status"])
    if not n:
        return "No USB devices are connected."
    text = f"{n} device(s) connected: {trusted} authorized, {blocked} blocked."
    if lockdown_on:
        text += " New devices stay blocked until you authorize them."
    return text


# --------------------------------------------------------------------------- #
# Fingerprint: display rows, naming, setup guidance
# --------------------------------------------------------------------------- #
# Finger names are whatever fprintd reports; this only makes them readable.
_NICE = {"right-index-finger": "Right index", "left-index-finger": "Left index",
         "right-thumb": "Right thumb", "left-thumb": "Left thumb",
         "right-middle-finger": "Right middle", "left-middle-finger": "Left middle",
         "right-ring-finger": "Right ring", "left-ring-finger": "Left ring",
         "right-little-finger": "Right little", "left-little-finger": "Left little"}


def pretty_finger(name: str) -> str:
    key = str(name or "").strip().lower()
    return _NICE.get(key) or (key.replace("-", " ").capitalize() or "unknown finger")


def nickname_for(device: Dict[str, Any], nicknames: Optional[Dict[str, str]] = None) -> str:
    """The user's own name for this sensor, else what the device reports."""
    nick = " ".join(str((nicknames or {}).get(device.get("bus_path") or "", "")).split())
    return nick or str(device.get("name") or "Fingerprint reader")


def fingerprint_sections(data: Any, nicknames: Optional[Dict[str, str]] = None) -> List[Dict[str, Any]]:
    """ironclad_bio.fingerprint_inventory output -> display sections (same shape as describe_inventory)."""
    if not isinstance(data, dict):
        return [{"title": "Fingerprint reader", "state": "UNKNOWN", "rows": [],
                 "note": "Fingerprint data unusable; nothing is claimed."}]
    state = data.get("state") if data.get("state") in ("PRESENT", "ABSENT", "UNKNOWN") else "UNKNOWN"
    devices = [d for d in data.get("devices", []) if isinstance(d, dict)]
    lib = data.get("libfprint") or {}
    tool = data.get("fprintd") or {}

    rows: List[Tuple[str, str]] = []
    for d in devices:
        label = nickname_for(d, nicknames)
        rows.append((label, _device_line(d)))

    sections = [{
        "title": "Fingerprint reader",
        "state": state,
        "rows": rows,
        "note": str(data.get("reason") or "")[:260],
    }]

    # What the software side can do with it
    driver_rows: List[Tuple[str, str]] = []
    if lib:
        if lib.get("id_list"):
            driver_rows.append(("Driver support", f"libfprint supported-ID list found ({lib.get('known_ids')} ids)"))
        elif lib.get("installed"):
            driver_rows.append(("Driver support", "libfprint is installed but its ID list could not be read"))
        else:
            driver_rows.append(("Driver support", "libfprint was not found on this computer"))
    if tool:
        if tool.get("installed") is False:
            driver_rows.append(("fprintd", "not installed: the sensor cannot be used for login yet"))
        elif tool.get("installed") is True:
            driver_rows.append(("fprintd", str(tool.get("detail") or "installed")))
            prints = [pretty_finger(p) for p in (tool.get("prints") or [])]
            if prints:
                driver_rows.append(("Enrolled fingers", ", ".join(prints[:10])
                                    + ("…" if len(prints) > 10 else "")))
        elif tool.get("installed") is None:
            driver_rows.append(("fprintd", "not checked on this scan"))
    if devices:
        driver_rows.append(("Control", "This interface can deauthorize the sensor (USB authorization). "
                                       "It cannot force a fingerprint match or read prints."))
    if driver_rows:
        sections.append({"title": "Reader software", "state": "UNKNOWN", "rows": driver_rows,
                         "note": "Read-only facts about libfprint and fprintd."})

    setup = [str(s) for s in (data.get("setup") or []) if s]
    if setup:
        sections.append({"title": "Set it up", "state": "UNKNOWN",
                         "rows": [(f"Step {i + 1}", s) for i, s in enumerate(setup)],
                         "note": "Commands for this distribution. Run them in a terminal; IRONCLAD never "
                                 "installs packages on its own."})
    return sections


def _device_line(device: Dict[str, Any]) -> str:
    bits = [f"{device.get('vid', '?')}:{device.get('pid', '?')}"]
    if device.get("manufacturer"):
        bits.append(str(device["manufacturer"]))
    bits.append(f"USB port {device.get('bus_path', '?')}")
    conf = device.get("evidence_confidence")
    if conf == "high":
        bits.append("supported by libfprint")
    elif conf:
        bits.append("identified by name")
    if device.get("authorized") is False:
        bits.append("DEAUTHORIZED")
    return " · ".join(bits)


def fingerprint_lock_plan(feature, lock: bool):
    """(plan, preview) to deauthorize / reauthorize the sensor. Never executed here."""
    if feature is None:
        return [], {"ok": False, "reason": "No fingerprint reader is present."}
    plan = feature.lock_plan() if lock else feature.unlock_plan()
    return plan, {"ok": True, "lock": lock, "steps": len(plan)}


def fingerprint_controls(data: Any) -> Dict[str, Any]:
    """Which controls the Fingerprint page may offer, and why.

    A reader can only be locked when its bus path is known and it is a USB device
    (authorized=0 needs a sysfs path). An input-only sighting is evidence, not control.
    """
    devices = [d for d in (data or {}).get("devices", []) if isinstance(d, dict)]
    controllable = [d for d in devices if d.get("bus_path") and d.get("control") == "usb-authorization"]
    locked = [d for d in controllable if d.get("authorized") is False]
    return {
        "count": len(devices),
        "controllable": len(controllable),
        "locked": len(locked),
        "can_lock": bool(controllable) and not locked,
        "can_unlock": bool(locked),
        "reason": ("" if controllable else
                   ("No USB sensor with a known bus path was found, so no switch is offered."
                    if devices else "No reader detected; no switch is offered.")),
    }
