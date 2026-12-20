#!/usr/bin/env python3
"""Read-only audio, input-device and radio (rfkill/Bluetooth) discovery (new in v12.14).

Same conventions as ironclad_hardware.py: PRESENT / ABSENT / UNKNOWN, nothing is
written, a failed read is never turned into ABSENT, and device addresses (MAC /
Bluetooth) are deliberately not read. Pass root= in tests for a synthetic tree.
"""
import re
from pathlib import Path

from ironclad_hardware import _glob, _read, _safe_name, _state

_CARD = re.compile(r"^\s*(\d+)\s+\[(.+?)\s*\]:\s*(.+?)\s+-\s+(.+)$")


def audio_cards(root="/"):
    path = Path(root) / "proc/asound/cards"
    cards = []
    for line in _read(path).splitlines():
        m = _CARD.match(line)
        if m:
            cards.append({"index": int(m.group(1)), "id": _safe_name(m.group(2), "?"),
                          "driver": _safe_name(m.group(3), "?"), "name": _safe_name(m.group(4), "?")})
    return {"state": _state(bool(cards), path.exists()), "devices": cards[:16]}


def input_devices(root="/"):
    """Parse /proc/bus/input/devices. 'kind' is a conservative guess from kernel handlers."""
    path = Path(root) / "proc/bus/input/devices"
    text = _read(path)
    devices = []
    for block in text.split("\n\n"):
        name = handlers = ""
        for line in block.splitlines():
            if line.startswith("N: Name="):
                name = line.split("=", 1)[1].strip().strip('"')
            elif line.startswith("H: Handlers="):
                handlers = line.split("=", 1)[1]
        if not name:
            continue
        h = handlers.split()
        if "touchpad" in name.lower() or "trackpad" in name.lower():
            kind = "touchpad (by name)"
        elif "kbd" in h and "leds" in h:
            kind = "keyboard"
        elif any(x.startswith("mouse") for x in h):          # kernel writes mouse0, mouse1, ...
            kind = "pointer"
        else:
            kind = "other"
        devices.append({"name": _safe_name(name, "?")[:60], "kind": kind})
    return {"state": _state(bool(devices), path.exists()), "devices": devices[:48]}


def radios(root="/"):
    """rfkill switches (Wi-Fi, Bluetooth, WWAN...) and Bluetooth controllers."""
    rk_dir = Path(root) / "sys/class/rfkill"
    switches = []
    for d in _glob(rk_dir, "rfkill*"):
        switches.append({"name": _safe_name(_read(d / "name"), d.name), "type": _safe_name(_read(d / "type"), "?"),
                         "soft_blocked": {"1": True, "0": False}.get(_read(d / "soft")),
                         "hard_blocked": {"1": True, "0": False}.get(_read(d / "hard"))})
    bt_dir = Path(root) / "sys/class/bluetooth"
    controllers = [{"name": _safe_name(d.name, "?")} for d in _glob(bt_dir, "hci*") if ":" not in d.name]
    import ironclad_connectivity
    links = ironclad_connectivity.network_links(root)
    wifi = [{"name": d["name"], "state": d["state"]} for d in links["devices"] if d["kind"] == "wireless"]
    return {"switches": {"state": _state(bool(switches), rk_dir.is_dir()), "devices": switches},
            "wifi": {"state": _state(bool(wifi), links["state"] != "UNKNOWN"), "devices": wifi},
            "bluetooth": {"state": _state(bool(controllers), bt_dir.is_dir()), "devices": controllers}}


def audio_and_inputs(root="/"):
    """One probe for the Audio & Peripherals page."""
    return {"audio": audio_cards(root), "inputs": input_devices(root)}
