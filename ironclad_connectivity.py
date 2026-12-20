#!/usr/bin/env python3
"""Read-only network-link and USB-device discovery (sysfs only). New in v12.13.

Same conventions as ironclad_hardware.py: PRESENT / ABSENT / UNKNOWN, a failed
read is never turned into ABSENT, and nothing is written. Pass root= in tests to
inspect a synthetic filesystem tree. MAC addresses are deliberately NOT read.
"""
from pathlib import Path

from ironclad_hardware import _glob, _read, _safe_name, _state


def network_links(root="/"):
    net = Path(root) / "sys/class/net"
    devices = []
    for dev in _glob(net, "*"):
        name = _safe_name(dev.name, "?")
        operstate = (_read(dev / "operstate") or "unknown").lower()
        if name == "lo":
            kind = "loopback"
        elif (dev / "wireless").exists() or (dev / "phy80211").exists():
            kind = "wireless"
        elif not (dev / "device").exists():
            kind = "virtual"
        else:
            kind = "wired"
        try:
            mtu = int(_read(dev / "mtu"))
        except ValueError:
            mtu = None
        try:
            speed = int(_read(dev / "speed"))          # unreadable / -1 on many links
            speed = speed if speed > 0 else None
        except ValueError:
            speed = None
        devices.append({"name": name, "state": operstate, "kind": kind, "mtu": mtu, "speed_mbps": speed})
    return {"state": _state(bool(devices), net.is_dir()), "devices": devices}


def usb_devices(root="/"):
    usb = Path(root) / "sys/bus/usb/devices"
    devices = []
    for dev in _glob(usb, "*"):
        vendor = _read(dev / "idVendor")
        if not vendor:                                 # interface entries (1-1:1.0) have no idVendor
            continue
        devices.append({
            "name": _safe_name(dev.name, "?"),
            "vendor_id": vendor.lower(),
            "product_id": (_read(dev / "idProduct") or "").lower() or None,
            "manufacturer": _safe_name(_read(dev / "manufacturer"), "") or None,
            "product": _safe_name(_read(dev / "product"), "") or None,
            "speed_mbps": _read(dev / "speed") or None,
            "is_hub": _read(dev / "bDeviceClass") == "09",
            "authorized": {"1": True, "0": False}.get(_read(dev / "authorized")),
        })
    return {"state": _state(bool(devices), usb.is_dir()), "devices": devices}
