#!/usr/bin/env python3
"""Read-only Linux hardware inventory with explicit PRESENT/ABSENT/UNKNOWN states.

Only reads procfs/sysfs. No privileged operations, writes, subprocesses, or guessed
hardware controls. Pass root= in tests to inspect a synthetic filesystem tree.
"""
import json
import os
import re
from pathlib import Path

STATES = ("PRESENT", "ABSENT", "UNKNOWN")


def _read(path, default="", limit=65536):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as stream:
            return stream.read(limit).strip()
    except (OSError, ValueError, TypeError):
        return default


def _state(found, probe_complete):
    if found:
        return "PRESENT"
    return "ABSENT" if probe_complete else "UNKNOWN"


def _safe_name(value, fallback):
    value = re.sub(r"[\x00-\x1f\x7f]", " ", str(value or ""))
    value = " ".join(value.split())
    return value[:160] or fallback


def _glob(root, pattern):
    try:
        return sorted(Path(root).glob(pattern))
    except (OSError, PermissionError):
        return []


def inventory(root="/"):
    """Return a JSON-serialisable, read-only inventory for a Linux root tree."""
    root = Path(root)
    proc = root / "proc"
    sysfs = root / "sys"
    result = {"schema": 1, "read_only": True, "components": {}, "capabilities": {}}

    # CPU: /proc/cpuinfo is the portable fallback; sysfs augments it.
    cpu_text = _read(proc / "cpuinfo")
    # Prefer descriptive keys, in priority order. "processor : 0" is just the CPU index on
    # x86 (and is the FIRST line), so it must never be used as the model name.
    model = ""
    for wanted in ("model name", "hardware", "cpu model", "cpu"):
        model = next((line.split(":", 1)[1].strip() for line in cpu_text.splitlines()
                      if line.lower().split(":", 1)[0].strip() == wanted and ":" in line), "")
        if model:
            break
    processors = sum(1 for line in cpu_text.splitlines() if line.lower().startswith("processor\t"))
    cpu_sys = _glob(sysfs, "devices/system/cpu/cpu[0-9]*")
    cpu_found = bool(model or processors or cpu_sys)
    result["components"]["cpu"] = {"state": _state(cpu_found, bool(cpu_text or cpu_sys)),
                                      "model": _safe_name(model, "Unknown CPU") if cpu_found else None,
                                      "logical_processors": processors or (len(cpu_sys) if cpu_sys else None)}

    mem_text = _read(proc / "meminfo")
    mem = {}
    for key in ("MemTotal", "MemAvailable"):
        match = re.search(rf"^{key}:\s+(\d+)\s+kB", mem_text, re.M)
        if match:
            mem[key.lower()] = int(match.group(1)) * 1024
    mem_ok = "memtotal" in mem
    result["components"]["memory"] = {"state": _state(mem_ok, bool(mem_text)),
        "total_bytes": mem.get("memtotal"), "available_bytes": mem.get("memavailable")}

    dmi = sysfs / "class/dmi/id"
    dmi_fields = {key: _read(dmi / filename) for key, filename in {
        "vendor": "sys_vendor", "product": "product_name", "product_version": "product_version",
        "board_vendor": "board_vendor", "board_name": "board_name"}.items()}
    dmi_read = any(dmi_fields.values())
    dmi_probe = dmi.exists()
    result["components"]["system"] = {"state": _state(dmi_read, dmi_probe),
        **{k: (_safe_name(v, "Unknown") if v else None) for k, v in dmi_fields.items()}}

    # PCI devices: use sysfs vendor/device IDs, never infer exact marketing names.
    pci_dir = sysfs / "bus/pci/devices"
    gpus = []
    pci_probe = pci_dir.is_dir()
    for dev in _glob(pci_dir, "*"):
        vendor = _read(dev / "vendor").lower()
        class_code = _read(dev / "class").lower()
        if class_code.startswith("0x03"):
            gpus.append({"id": dev.name, "vendor_id": vendor or None,
                         "device_id": _read(dev / "device") or None,
                         "class": class_code or None})
    drm_dir = sysfs / "class/drm"
    for card in _glob(drm_dir, "card[0-9]*"):
        device = card / "device"
        if device.exists() and not any(g["id"] == card.name for g in gpus):
            vendor = _read(device / "vendor").lower()
            gpus.append({"id": card.name, "vendor_id": vendor or None,
                         "device_id": _read(device / "device") or None, "class": None})
    result["components"]["gpus"] = {"state": _state(bool(gpus), pci_probe or drm_dir.is_dir()), "devices": gpus}

    block_dir = sysfs / "class/block"
    disks, block_probe = [], block_dir.is_dir()
    for dev in _glob(block_dir, "*"):
        if dev.name.startswith(("loop", "ram", "zram", "fd")):
            continue
        sectors = _read(dev / "size")
        try:
            size = int(sectors) * 512
        except (ValueError, TypeError):
            size = None
        disks.append({"name": dev.name, "model": _safe_name(_read(dev / "device/model"), "Unknown model"),
                      "size_bytes": size, "rotational": _read(dev / "queue/rotational") or None})
    result["components"]["storage"] = {"state": _state(bool(disks), block_probe), "devices": disks}

    # Display connector state is only known when DRM exposes connector status.
    connectors, connector_probe = [], drm_dir.is_dir()
    for conn in _glob(drm_dir, "card*-*"):
        if not (conn / "status").exists():
            continue
        status = _read(conn / "status").lower()
        modes = _read(conn / "modes").splitlines()
        connectors.append({"name": conn.name, "status": status if status in ("connected", "disconnected", "unknown") else "unknown",
                           "modes": [m[:32] for m in modes[:64]]})
    active = any(c["status"] == "connected" for c in connectors)
    result["components"]["displays"] = {"state": _state(active, connector_probe), "connectors": connectors}

    power_dir = sysfs / "class/power_supply"
    batteries, power_probe = [], power_dir.is_dir()
    for supply in _glob(power_dir, "*"):
        if _read(supply / "type") != "Battery":
            continue
        battery = {"name": supply.name, "status": _read(supply / "status") or None,
                   "capacity_percent": None, "health_percent": None}
        try:
            value = int(_read(supply / "capacity"))
            if 0 <= value <= 100: battery["capacity_percent"] = value
        except ValueError: pass
        for full, design in (("energy_full", "energy_full_design"), ("charge_full", "charge_full_design")):
            try:
                f, d = int(_read(supply / full)), int(_read(supply / design))
                if f >= 0 and d > 0:
                    battery["health_percent"] = round(100 * f / d, 1); break
            except ValueError: continue
        batteries.append(battery)
    result["components"]["batteries"] = {"state": _state(bool(batteries), power_probe), "devices": batteries}

    hwmon_dir = sysfs / "class/hwmon"
    sensors, fans, hwmon_probe = [], [], hwmon_dir.is_dir()
    for chip in _glob(hwmon_dir, "hwmon*"):
        chip_name = _safe_name(_read(chip / "name"), chip.name)
        for temp in _glob(chip, "temp*_input"):
            try:
                milli = int(_read(temp)); celsius = milli / 1000.0
                if -20 <= celsius <= 150:
                    label = _read(temp.with_name(temp.name.replace("_input", "_label")))
                    sensors.append({"chip": chip_name, "label": _safe_name(label, temp.stem), "celsius": round(celsius, 1)})
            except ValueError: continue
        for fan in _glob(chip, "fan*_input"):
            try:
                rpm = int(_read(fan))
                if rpm >= 0: fans.append({"chip": chip_name, "name": fan.stem, "rpm": rpm})
            except ValueError: continue
    result["components"]["sensors"] = {"state": _state(bool(sensors), hwmon_probe), "devices": sensors}
    result["components"]["fans"] = {"state": _state(bool(fans), hwmon_probe), "devices": fans,
                                     "control": "UNKNOWN"}

    led_dir = sysfs / "class/leds"
    leds = []
    for led in _glob(led_dir, "*"):
        name = led.name.lower()
        if "kbd" in name or "keyboard" in name:
            leds.append({"name": led.name, "brightness": _read(led / "brightness") or None,
                         "max_brightness": _read(led / "max_brightness") or None})
    result["capabilities"]["keyboard_backlight"] = {"state": _state(bool(leds), led_dir.is_dir()), "devices": leds}

    # Feature-level probes are deliberately conservative: no interface means UNKNOWN
    # unless the relevant discovery surface was successfully enumerated.
    # v12.18: a real reader is almost always a libusb device with no evdev node, so the
    # word "fingerprint" in the input table proves nothing either way (that probe always
    # answered UNKNOWN on real laptops). ironclad_bio checks USB ids against libfprint's
    # own supported-ID list and descriptor names. Copied into capabilities for the card.
    try:
        import ironclad_bio
        bio = ironclad_bio.detect_from_sysfs(root)
        fingerprint = {
            "state": bio["state"],
            "reason": bio["reason"],
            "devices": bio["devices"],
            "libfprint": bio["libfprint"],
            "probe": bio["probe"],
        }
    except Exception as exc:              # a broken probe is UNKNOWN, never ABSENT
        fingerprint = {"state": "UNKNOWN", "devices": [],
                       "reason": f"Fingerprint detection failed ({type(exc).__name__}: {exc}); "
                                 "this says nothing about the hardware."}
    result["capabilities"]["fingerprint_reader"] = fingerprint
    result["capabilities"]["fan_control"] = {"state": "UNKNOWN", "reason": "Read-only inventory does not validate a safe writable control interface"}

    return result


def main():
    print(json.dumps(inventory(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
