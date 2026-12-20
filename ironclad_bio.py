#!/usr/bin/env python3
"""Fingerprint-reader discovery for IRONCLAD (new in v12.18). No GTK, no writes.

WHY THIS FILE EXISTS
v12.17 looked for the word "fingerprint" in /proc/bus/input/devices. Almost every
laptop reader ships as a USB vendor-class device driven by libusb (fprintd talks to
it through libfprint; it never registers an evdev input node), so that probe could
not see one and the page always said UNKNOWN with no rows.

v12.18 looks where a reader actually is:
  1. USB devices whose vendor:product is in libfprint's own supported-ID list
     (the udev rules shipped with libfprint - the authoritative list).
  2. USB devices whose descriptor strings name a fingerprint sensor.
  3. Readers that do register an input node (rare, some sensor-pad hybrids).
  4. fprintd itself: installed? how many prints are enrolled?  (tool_status only)

States (same vocabulary as ironclad_hardware):
  PRESENT  at least one reader seen
  ABSENT   only when USB was enumerated, libfprint's ID list was read, nothing
           matched, AND fprintd itself reports no device. Absence is never inferred
           from a failed probe, and never from USB alone (I2C/SPI readers exist).
  UNKNOWN  everything else, with the reason spelled out.

Nothing here writes to the system, spawns a privileged command, or guesses a
marketing name. The sysfs part takes root= so tests can use a synthetic tree; the
tool probes take run= the same way.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

PRESENT, ABSENT, UNKNOWN = "PRESENT", "ABSENT", "UNKNOWN"

# libfprint ships its ID list as udev rules. Every distro puts them in one of these.
# (/lib is a symlink to /usr/lib on merged-usr systems; both are listed on purpose.)
LIBFPRINT_RULE_DIRS = (
    "/usr/lib/udev/rules.d",
    "/lib/udev/rules.d",
    "/etc/udev/rules.d",
    "/usr/local/lib/udev/rules.d",
)

# Words that identify a sensor in descriptor strings. Deliberately narrow: a vendor
# string such as "Goodix" alone is not proof (they also make touch controllers).
_NAME_HINTS = re.compile(r"finger\s*-?\s*print|fprint|bio\s*-?\s*metric\s+sensor|finger\s*sensor", re.I)

# Microsecond-level detail is not wanted: the reason text is shown verbatim.
_HEX4 = re.compile(r"[0-9a-fA-F]{4}")
_ID_PAIR = re.compile(r'idVendor\}?=+"([0-9a-fA-F]{4})".*?idProduct\}?=+"([0-9a-fA-F]{4})"')
_ENROLLED = re.compile(r"#\d+\s*:")


# --------------------------------------------------------------------------- #
# Tiny readers (self-contained on purpose: importing ironclad_hardware here would
# make hardware <-> bio a circular import, because hardware calls this module)
# --------------------------------------------------------------------------- #
def _read(path, default="", limit=65536):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as stream:
            return stream.read(limit).strip()
    except (OSError, ValueError, TypeError):
        return default


def _glob(root, pattern):
    try:
        return sorted(Path(root).glob(pattern))
    except (OSError, PermissionError):
        return []


def _safe(value, fallback="", limit=160):
    value = re.sub(r"[\x00-\x1f\x7f]", " ", str(value or ""))
    return (" ".join(value.split()))[:limit] or fallback


# --------------------------------------------------------------------------- #
# libfprint's supported-ID list
# --------------------------------------------------------------------------- #
def rule_files(rule_dirs=LIBFPRINT_RULE_DIRS):
    """The udev files that carry libfprint's supported IDs (may be empty)."""
    found = []
    for directory in rule_dirs:
        for name in ("*libfprint*.rules", "*fprint*.rules"):
            try:
                found.extend(sorted(Path(directory).glob(name)))
            except OSError:
                continue
    # de-duplicate (glob patterns overlap for names containing "fprint")
    return list(dict.fromkeys(str(p) for p in found))


def parse_supported_ids(text):
    """VID:PID pairs from udev rule text. Comment lines are ignored."""
    pairs = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        for vendor, product in _ID_PAIR.findall(line):
            pairs.add((vendor.lower(), product.lower()))
    return pairs


def libfprint_status(rule_dirs=LIBFPRINT_RULE_DIRS, root="/"):
    """Is libfprint installed, and do we have its supported-ID list?"""
    files = rule_files(rule_dirs)
    ids = set()
    names = []
    for path in files:
        text = _read(path)
        if text:
            ids |= parse_supported_ids(text)
            names.append(os.path.basename(path))
    return {
        "installed": bool(files) or _library_present(root),
        "id_list": bool(ids),
        "known_ids": len(ids),
        "rule_files": names[:6],
        "ids": ids,
    }


def _library_present(root="/"):
    """Any libfprint shared object on the library path? (root= is honoured so tests never look at /usr)"""
    base = Path(root) if root not in ("", "/") else None
    if base is not None:
        candidates = [base / "usr/lib"]
    else:
        candidates = [Path(p) for p in ("/usr/lib", "/usr/lib64", "/usr/lib/x86_64-linux-gnu",
                                        "/usr/lib/aarch64-linux-gnu", "/usr/local/lib")]
    for directory in candidates:
        try:
            for name in os.listdir(directory):
                if name.startswith("libfprint") and ".so" in name:
                    return True
        except OSError:
            continue
    return False


# --------------------------------------------------------------------------- #
# USB enumeration (sysfs, root-injectable)
# --------------------------------------------------------------------------- #
def _usb_devices(root="/"):
    """[{bus_path, sysfs, vid, pid, product, manufacturer, serial, classes, authorized}]"""
    usb = Path(root) / "sys/bus/usb/devices"
    devices = []
    for dev in _glob(usb, "*"):
        name = dev.name
        if ":" in name or name.startswith("usb"):
            continue                                   # interfaces and root hubs
        vid = _read(dev / "idVendor").lower()
        pid = _read(dev / "idProduct").lower()
        if not vid or not pid:
            continue
        classes = []
        block = _read(dev / "bDeviceClass").lower()
        if block and block != "00":
            classes.append(block)
        for iface in _glob(dev, f"{name}:*"):
            value = _read(iface / "bInterfaceClass").lower()
            if value:
                classes.append(value)
        devices.append({
            "bus_path": name,
            "sysfs": str(dev),
            "vid": vid,
            "pid": pid,
            "product": _safe(_read(dev / "product")),
            "manufacturer": _safe(_read(dev / "manufacturer")),
            "serial": _safe(_read(dev / "serial"), limit=255),
            "classes": list(dict.fromkeys(classes)),
            "authorized": {"1": True, "0": False}.get(_read(dev / "authorized")),
        })
    return devices, usb.is_dir()


def _input_names(root="/"):
    """Names from /proc/bus/input/devices (the v12.17 evidence, kept as a third source)."""
    text = _read(Path(root) / "proc/bus/input/devices")
    names = []
    for line in text.splitlines():
        if line.startswith("N: Name="):
            names.append(_safe(line.split("=", 1)[1].strip().strip('"'), limit=80))
    return names, bool(text)


def display_name(device):
    """A human label built only from what the device reports, never a guessed model."""
    parts = [device.get("manufacturer"), device.get("product")]
    text = " ".join(p for p in parts if p)
    if text:
        return text
    name = (device.get("product") or "").strip()
    return name or f"USB sensor {device.get('vid')}:{device.get('pid')}"


# --------------------------------------------------------------------------- #
# Sysfs-only detection (safe to call from the shared hardware probe)
# --------------------------------------------------------------------------- #
def detect_from_sysfs(root="/", rule_dirs=LIBFPRINT_RULE_DIRS):
    """Reader detection using only procfs/sysfs + libfprint's ID list. No subprocesses.

    Return shape (JSON-serialisable):
      {"state", "reason", "devices": [...], "probe": {...}, "libfprint": {...}}
    """
    devices, usb_probe = _usb_devices(root)
    lib = libfprint_status(rule_dirs, root)
    known = lib.get("ids") or set()
    inputs, input_probe = _input_names(root)
    named_inputs = [n for n in inputs if _NAME_HINTS.search(n)]

    readers, seen = [], set()
    for dev in devices:
        pair = (dev["vid"], dev["pid"])
        by_id = pair in known
        by_name = bool(_NAME_HINTS.search(" ".join((dev.get("product") or "", dev.get("manufacturer") or ""))))
        if not (by_id or by_name):
            continue
        seen.add(dev["bus_path"])
        confidence = "high" if by_id else "medium"
        readers.append({
            "bus_path": dev["bus_path"],
            "sysfs": dev["sysfs"],
            "vid": dev["vid"],
            "pid": dev["pid"],
            "name": display_name(dev),
            "manufacturer": dev.get("manufacturer") or None,
            "product": dev.get("product") or None,
            "serial": dev.get("serial") or None,
            "classes": dev.get("classes") or [],
            "authorized": dev.get("authorized"),
            "evidence": "libfprint supported-ID list" if by_id else "descriptor names a fingerprint sensor",
            "evidence_confidence": confidence,
            "supported_by_libfprint": by_id or None,
            "control": "usb-authorization",        # real: authorized=0/1 via the root helper
        })

    # An input node whose NAME says fingerprint is real evidence, but it is not a
    # USB bus path, so it cannot be deauthorized; reported as evidence only.
    extra_inputs = [n for n in named_inputs if n not in {r["name"] for r in readers}]

    probe = {
        "usb_enumerated": usb_probe,
        "usb_devices": len(devices),
        "libfprint_ids": bool(known),
        "input_table": input_probe,
        "input_named": extra_inputs[:8],
    }

    if readers:
        state = PRESENT
        reason = (f"{len(readers)} fingerprint reader(s) found"
                  + (" (matched against libfprint's supported-ID list)" if any(
                      r["evidence_confidence"] == "high" for r in readers) else ""))
    elif extra_inputs:
        state = PRESENT
        reason = "An input device names itself as a fingerprint sensor: " + ", ".join(extra_inputs[:3])
    else:
        state, reason = _absent_or_unknown(usb_probe, bool(known), bool(input_probe), len(devices))

    public_lib = {k: v for k, v in lib.items() if k != "ids"}
    return {
        "schema": 1,
        "read_only": True,
        "state": state,
        "reason": reason,
        "devices": readers,
        "input_evidence": extra_inputs[:8],
        "probe": probe,
        "libfprint": public_lib,
    }


def _absent_or_unknown(usb_probe, have_ids, have_input, device_count):
    """Absence must be evidenced. USB alone cannot prove it: I2C/SPI readers exist."""
    if not usb_probe:
        return UNKNOWN, ("No USB bus in this view (/sys/bus/usb is missing), so a reader could be hiding "
                         "behind it. Treat as unknown, not absent.")
    if not have_ids:
        return UNKNOWN, ("USB was enumerated but libfprint's supported-ID list is unavailable, so a reader "
                         "with an unusual name cannot be ruled out.")
    if not have_input:
        return UNKNOWN, ("USB and libfprint were checked and nothing matched; the input table was unreadable, "
                         "so absence is not proven.")
    if device_count == 0:
        return UNKNOWN, ("No USB devices at all were visible. That usually means a restricted container/VM "
                         "view, not a computer without hardware.")
    return ABSENT, ("USB was enumerated, libfprint's supported-ID list was read, and no device matched. "
                    "An I2C or SPI reader would not appear here; use fprintd to confirm.")


# --------------------------------------------------------------------------- #
# fprintd (this part runs subprocesses, so it is a separate, opt-in probe)
# --------------------------------------------------------------------------- #
def _which(name, root=None):
    if root:
        for base in ("usr/bin", "usr/sbin", "bin", "sbin", "usr/local/bin"):
            candidate = Path(root) / base / name
            if candidate.exists():
                return str(candidate)
        return None
    return shutil.which(name)


def tool_status(root=None, run=None, user=None):
    """Is fprintd usable, and how many fingers are enrolled?

    ``run`` is injectable for tests: run(argv) -> (returncode, stdout, stderr).
    Never raises; a missing tool is reported, not treated as a failure.
    """
    user = user or os.environ.get("USER") or ""
    status = {"installed": False, "enrolled": None, "enrolled_count": None,
              "devices_reported": None, "detail": "", "version": None}

    def call(argv, timeout=4):
        if run is not None:
            try:
                return run(argv)
            except Exception as exc:                       # injected runner failure
                return 1, "", f"{type(exc).__name__}: {exc}"
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
            return proc.returncode, proc.stdout or "", proc.stderr or ""
        except FileNotFoundError:
            return 127, "", "not installed"
        except (OSError, subprocess.SubprocessError) as exc:
            return 126, "", f"{type(exc).__name__}: {exc}"

    lister = _which("fprintd-list", root)
    status["installed"] = bool(lister)
    if not lister:
        status["detail"] = ("fprintd is not installed, so the sensor cannot be used for login even though "
                            "the kernel can see it.")
        return status

    code, out, err = call([lister, user] if user else [lister])
    text = f"{out}\n{err}".strip()
    lowered = text.lower()
    matches = _ENROLLED.findall(out)
    status["enrolled_count"] = len(matches)
    if matches:
        status["enrolled"] = True
        status["devices_reported"] = True
        status["detail"] = f"{len(matches)} fingerprint(s) enrolled for {user or 'this user'}."
    elif "no device" in lowered or "impossible to obtain" in lowered or "no reader" in lowered:
        status["enrolled"] = False
        status["devices_reported"] = False
        status["detail"] = ("fprintd is installed but reports no usable reader. The kernel may see the "
                            "sensor while libfprint has no driver for it.")
    elif re.search(r"no (finger|print)", lowered):
        status["enrolled"] = False
        status["devices_reported"] = True
        status["detail"] = "A reader is available; no fingerprint has been enrolled yet."
    else:
        status["detail"] = ("fprintd answered, but its output could not be interpreted: "
                            + _safe(text.splitlines()[0] if text else "empty output", limit=120))
    if code != 0 and status["enrolled"] is None:
        status["detail"] = status["detail"] or f"fprintd-list exited {code}: {_safe(err, limit=120)}"

    # Finger names (shown in the management list): " - #0: right-index-finger"
    status["prints"] = [m.group(1).strip() for m in re.finditer(r"#\d+\s*:\s*([A-Za-z0-9\-_ ]+)", out)]
    return status


def setup_guidance(root=None):
    """Exact commands for THIS distribution. Empty list when fprintd is already installed."""
    if _which("fprintd-list", root):
        return []
    managers = (("pacman", "sudo pacman -S --needed fprintd libfprint"),
                ("apt-get", "sudo apt install fprintd libpam-fprintd"),
                ("dnf", "sudo dnf install fprintd fprintd-pam"),
                ("zypper", "sudo zypper install fprintd pam_fprintd"),
                ("apk", "sudo apk add fprintd"),
                ("xbps-install", "sudo xbps-install fprintd"))
    for tool, command in managers:
        if _which(tool, root):
            return [command, "fprintd-enroll", "# optional, for login: enable the PAM module your distro ships"]
    return ["Install fprintd and libfprint with your package manager, then run: fprintd-enroll"]


def fingerprint_inventory(root="/", rule_dirs=LIBFPRINT_RULE_DIRS, run=None, user=None,
                          tools=None):
    """Everything the Fingerprint page shows. ``tools=False`` skips subprocesses entirely."""
    data = detect_from_sysfs(root=root, rule_dirs=rule_dirs)
    if tools is False:
        data["fprintd"] = {"installed": None, "enrolled": None, "detail": "Not checked (read-only inventory)."}
        data["setup"] = []
        return data
    data["fprintd"] = tool_status(root=root if root != "/" else None, run=run, user=user)
    data["setup"] = setup_guidance(root=root if root != "/" else None) if not data["fprintd"].get("installed") else []
    return data
