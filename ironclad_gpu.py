#!/usr/bin/env python3
"""Graphics names for the inventory (new in v12.19). No GTK.

ironclad_hardware only reads PCI ids from sysfs. This module turns them into names, in a worker thread:
  1. pci.ids (hwdata / pciutils, read straight from disk, no subprocess)
  2. `lspci -s <slot> -mm` when no pci.ids exists (4 s timeout)
  3. a few well-known vendor names, so the vendor is never shown as '?'
A name that cannot be resolved stays absent: the page then shows the ids, never an invented name.
"""
from __future__ import annotations

import re
import shlex
import subprocess
from pathlib import Path
from typing import Any, Dict, Optional

PCI_IDS = ("usr/share/hwdata/pci.ids", "usr/share/misc/pci.ids", "usr/share/pci.ids", "usr/share/pciids/pci.ids")
KNOWN_VENDORS = {"8086": "Intel", "10de": "NVIDIA", "1002": "AMD", "1022": "AMD", "1a03": "ASPEED", "15ad": "VMware",
                 "1af4": "Red Hat (virtio)", "1234": "QEMU", "80ee": "VirtualBox", "106b": "Apple", "1414": "Microsoft",
                 "5143": "Qualcomm", "1ae0": "Google", "1b36": "Red Hat", "102b": "Matrox", "126f": "Silicon Motion",
                 "1d17": "Zhaoxin", "1db1": "Phytium", "1ed5": "Moore Threads"}


def _hex4(value) -> Optional[str]:
    m = re.fullmatch(r"(?:0x)?([0-9a-fA-F]{1,4})", str(value or "").strip())
    return m.group(1).lower().zfill(4) if m else None


def short_vendor(name: str) -> str:
    """'Advanced Micro Devices, Inc. [AMD/ATI]' -> 'AMD', 'Intel Corporation' -> 'Intel'."""
    m = re.search(r"\[([^\]]+)\]", name or "")
    if m:
        return m.group(1).split("/")[0].strip()
    return re.sub(r"[,\s]+(Corporation|Corp\.?|Inc\.?|Ltd\.?|Co\.?|GmbH|Limited)\b\.?", "", name or "").strip()


def short_device(name: str) -> str:
    """'WhiskeyLake-U GT2 [UHD Graphics 620]' -> 'UHD Graphics 620' (the marketing name pci.ids keeps in brackets)."""
    m = re.search(r"\[([^\]]+)\]\s*(?:\(rev [^)]*\))?$", name or "")
    return (m.group(1) if m else name or "").strip()


def lookup_pci_ids(vendor: str, device: str, root="/") -> Dict[str, Optional[str]]:
    """Names for 4-digit hex ids from the first pci.ids found. Streams the file; keeps nothing else."""
    out: Dict[str, Optional[str]] = {"vendor": None, "device": None}
    for rel in PCI_IDS:
        path = Path(root) / rel
        try:
            stream = open(path, "r", encoding="utf-8", errors="replace")
        except OSError:
            continue
        with stream:
            in_vendor = False
            for line in stream:
                if line.startswith("#") or not line.strip():
                    continue
                if not line.startswith("\t"):
                    if in_vendor:
                        break                                  # next vendor: device not listed
                    if line.startswith(vendor + "  "):
                        out["vendor"], in_vendor = line[6:].strip(), True
                elif in_vendor and not line.startswith("\t\t") and line[1:].startswith(device + "  "):
                    out["device"] = line[1 + 6:].strip()
                    break
        if out["vendor"]:
            return out
    return out


def lookup_lspci(slot: str, run=None, timeout: float = 4) -> Dict[str, Optional[str]]:
    out: Dict[str, Optional[str]] = {"vendor": None, "device": None}
    try:
        text = (run or (lambda a: subprocess.run(a, capture_output=True, text=True, timeout=timeout).stdout))(
            ["lspci", "-s", slot, "-mm"])
        parts = shlex.split(text.strip().splitlines()[0]) if text.strip() else []
    except (OSError, ValueError, subprocess.SubprocessError, IndexError):
        return out
    pos = [p for p in parts if not p.startswith("-")]
    if len(pos) >= 4:                                         # slot, class, vendor, device
        out["vendor"], out["device"] = pos[2] or None, pos[3] or None
    return out


def display_name(vendor_id, device_id, names: Dict[str, Optional[str]]) -> Optional[str]:
    """'Intel UHD Graphics 620'. Needs at least a device name; otherwise None (the page shows the ids)."""
    dev = short_device(names.get("device") or "")
    if not dev:
        return None
    vend = short_vendor(names.get("vendor") or "") or KNOWN_VENDORS.get(_hex4(vendor_id) or "", "")
    return dev if vend and dev.lower().startswith(vend.lower()) else f"{vend} {dev}".strip()


def enrich(inv: Any, root="/", run=None) -> Any:
    """Add name / vendor_name to every graphics device of an inventory dict (in place). Never raises."""
    try:
        devices = inv["components"]["gpus"]["devices"]
    except (KeyError, TypeError):
        return inv
    for g in devices if isinstance(devices, list) else []:
        if not isinstance(g, dict):
            continue
        try:
            v, d = _hex4(g.get("vendor_id")), _hex4(g.get("device_id"))
            if not v:
                continue
            names = lookup_pci_ids(v, d, root) if d else {"vendor": None, "device": None}
            if not names["vendor"] and re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]", str(g.get("id", ""))):
                names = lookup_lspci(g["id"], run)
            g["vendor_name"] = short_vendor(names["vendor"] or "") or KNOWN_VENDORS.get(v)
            g["name"] = display_name(v, d, names)
        except Exception:
            continue
    return inv
