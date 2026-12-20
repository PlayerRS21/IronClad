#!/usr/bin/env python3
"""Pages for the IRONCLAD GTK application (v12.16).

Rules every page follows
------------------------
* ``build()`` is called lazily, the first time the page is shown.
* ``update(sample)`` is called by the shell ONLY while the page is visible.
* ``destroy()`` drops widget references so Minimal mode can release the page.
* Pages never perform privileged work. The backend stays separate.
* This module does not import ``gi`` at import time; the shell hands in Gtk via
  ``app.Gtk``. That keeps the pure helpers (summarize_sample, describe_inventory)
  unit-testable on machines without GTK.

Only pages that have real content are registered. Planned-but-unbuilt pages are
NOT listed in the sidebar (see ROADMAP in UPGRADE_NOTES.md).
"""
from __future__ import annotations

import logging
import os
import platform
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

import ironclad_capmap as capmap
import ironclad_devices as devices_view
import ironclad_gtk as base            # pure helpers: _finite_number, _format_gpu, ...
import ironclad_secview as secview
import ironclad_uicore as uicore
import ironclad_widgets as widgets

LOG = logging.getLogger("ironclad.ui.pages")


# =========================================================================== #
# Pure presentation helpers (no GTK)
# =========================================================================== #
def sentence_case(text: str) -> str:
    """Upper-case only the first letter. str.capitalize() would lowercase the rest ("GiB" -> "gib")."""
    return text[:1].upper() + text[1:]


def _fmt_bytes(value: Any) -> str:
    n = base._finite_number(value)
    if n is None:
        return "unknown"
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return "unknown"


def _fmt_uptime(seconds: Any) -> str:
    s = base._finite_number(seconds)
    if s is None:
        return "unknown"
    s = int(s)
    d, rem = divmod(s, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    return (f"{d}d " if d else "") + f"{h}h {m}m"


def summarize_sample(sample: Any) -> Dict[str, Any]:
    """Turn one telemetry sample into display strings. Bad fields become 'n/a'.

    Each field is validated on its own, so one malformed value never hides the rest.
    Numeric keys (cpu_value, ...) are None when invalid so graphs can skip them.
    """
    out: Dict[str, Any] = {k: "n/a" for k in ("cpu", "memory", "swap", "network", "temperature",
                                              "load", "uptime", "gpu", "interfaces", "battery")}
    out.update(cpu_value=None, mem_value=None, down_value=None, up_value=None, gpu_value=None,
               temp_value=None, swap_value=None, disk_value=None, disk_label="", battery_value=None,
               dread_value=None, dwrite_value=None, disk_io="n/a")
    if not isinstance(sample, dict):
        return out
    cpu, mem = base._finite_number(sample.get("cpu")), base._finite_number(sample.get("mem_used_pct"))
    swap = base._finite_number(sample.get("swap_used_pct"))
    down, up = base._finite_number(sample.get("net_down_kbs")), base._finite_number(sample.get("net_up_kbs"))
    if cpu is not None and cpu <= 100:
        out["cpu"], out["cpu_value"] = f"{cpu:.0f}%", cpu
    if mem is not None and mem <= 100:
        out["memory"], out["mem_value"] = f"{mem:.0f}%", mem
    if swap is not None and swap <= 100:
        out["swap"] = f"{swap:.0f}%"
        out["swap_value"] = swap
    if down is not None and up is not None:
        out["network"] = f"↓ {down:.1f}  ↑ {up:.1f} KB/s"
        out["down_value"], out["up_value"] = down, up
    temps = [base._finite_number(t[1]) for t in sample.get("temps", [])
             if isinstance(t, (list, tuple)) and len(t) > 1] if isinstance(sample.get("temps"), list) else []
    temps = [t for t in temps if t is not None and t <= 200]
    out["temperature"] = f"{max(temps):.0f} °C" if temps else "no sensor exposed"
    out["temp_value"] = max(temps) if temps else None
    dr, dw = base._finite_number(sample.get("disk_read_kbs")), base._finite_number(sample.get("disk_write_kbs"))
    if dr is not None and dw is not None:
        out["dread_value"], out["dwrite_value"] = dr, dw
        out["disk_io"] = f"read {dr:.0f} KB/s · write {dw:.0f} KB/s"
    worst = None                         # the fullest filesystem is the one worth a gauge
    for d in sample.get("disks", []) if isinstance(sample.get("disks"), list) else []:
        if isinstance(d, (list, tuple)) and len(d) == 3 and isinstance(d[0], str):
            used = base._finite_number(d[2])
            if used is not None and used <= 100 and (worst is None or used > worst[1]):
                worst = (d[0], used)
    if worst is not None:
        out["disk_value"], out["disk_label"] = worst[1], worst[0][:24]
    load = sample.get("load")
    if isinstance(load, (list, tuple)) and load:
        out["load"] = " ".join(str(x)[:6] for x in load[:3])
    out["uptime"] = _fmt_uptime(sample.get("uptime_s"))
    bat = sample.get("battery")
    if isinstance(bat, dict):
        pct = str(bat.get("percent", "?"))[:5]
        out["battery"] = f"{pct}% · {str(bat.get('status', 'unknown'))[:16]}"
        pv = base._finite_number(bat.get("percent"))
        out["battery_value"] = pv if pv is not None and pv <= 100 else None
    else:
        out["battery"] = "none reported"
    out["gpu"], out["gpu_value"] = base._format_gpu(sample.get("gpus", []))
    out["interfaces"] = base._format_interfaces(sample.get("net_interfaces", {}))
    return out


def gpu_text(g: Dict[str, Any]) -> str:
    """'Intel UHD Graphics 620 · driver i915 · primary · 8086:3ea0'. Unknown ids are left out, never shown as '?'."""
    ident = ":".join(str(g.get(k) or "").replace("0x", "") for k in ("vendor_id", "device_id")).strip(":")
    bits = [g.get("name") or (f"{g['vendor_name']} graphics" if g.get("vendor_name") else "Graphics device")]
    if g.get("driver"):
        bits.append(f"driver {g['driver']}")
    if g.get("primary"):
        bits.append("primary")
    bits.append(ident or "ids not readable")
    return " · ".join(str(b) for b in bits)


def describe_inventory(inv: Any) -> List[Dict[str, Any]]:
    """Convert ironclad_hardware.inventory() into display sections.

    Returns ``[{"title", "state", "rows": [(label, value)], "note"}]``. States are
    passed through unchanged (PRESENT/ABSENT/UNKNOWN); this function never upgrades
    UNKNOWN to ABSENT or invents values.
    """
    if not isinstance(inv, dict) or not isinstance(inv.get("components"), dict):
        return [{"title": "Hardware inventory", "state": "UNKNOWN", "rows": [],
                 "note": "The inventory returned unusable data. See Diagnostics & Logs."}]
    comps, caps = inv["components"], inv.get("capabilities", {}) or {}
    sections: List[Dict[str, Any]] = []

    def section(title, key, rows_fn, source=comps, note=""):
        comp = source.get(key)
        if not isinstance(comp, dict):
            return
        try:
            rows = rows_fn(comp)
        except Exception as exc:                    # one bad group must not hide the others
            LOG.warning("inventory group %s could not be described: %s", key, exc)
            rows, note = [], f"Could not display this group ({type(exc).__name__})."
        state = comp.get("state") if comp.get("state") in uicore_states() else "UNKNOWN"
        if state == "UNKNOWN" and not note:
            note = "This computer does not expose enough information to tell."
        sections.append({"title": title, "state": state, "rows": rows, "note": note})

    section("Processor", "cpu", lambda c: [("Model", c.get("model") or "unknown"),
            ("Logical processors", str(c.get("logical_processors") or "unknown"))])
    section("Memory", "memory", lambda c: [("Total", _fmt_bytes(c.get("total_bytes"))),
            ("Available", _fmt_bytes(c.get("available_bytes")))])
    section("System", "system", lambda c: [(label, c.get(k) or "unknown") for label, k in (
            ("Vendor", "vendor"), ("Product", "product"), ("Version", "product_version"),
            ("Board vendor", "board_vendor"), ("Board", "board_name"))])
    section("Graphics devices", "gpus", lambda c: [(g.get("id", "?"), gpu_text(g))
            for g in c.get("devices", []) if isinstance(g, dict)],
            note="Names come from the system's PCI id list (pci.ids / lspci); when none is installed only the ids are shown.")

    def storage_rows(c):
        rows = []
        for d in c.get("devices", []):
            if not isinstance(d, dict):
                continue
            kind = {"0": "SSD / non-rotational", "1": "HDD / rotational"}.get(d.get("rotational"), "type unknown")
            rows.append((d.get("name", "?"), f"{d.get('model', '?')} · {_fmt_bytes(d.get('size_bytes'))} · {kind}"))
        return rows
    section("Storage", "storage", storage_rows)

    def display_rows(c):
        rows = []
        for d in c.get("connectors", []):
            if not isinstance(d, dict):
                continue
            modes = d.get("modes") or []
            rows.append((d.get("name", "?"), f"{d.get('status', 'unknown')} · {len(modes)} mode(s)"
                         + (f" · preferred {modes[0]}" if modes else "")))
        return rows
    section("Displays", "displays", display_rows)

    def battery_rows(c):
        rows = []
        for b in c.get("devices", []):
            if not isinstance(b, dict):
                continue
            charge = b.get("capacity_percent")
            health = b.get("health_percent")
            rows.append((b.get("name", "?"), f"{b.get('status') or 'unknown'} · charge "
                         f"{'unknown' if charge is None else str(charge) + '%'} · health "
                         f"{'unknown' if health is None else str(health) + '%'}"))
        return rows
    section("Batteries", "batteries", battery_rows)

    section("Temperature sensors", "sensors", lambda c: [
            (f"{s.get('chip', '?')} / {s.get('label', '?')}", f"{s.get('celsius', '?')} °C")
            for s in c.get("devices", []) if isinstance(s, dict)][:24])

    def fan_rows(c):
        rows = [(f"{f.get('chip', '?')} / {f.get('name', '?')}", f"{f.get('rpm', '?')} RPM")
                for f in c.get("devices", []) if isinstance(f, dict)]
        if rows:
            rows.append(("Control", "not available in this inventory (read-only). Change fan speed on the "
                                    "Cooling & Fans page when this computer exposes a control"))
        return rows
    section("Fans", "fans", fan_rows)

    section("Keyboard backlight", "keyboard_backlight", lambda c: [
            (k.get("name", "?"), f"brightness {k.get('brightness') or '?'} / max {k.get('max_brightness') or '?'}")
            for k in c.get("devices", []) if isinstance(k, dict)], source=caps)
    section("Fingerprint reader", "fingerprint_reader", lambda c: [], source=caps)
    for item in sections:                          # surface the module's own reason text
        if item["title"] == "Fingerprint reader":
            reason = (caps.get("fingerprint_reader") or {}).get("reason")
            if reason:
                item["note"] = str(reason)[:200]
    return sections


def uicore_states() -> Tuple[str, ...]:
    return ("PRESENT", "ABSENT", "UNKNOWN")


def describe_links(data: Any) -> List[Dict[str, Any]]:
    """ironclad_connectivity.network_links() -> display sections (state passed through)."""
    if not isinstance(data, dict):
        return [{"title": "Network links", "state": "UNKNOWN", "rows": [], "note": "Link data unusable."}]
    rows = []
    for d in data.get("devices", []):
        if not isinstance(d, dict):
            continue
        bits = [str(d.get("state", "unknown")), str(d.get("kind", "unknown"))]
        if d.get("mtu"):
            bits.append(f"MTU {d['mtu']}")
        if d.get("speed_mbps"):
            bits.append(f"{d['speed_mbps']} Mb/s")
        rows.append((str(d.get("name", "?")), " · ".join(bits)))
    state = data.get("state") if data.get("state") in uicore_states() else "UNKNOWN"
    note = "Read-only. Connecting, Wi-Fi and Bluetooth management are not available yet."
    return [{"title": "Network links", "state": state, "rows": rows[:32], "note": note}]


def describe_usb(data: Any) -> List[Dict[str, Any]]:
    """ironclad_connectivity.usb_devices() -> display sections."""
    if not isinstance(data, dict):
        return [{"title": "USB devices", "state": "UNKNOWN", "rows": [], "note": "USB data unusable."}]
    rows = []
    for d in data.get("devices", []):
        if not isinstance(d, dict):
            continue
        ident = f"{d.get('vendor_id') or '?'}:{d.get('product_id') or '?'}"
        label = d.get("product") or d.get("manufacturer") or "unnamed device"
        bits = [label, ident] + ([f"{d['speed_mbps']} Mb/s"] if d.get("speed_mbps") else []) + \
               (["hub"] if d.get("is_hub") else []) + (["not authorised"] if d.get("authorized") is False else [])
        rows.append((str(d.get("name", "?")), " · ".join(bits)))
    state = data.get("state") if data.get("state") in uicore_states() else "UNKNOWN"
    note = ("Read-only listing. Blocking, allowing or trusting USB devices is not available yet."
            if state != "UNKNOWN" else "This computer does not expose USB information (no usb sysfs).")
    return [{"title": "USB devices", "state": state, "rows": rows[:64], "note": note}]


def live_fans(sample: Any) -> str:
    fans = sample.get("fans") if isinstance(sample, dict) else None
    lines = []
    if isinstance(fans, list):
        for f in fans:
            if isinstance(f, (list, tuple)) and len(f) == 2 and isinstance(f[0], str):
                rpm = base._finite_number(f[1])
                if rpm is not None:
                    lines.append(f"{f[0][:36]:<36} {rpm:6.0f} RPM")
    head = "\n".join(lines) if lines else "No fan speed is exposed by this computer."
    return head + "\n\nFan control: not available. IRONCLAD has no validated writable control interface."


def live_battery(sample: Any) -> str:
    b = sample.get("battery") if isinstance(sample, dict) else None
    if not isinstance(b, dict):
        return "No battery reported (desktop computer, or the kernel does not expose one)."
    parts = [f"{str(b.get('name', 'battery'))[:20]}: {str(b.get('status', 'unknown'))[:20]}",
             f"charge {str(b.get('percent', '?'))[:5]}%"]
    health = base._finite_number(b.get("health"))
    parts.append(f"health {health:.0f}%" if health is not None else "health unknown")
    cycles = str(b.get("cycles", "n/a"))[:8]
    parts.append("cycles " + ("unknown" if cycles in ("n/a", "") else cycles))
    return " · ".join(parts) + "\n\nCharge limits and power profiles: not available yet."


def live_disks(sample: Any) -> str:
    disks = sample.get("disks") if isinstance(sample, dict) else None
    lines = []
    if isinstance(disks, list):
        for d in disks:
            if isinstance(d, (list, tuple)) and len(d) == 3 and isinstance(d[0], str):
                total, used = base._finite_number(d[1]), base._finite_number(d[2])
                if total is not None and used is not None:
                    lines.append(f"{d[0][:40]:<40} {total:8.1f} GB  {used:5.1f}% used")
    return "\n".join(lines[:12]) or "No filesystems reported"


def describe_audio_inputs(data: Any) -> List[Dict[str, Any]]:
    """ironclad_peripherals.audio_and_inputs() -> sections."""
    if not isinstance(data, dict):
        return [{"title": "Audio & input devices", "state": "UNKNOWN", "rows": [], "note": "Data unusable."}]
    out = []
    audio = data.get("audio") if isinstance(data.get("audio"), dict) else {}
    inputs = data.get("inputs") if isinstance(data.get("inputs"), dict) else {}
    state = audio.get("state") if audio.get("state") in uicore_states() else "UNKNOWN"
    out.append({"title": "Audio devices", "state": state,
                "rows": [(f"card {c.get('index', '?')}", f"{c.get('name', '?')} · driver {c.get('driver', '?')}")
                         for c in audio.get("devices", []) if isinstance(c, dict)],
                "note": "Read-only. Volume, routing and microphone controls are not available yet."
                        + ("" if state != "UNKNOWN" else " This computer does not expose /proc/asound.")})
    state = inputs.get("state") if inputs.get("state") in uicore_states() else "UNKNOWN"
    out.append({"title": "Input devices", "state": state,
                "rows": [(str(d.get("name", "?")), str(d.get("kind", "other")))
                         for d in inputs.get("devices", []) if isinstance(d, dict)],
                "note": "Kind is a conservative guess from kernel data; touchpads are recognised by name only."})
    return out


def _tri(value: Any, yes: str, no: str) -> str:
    return yes if value is True else no if value is False else "unknown"


def describe_radios(data: Any) -> List[Dict[str, Any]]:
    """ironclad_peripherals.radios() -> sections."""
    if not isinstance(data, dict):
        return [{"title": "Radios", "state": "UNKNOWN", "rows": [], "note": "Data unusable."}]
    sw = data.get("switches") if isinstance(data.get("switches"), dict) else {}
    bt = data.get("bluetooth") if isinstance(data.get("bluetooth"), dict) else {}
    wifi = data.get("wifi") if isinstance(data.get("wifi"), dict) else {}
    ok = lambda d: d.get("state") if d.get("state") in uicore_states() else "UNKNOWN"
    return [
        {"title": "Wi-Fi interfaces", "state": ok(wifi),
         "rows": [(str(d.get("name", "?")), f"link {d.get('state', 'unknown')}") for d in wifi.get("devices", []) if isinstance(d, dict)],
         "note": "Read-only. Scanning and connecting to networks is not available yet."},
        {"title": "Bluetooth controllers", "state": ok(bt),
         "rows": [(str(d.get("name", "?")), "present") for d in bt.get("devices", []) if isinstance(d, dict)],
         "note": "Read-only. Pairing and device management are not available yet."},
        {"title": "Radio switches (rfkill)", "state": ok(sw),
         "rows": [(str(d.get("name", "?")), f"{d.get('type', '?')} · software {_tri(d.get('soft_blocked'), 'BLOCKED', 'on')}"
                                            f" · hardware {_tri(d.get('hard_blocked'), 'BLOCKED', 'on')}")
                  for d in sw.get("devices", []) if isinstance(d, dict)],
         "note": "A hardware block is a physical switch or firmware key and cannot be undone from software."},
    ]


def describe_failed_units(data: Any) -> List[Dict[str, Any]]:
    """ironclad_health.failed_units() -> section."""
    if not isinstance(data, dict):
        return [{"title": "Failed services", "state": "UNKNOWN", "rows": [], "note": "Data unusable."}]
    state = data.get("state") if data.get("state") in uicore_states() else "UNKNOWN"
    # For this section PRESENT means "failures exist"; the badge text is explained in the note.
    note = ("System units only (user units are not checked). Use the buttons below to see why one failed, restart it or clear it."
            if state != "UNKNOWN" else f"Could not check: {data.get('error') or 'unknown reason'}")
    return [{"title": "Failed services", "state": state,
             "labels": {"PRESENT": ("FAILURES", "bad"), "ABSENT": ("NONE FAILED", "good"), "UNKNOWN": ("UNKNOWN", "warn")},
             "rows": [(str(u.get("name", "?")), f"{u.get('sub', '?')} · {u.get('description', '')}".strip(" ·"))
                      for u in data.get("units", []) if isinstance(u, dict)], "note": note}]


def chip_for(section: Dict[str, Any]) -> Tuple[str, str]:
    """(text, css-kind) of a section's status chip. Detector states map to the three capability states;
    a section may carry its own wording (e.g. failed services). Unrecognised input is UNKNOWN."""
    state = section.get("state")
    labels = section.get("labels")
    if isinstance(labels, dict) and state in labels:
        return labels[state]
    cap = capmap.capability_state(state)
    return cap, {capmap.SUPPORTED: "good", capmap.UNSUPPORTED: "none", capmap.UNKNOWN: "warn"}[cap]


def format_findings(findings: List[Dict[str, str]]) -> str:
    tag = {"ok": "OK       ", "warn": "WARNING  ", "bad": "PROBLEM  ", "unchecked": "NOT CHECKED"}
    return "\n".join(f"{tag.get(f['status'], f['status']):<13}{f['label']:<16}{f['detail']}" for f in findings)


# =========================================================================== #
# Shared hardware-inventory cache (one probe, reused by every page)
# =========================================================================== #
class InventoryCache:
    """Runs a read-only probe once in a worker thread and caches the result.

    * At most one worker at a time (no uncontrolled thread creation).
    * If a scan is already running, the new requester is queued and receives the
      SAME result when it finishes (v12.14 fix: it used to be dropped silently, so a
      second page opened mid-scan never filled in).
    * Results are delivered through ``deliver(data, error)``; the caller marshals
      back to the GTK main loop.
    """

    def __init__(self, probe: Optional[Callable[[], Dict[str, Any]]] = None):
        self._probe = probe
        self._lock = threading.Lock()
        self._busy = False
        self._waiters: List[Callable[[Optional[Dict[str, Any]], Optional[str]], None]] = []
        self.data: Optional[Dict[str, Any]] = None
        self.error: Optional[str] = None
        self.started = 0.0               # monotonic start of the running (or last) probe
        self.finished = 0.0              # monotonic time of the last completed probe (0 = never)

    @property
    def busy(self) -> bool:
        return self._busy

    def age(self) -> Optional[float]:
        """Seconds since the last completed probe, or None if it never completed."""
        import time
        return (time.monotonic() - self.finished) if self.finished else None

    def _default_probe(self):
        import ironclad_gpu
        import ironclad_hardware
        return ironclad_gpu.enrich(ironclad_hardware.inventory())

    def refresh(self, deliver: Callable[[Optional[Dict[str, Any]], Optional[str]], None]) -> bool:
        """Request a scan. Returns True if a new worker was started, False if joined to a running one."""
        with self._lock:
            self._waiters.append(deliver)
            if self._busy:
                return False
            self._busy = True
            import time
            self.started = time.monotonic()

        def work():
            data, err = None, None
            try:
                data = (self._probe or self._default_probe)()
                if not isinstance(data, dict):
                    raise TypeError("probe did not return a dictionary")
            except Exception as exc:               # report, never crash the worker silently
                err = f"{type(exc).__name__}: {exc}"
                LOG.exception("background scan failed")
            with self._lock:
                self._busy = False
                import time
                self.finished = time.monotonic()
                if err is None:
                    self.data, self.error = data, None
                else:
                    self.error = err               # keep the previous good data, if any
                waiters, self._waiters = self._waiters, []
                result = (self.data, self.error)
            for callback in waiters:
                try:
                    callback(*result)
                except Exception:
                    LOG.exception("scan delivery failed")

        threading.Thread(target=work, name="ironclad-scan", daemon=True).start()
        return True


# =========================================================================== #
# Page base class
# =========================================================================== #
class Page:
    id = ""
    title = ""
    group = ""
    subtitle = ""
    icon = ""                    # symbolic icon name for the Modern sidebar (skipped if the theme lacks it)
    wants_security = False       # True: the shell re-reads the security state while this page is visible

    def __init__(self, app):
        self.app = app
        self.widget = None

    # -- lifecycle -----------------------------------------------------------
    def build(self):
        raise NotImplementedError

    def update(self, sample: Dict[str, Any]) -> None:
        pass

    def on_show(self) -> None:
        pass

    def on_hide(self) -> None:
        pass

    def destroy(self) -> None:
        self.widget = None

    # -- helpers -------------------------------------------------------------
    @property
    def minimal(self) -> bool:
        return self.app.mode == uicore.MINIMAL

    def header(self, box) -> None:
        """The shell draws the title, subtitle and Modern/Minimal switch in one header bar (see App.set_header)."""
        return None

    def page_box(self):
        Gtk = self.app.Gtk
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6 if self.minimal else 16)
        m = 8 if self.minimal else 28
        box.set_margin_top(m); box.set_margin_bottom(m)
        box.set_margin_start(m); box.set_margin_end(m)
        return box

    def kv_grid(self, rows: List[Tuple[str, str]], value_css: Optional[str] = None):
        """Label/value rows. Returns (grid, {label: value_widget}) for later updates."""
        Gtk = self.app.Gtk
        grid = Gtk.Grid(column_spacing=12 if self.minimal else 18, row_spacing=2 if self.minimal else 6)
        widgets = {}
        for r, (k, v) in enumerate(rows):
            grid.attach(self.app.label(k, "ic-muted"), 0, r, 1, 1)
            value = self.app.label(v, value_css, wrap=True, selectable=True)
            value.set_hexpand(True)
            grid.attach(value, 1, r, 1, 1)
            widgets[k] = value
        return grid, widgets

    def card(self, title: Optional[str] = None):
        """A card in Modern mode; a flat bordered box in Minimal (same CSS class, smaller metrics)."""
        Gtk = self.app.Gtk
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4 if self.minimal else 8)
        box.add_css_class("ic-card")
        if title:
            box.append(self.app.label(title, "ic-section"))
        return box

    def chip(self, text: str, kind: str = "none"):
        """A small status pill. The text carries the meaning; colour only reinforces it."""
        label = self.app.label(text, f"ic-chip ic-chip-{kind}")
        label._ic_kind = kind
        label._ic_text = text
        label.set_halign(self.app.Gtk.Align.START)
        label.set_valign(self.app.Gtk.Align.CENTER)
        return label

    def set_chip(self, label, text: str, kind: str) -> None:
        old = getattr(label, "_ic_kind", None)
        if old != kind:
            if old:
                label.remove_css_class(f"ic-chip-{old}")
            label.add_css_class(f"ic-chip-{kind}")
            label._ic_kind = kind
        self.app.set_text(label, text)

    def clear(self, box) -> None:
        child = box.get_first_child()
        while child is not None:
            nxt = child.get_next_sibling()
            box.remove(child)
            child = nxt

    def graph(self, title, key_names, suffix="%", series=1, **kw):
        return self.app.make_graph(title, key_names, suffix, series, **kw)

    def graph_widget(self, graph):
        """The graph's drawing area, or an explanation when pycairo is missing."""
        if graph.available:
            return graph.area
        return self.app.label("Graphs unavailable: pycairo is not installed (see Diagnostics & Logs).",
                              "ic-muted", wrap=True)


# =========================================================================== #
# Dashboard pages
# =========================================================================== #
STATE_KIND = {"protected": "good", "scanning": "info", "warning": "warn", "threat": "bad", "unknown": "none"}


def system_summary() -> Dict[str, Any]:
    """Worker-side probe for the 'This computer' card (reads /etc/os-release, uname, /proc, DMI; lspci if present)."""
    import ironclad_settings
    wanted = ("Operating system", "Kernel", "Computer", "Processor", "Graphics", "Memory")
    return {"rows": [(k, v) for k, v in ironclad_settings.system_info() if k in wanted]}


def gauge_specs(s: Dict[str, Any], sample: Any) -> Dict[str, Tuple[Optional[float], str, str]]:
    """(fraction 0..1 or None, big text, caption) per gauge. None = this computer reports nothing: shown as n/a."""
    sample = sample if isinstance(sample, dict) else {}
    out: Dict[str, Tuple[Optional[float], str, str]] = {}

    def pct(key, value, caption):
        out[key] = (None if value is None else value / 100.0, "n/a" if value is None else f"{value:.0f}%", caption)
    pct("cpu", s["cpu_value"], "processor load" if s["cpu_value"] is not None else "no reading")
    total = base._finite_number(sample.get("mem_total_mb"))
    pct("memory", s["mem_value"], f"of {total / 1024:.1f} GiB" if total else "in use")
    swap_total = base._finite_number(sample.get("swap_total_mb"))
    if swap_total == 0:
        out["swap"] = (None, "none", "no swap configured")      # a computer without swap is not "0 % used"
    else:
        pct("swap", s["swap_value"], "in use" if s["swap_value"] is not None else "no reading")
    pct("disk", s["disk_value"], f"{s['disk_label']} used" if s["disk_value"] is not None else "no filesystem data")
    t = s["temp_value"]
    out["temp"] = (None, "n/a", "no sensor exposed") if t is None else (min(1.0, t / 100.0), f"{t:.0f}°", "hottest sensor")
    pct("gpu", s["gpu_value"], "graphics load" if s["gpu_value"] is not None else "no load metrics")
    b = s["battery_value"]
    out["battery"] = (None, "n/a", "no battery reported") if b is None else (b / 100.0, f"{b:.0f}%", "charge")
    return out


# --------------------------------------------------------------------------- #
# Overview helpers (pure, no GTK: unit-tested)
# --------------------------------------------------------------------------- #
STAT_COLORS = {"cpu": (0.27, 0.60, 1.00), "memory": (0.68, 0.42, 1.00), "gpu": (0.20, 0.82, 0.46),
               "temp": (1.00, 0.62, 0.18)}
STAT_ICONS = {"cpu": ("cpu-symbolic", "computer-symbolic"),
              "memory": ("memory-symbolic", "media-flash-symbolic", "drive-harddisk-symbolic"),
              "gpu": ("video-card-symbolic", "video-display-symbolic"),
              "temp": ("temperature-symbolic", "sensors-temperature-symbolic", "weather-clear-symbolic")}
BANNER_HEADLINE = {"protected": "System protected", "scanning": "Scan in progress", "warning": "Attention recommended",
                   "threat": "Threat detected", "unknown": "Protection status unknown"}


def memory_text(sample: Any, mem_pct: Optional[float]) -> Tuple[str, str]:
    """('6.2', '/ 16 GB') from the used percentage and the total; ('n/a', '') when unknown."""
    total = base._finite_number(sample.get("mem_total_mb")) if isinstance(sample, dict) else None
    if mem_pct is None or not total:
        return "n/a", ""
    gb = total / 1024.0
    used = mem_pct / 100.0 * gb
    return (f"{used:.1f}", f"/ {gb:.1f} GB" if gb < 10 else f"/ {gb:.0f} GB")


def health_level(findings: List[Dict[str, str]]) -> Tuple[str, str]:
    """(kind, sentence) for the Hardware Health panel. 'none' = nothing could be checked (never 'healthy')."""
    counts = {"ok": 0, "warn": 0, "bad": 0, "unchecked": 0}
    for f in findings if isinstance(findings, list) else []:
        key = f.get("status", "unchecked")
        counts[key] = counts.get(key, 0) + 1
    if counts["bad"]:
        return "bad", f"{counts['bad']} problem(s) need attention"
    if counts["warn"]:
        return "warn", f"{counts['warn']} warning(s) to review"
    if counts["ok"] == 0:
        return "none", "Health could not be checked"
    if counts["unchecked"]:
        return "good", f"All checked systems healthy ({counts['unchecked']} not checked)"
    return "good", "All systems healthy"


def status_line(state: str, health_kind: str) -> str:
    """The sentence under the page title. Only claims 'healthy and secure' when BOTH are really so."""
    if state == "protected" and health_kind == "good":
        return "Your system is healthy and secure"
    if state == "protected":
        return ("Protection is active, but some health checks need attention" if health_kind in ("warn", "bad")
                else "Protection is active; system health could not be fully checked")
    return {"scanning": "A security scan is running", "warning": "Some items need your attention",
            "threat": "A threat needs your attention",
            "unknown": "Protection status could not be confirmed"}.get(state, "Reading system state…")


_CPU_SENSOR = ("cpu", "core", "package", "tctl", "tdie", "k10temp", "coretemp")


def hardware_rows(sample: Any) -> List[Tuple[str, str, str]]:
    """(label, value text, kind) rows for the Minimal Hardware Health list. Unknown = 'n/a', kind 'none'."""
    sample = sample if isinstance(sample, dict) else {}

    def heat(value):
        return "bad" if value >= 95 else "warn" if value >= 85 else "good"
    cpu_t = []
    other_t = []
    for t in sample.get("temps", []) if isinstance(sample.get("temps"), list) else []:
        if isinstance(t, (list, tuple)) and len(t) > 1 and isinstance(t[0], str):
            v = base._finite_number(t[1])
            if v is not None and v <= 200:
                (cpu_t if any(k in t[0].lower() for k in _CPU_SENSOR) else other_t).append(v)
    rows: List[Tuple[str, str, str]] = []
    pool, name = (cpu_t, "CPU temperature") if cpu_t else (other_t, "Hottest sensor")
    rows.append((name, f"{max(pool):.0f}°C", heat(max(pool))) if pool else ("CPU temperature", "n/a", "none"))
    gpu_t = [v for g in sample.get("gpus", []) if isinstance(g, dict)
             for v in [base._finite_number(g.get("temperature_c"))] if v is not None and v <= 200] \
        if isinstance(sample.get("gpus"), list) else []
    rows.append(("GPU temperature", f"{max(gpu_t):.0f}°C", heat(max(gpu_t))) if gpu_t else ("GPU temperature", "n/a", "none"))
    rpms = [v for f in sample.get("fans", []) if isinstance(f, (list, tuple)) and len(f) == 2
            for v in [base._finite_number(f[1])] if v is not None] if isinstance(sample.get("fans"), list) else []
    rows.append(("Fan speed", f"{max(rpms):,.0f} RPM", "good") if rpms else ("Fan speed", "n/a", "none"))
    bat = sample.get("battery")
    pct = base._finite_number(bat.get("percent")) if isinstance(bat, dict) else None
    rows.append(("Battery", f"{pct:.0f}%", "bad" if pct <= 10 else "warn" if pct <= 20 else "good")
                if pct is not None and pct <= 100 else ("Battery", "none reported", "none"))
    return rows


def recent_event_rows(security: Any, scan: Any, log_lines: List[str], limit: int = 4) -> List[Tuple[float, str, str]]:
    """(epoch, text, kind) newest first. Built ONLY from recorded security events, the last manual scan and
    logged warnings: nothing is invented to fill the panel."""
    rows: List[Tuple[float, str, str]] = []
    for e in (security or {}).get("events", [])[:10] if isinstance(security, dict) else []:
        when = e.get("time") if isinstance(e.get("time"), (int, float)) else 0
        kind = {"critical": "bad", "warning": "warn", "info": "info", "resolved": "none"}.get(e.get("severity"), "none")
        rows.append((float(when), f"{e.get('rule', 'event')}: {os.path.basename(str(e.get('subject', ''))) or 'unknown'}", kind))
    if isinstance(scan, dict) and scan.get("state") in ("done", "stopped", "failed") and scan.get("finished"):
        n = len(scan.get("findings", []))
        text = ("Scan failed" if scan["state"] == "failed" else
                "Scan stopped" if scan["state"] == "stopped" else "Scan completed")
        text += f" ({n} finding(s))" if n else " (no threats found)" if scan["state"] == "done" else ""
        rows.append((float(scan["finished"]), text, "warn" if n or scan["state"] == "failed" else "good"))
    for line in log_lines[-2:]:
        rows.append((0.0, str(line)[24:110] or str(line)[:90], "warn"))
    rows.sort(key=lambda r: -r[0])
    return rows[:max(0, limit)]


def clock(epoch: float) -> str:
    return time.strftime("%H:%M", time.localtime(epoch)) if epoch else "—"


class OverviewPage(Page):
    """System overview: protection banner, four live stat cards with trend lines, graphs, health and events.

    Modern  : the full dashboard (stat cards + sparklines, 2x2 graph grid, Hardware Health, Recent Events).
    Minimal : compact banner, one stat row, graphs behind a 'Show graphs' row (built only when opened),
              Hardware Health list and Recent Events. Same data, same backend, fewer widgets.
    """
    id, title, group = "overview", "Overview", "SYSTEM"
    header_title = "System overview"
    icon = "go-home-symbolic"
    wants_security = True
    subtitle = "Reading system state…"
    STATS = (("cpu", "CPU"), ("memory", "Memory"), ("gpu", "GPU"), ("temp", "Temperature"))
    GRAPHS = (("cpu", "CPU Usage", ("cpu",), "%"), ("memory", "Memory Usage", ("memory",), "%"),
              ("gpu", "GPU Usage", ("gpu",), "%"), ("net", "Network Activity", ("down", "up"), "KB/s"))

    # ---- construction -------------------------------------------------------
    def build(self):
        Gtk, app = self.app.Gtk, self.app
        self._dead = False
        self.graphs: List[Any] = []
        self.sparks: List[Any] = []
        self.values: Dict[str, Any] = {}
        self._last_n = -1
        self._stripe_kind = "none"
        self._events_sig = None
        self._flow_widget = None
        self._graph_cards = []
        root = self.page_box()
        root.append(self._build_stripe())
        root.append(self._build_stats())
        if self.minimal:
            self.graph_slot = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            self.expander = Gtk.Expander(label="Show graphs (uses extra CPU)")
            self.expander.set_child(self.graph_slot)
            self.expander.set_expanded(bool(app.prefs["minimal_graphs"]))
            self.expander.connect("notify::expanded", lambda *_: self._on_expand())
            root.append(self.expander)
        else:
            self.graph_slot = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
            root.append(self.graph_slot)
        root.append(self._build_panels())
        self.widget = root
        self._sync_graphs()
        self._load_background()
        return root

    def _flow(self, per_line, spacing=14):
        Gtk = self.app.Gtk
        flow = Gtk.FlowBox(selection_mode=Gtk.SelectionMode.NONE, homogeneous=True, min_children_per_line=1,
                           max_children_per_line=per_line, column_spacing=spacing, row_spacing=spacing)
        flow.set_hexpand(True)
        return flow

    def _build_stripe(self):
        Gtk, app = self.app.Gtk, self.app
        stripe = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=14 if not self.minimal else 10)
        stripe.add_css_class("ic-stripe")
        stripe.add_css_class("ic-stripe-none")
        self.stripe = stripe
        self.shield = widgets.ShieldArt(Gtk, app.is_dark, *((34, 41) if self.minimal else (50, 60)))
        if self.shield.available:
            stripe.append(self.shield.area)
        text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        text.set_hexpand(True)
        text.set_valign(Gtk.Align.CENTER)
        self.headline = app.label("Reading security state…", "ic-stripe-headline", wrap=True)
        self.detail = app.label("", "ic-muted", wrap=True)
        text.append(self.headline)
        text.append(self.detail)
        stripe.append(text)
        button = Gtk.Button(label="Security Centre")
        button.add_css_class("ic-link")
        button.set_valign(Gtk.Align.CENTER)
        button.connect("clicked", lambda *_: app.show_page("security"))
        stripe.append(button)
        return stripe

    def _stat_title(self, key, label):
        Gtk, app = self.app.Gtk, self.app
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        icon = app.first_icon(STAT_ICONS[key])
        if icon:
            row.append(Gtk.Image.new_from_icon_name(icon))
        row.append(app.label(label, "ic-stat-title"))
        return row

    def _stat_value(self, key):
        Gtk, app = self.app.Gtk, self.app
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        value = app.label("—", "ic-stat-value")
        unit = app.label("", "ic-stat-unit")
        unit.set_valign(Gtk.Align.END)
        unit.set_margin_bottom(4)
        row.append(value)
        row.append(unit)
        self.values[key] = value
        self.values[key + ":unit"] = unit
        return row

    def _build_stats(self):
        Gtk, app = self.app.Gtk, self.app
        if self.minimal:
            card = self.card()
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            row.set_homogeneous(True)
            for n, (key, label) in enumerate(self.STATS):
                if n:
                    sep = Gtk.Box()
                    sep.add_css_class("ic-vsep")
                    row.append(sep)
                col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
                col.set_hexpand(True)
                col.append(self._stat_title(key, label))
                col.append(self._stat_value(key))
                row.append(col)
            card.append(row)
            return card
        flow = self._flow(4)
        for key, label in self.STATS:
            card = self.card()
            card.set_size_request(190, -1)
            card.append(self._stat_title(key, label))
            card.append(self._stat_value(key))
            spark = app.make_graph(label, (key,), "%" if key != "temp" else "°C", 1,
                                   colors=(STAT_COLORS[key],), spark=True, height=40)
            self.sparks.append(spark)
            card.append(self.graph_widget(spark))
            flow.append(card)
        return flow

    def _build_panels(self):
        Gtk, app = self.app.Gtk, self.app
        flow = self._flow(2)
        health = self.card()
        head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        t = app.label("Hardware Health", "ic-section")
        t.set_hexpand(True)
        head.append(t)
        if not self.minimal:
            more = Gtk.Button(label="View Details")
            more.add_css_class("ic-link")
            more.connect("clicked", lambda *_: app.show_page("health"))
            head.append(more)
        health.append(head)
        self.health_body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4 if self.minimal else 8)
        self.health_rows: Dict[str, Any] = {}
        if self.minimal:
            for name in ("CPU temperature", "GPU temperature", "Fan speed", "Battery"):
                row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
                dot = app.label("●", "ic-muted")
                label = app.label(name, "")
                label.set_hexpand(True)
                value = app.label("n/a", "ic-section")
                for w in (dot, label, value):
                    row.append(w)
                self.health_body.append(row)
                self.health_rows[name] = (dot, label, value)
        else:
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            self.health_chip = self.chip("CHECKING", "none")
            row.append(self.health_chip)
            self.health_text = app.label("Checking…", "ic-section", wrap=True)
            row.append(self.health_text)
            self.health_body.append(row)
            self.health_note = app.label("", "ic-caption", wrap=True)
            self.health_body.append(self.health_note)
        health.append(self.health_body)
        flow.append(health)

        events = self.card()
        head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        t = app.label("Recent Events", "ic-section")
        t.set_hexpand(True)
        head.append(t)
        all_ = Gtk.Button(label="View All")
        all_.add_css_class("ic-link")
        all_.connect("clicked", lambda *_: app.show_page("security"))
        head.append(all_)
        events.append(head)
        self.events_body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4 if self.minimal else 6)
        self.events_body.append(app.skeleton(3))
        events.append(self.events_body)
        flow.append(events)
        return flow

    def _load_background(self):
        """The page is already on screen; the slow probes fill their panels when ready."""
        app = self.app
        if app.security.data is None and not app.security.busy:
            app.security.refresh(lambda *_: app.GLib.idle_add(self._after_probe))
        if app.health.data is None and not app.health.busy:
            app.health.refresh(lambda *_: app.GLib.idle_add(self._after_probe))

    def _after_probe(self):
        if not self._dead and self.widget is not None:
            self._security_summary()
            self._events()
        return False

    # ---- graphs ---------------------------------------------------------------
    def _graphs_wanted(self) -> bool:
        if self.minimal:
            return bool(self.expander.get_expanded())
        return True

    def _on_expand(self):
        self.app.set_pref("minimal_graphs", bool(self.expander.get_expanded()))
        self._sync_graphs()

    def _sync_graphs(self):
        """Graphs exist only while wanted; collapsing in Minimal frees their widgets."""
        Gtk, app = self.app.Gtk, self.app
        want = self._graphs_wanted()
        if want and not self.graphs:
            flow = self._flow(2)
            self._graph_cards = []
            for key, title, keys, suffix in self.GRAPHS:
                colors = ((STAT_COLORS["cpu"], STAT_COLORS["gpu"]) if key == "net" else (STAT_COLORS[key],))
                g = self.graph(title, keys, suffix, len(keys), colors=colors,
                               height=(84 if self.minimal else 124))
                card = self.card()
                head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
                t = app.label(title, "ic-section")
                t.set_hexpand(True)
                head.append(t)
                if key == "net":
                    head.append(app.label("● Download", "ic-legend"))
                    head.append(app.label("● Upload", "ic-legend"))
                card.append(head)
                card.append(self.graph_widget(g))
                note = app.label("", "ic-caption", wrap=True)
                card.append(note)
                card._ic_note = (note, g, {"gpu": "This computer reports no GPU load metrics.",
                                           "net": "Network counters are not readable."}.get(key, ""))
                card.set_size_request(300, -1)
                flow.append(card)
                self._graph_cards.append(card)
                self.graphs.append(g)
            self.graph_slot.append(flow)
            self._flow_widget = flow
        elif not want and self.graphs:
            self.graph_slot.remove(self._flow_widget)
            self.graphs, self._flow_widget, self._graph_cards = [], None, []

    # ---- live data ------------------------------------------------------------
    def _security_summary(self):
        app = self.app
        data = app.security.data
        if data is None:
            err = app.security.error
            self._stripe("unknown" if err else "none", "Security state unavailable" if err else "Reading security state…",
                         f"Could not read the security state: {err}" if err else "")
            return None
        a = secview.assess(data, app.scan_job.snapshot())
        state = a["state"]
        detail = ("Real-time monitoring is running and nothing is waiting for review." if state == "protected"
                  else (a["reasons"][0] if a["reasons"] else a["detail"]))
        self._stripe(state, BANNER_HEADLINE[state], detail)
        return state

    def _stripe(self, state, headline, detail):
        kind = STATE_KIND.get(state, "none")
        if kind != self._stripe_kind:
            self.stripe.remove_css_class(f"ic-stripe-{self._stripe_kind}")
            self.stripe.add_css_class(f"ic-stripe-{kind}")
            self.headline.remove_css_class(f"ic-stripe-headline-{self._stripe_kind}")
            self.headline.add_css_class(f"ic-stripe-headline-{kind}")
            self._stripe_kind = kind
        self.shield.set_state(state if state in widgets.SHIELD_STYLE else "unknown")
        self.app.set_text(self.headline, headline)
        self.app.set_text(self.detail, detail)

    def _events(self):
        app = self.app
        rows = recent_event_rows(app.security.data, self._scan_info(), uicore.recent_events(2), 3 if self.minimal else 4)
        sig = tuple(rows)
        if sig == self._events_sig:
            return
        self._events_sig = sig
        self.clear(self.events_body)
        if not rows:
            self.events_body.append(app.label("No events recorded yet.", "ic-muted"))
        for epoch, text, kind in rows:
            line = self.app.Gtk.Box(orientation=self.app.Gtk.Orientation.HORIZONTAL, spacing=8)
            line.append(app.label("●", {"bad": "ic-bad", "warn": "ic-warn", "good": "ic-good",
                                        "info": "ic-info"}.get(kind, "ic-muted")))
            line.append(app.label(clock(epoch), "ic-evtime"))
            body = app.label(text, "", wrap=True)
            body.set_hexpand(True)
            line.append(body)
            self.events_body.append(line)

    def _scan_info(self):
        snap = self.app.scan_job.snapshot()
        snap["finished"] = getattr(self.app.scan_job, "finished", 0.0)
        return snap

    def update(self, sample):
        app = self.app
        n = sample.get("telemetry_samples") if isinstance(sample, dict) else None
        state = self._security_summary()
        findings = []
        try:
            import ironclad_health
            findings = ironclad_health.evaluate(sample, app.health.data)
        except Exception as exc:                       # the summary must never break the page
            LOG.warning("health summary failed: %s", exc)
        kind, sentence = health_level(findings)
        app.set_subtitle(status_line(state or "none", kind))
        self._health(sample, kind, sentence, findings)
        self._events()
        if n is not None and n == self._last_n:
            return                                       # same sample as last time: nothing new to draw
        self._last_n = n
        s = summarize_sample(sample)
        v = self.values
        app.set_text(v["cpu"], "n/a" if s["cpu_value"] is None else f"{s['cpu_value']:.0f}%")
        big, unit = memory_text(sample, s["mem_value"])
        app.set_text(v["memory"], big)
        app.set_text(v["memory:unit"], unit)
        app.set_text(v["gpu"], "n/a" if s["gpu_value"] is None else f"{s['gpu_value']:.0f}%")
        app.set_text(v["temp"], "n/a" if s["temp_value"] is None else f"{s['temp_value']:.0f}°C")
        for g in self.sparks + self.graphs:
            g.redraw()
        for card in getattr(self, "_graph_cards", []):
            note, g, empty = card._ic_note
            app.set_text(note, "" if any(len(h) for h in g.values) else empty)

    def _health(self, sample, kind, sentence, findings):
        app = self.app
        if self.minimal:
            for label, text, level in hardware_rows(sample):
                dot, name, value = self.health_rows[label if label in self.health_rows else "CPU temperature"]
                app.set_text(name, label)
                app.set_text(value, text)
                for css in ("ic-good", "ic-warn", "ic-bad", "ic-muted"):
                    dot.remove_css_class(css)
                dot.add_css_class({"good": "ic-good", "warn": "ic-warn", "bad": "ic-bad"}.get(level, "ic-muted"))
            return
        self.set_chip(self.health_chip, {"good": "HEALTHY", "warn": "WARNING", "bad": "PROBLEM"}.get(kind, "UNKNOWN"), kind)
        app.set_text(self.health_text, sentence)
        notes = [f["detail"] for f in findings if f.get("status") in ("warn", "bad")][:2]
        app.set_text(self.health_note, "\n".join(notes))
        self.health_note.set_visible(bool(notes))

    def on_hide(self):
        return None

    def destroy(self):
        self._dead = True
        self.graphs, self.sparks, self.values, self.widget = [], [], {}, None
        self._graph_cards = []


class ResourceMonitorPage(Page):
    id, title, group = "resources", "Resource Monitor", "SYSTEM"
    icon = "utilities-system-monitor-symbolic"
    subtitle = "Per-interface network rates, disks, sensors and GPU detail."
    GRAPHS = (("GPU load", ("gpu",), "%", 1, "This computer reports no GPU load metrics."),
              ("Peak temperature", ("temp",), "°C", 1, "No temperature sensor is exposed."),
              ("Disk activity (read, write)", ("dread", "dwrite"), "KB/s", 2, "Disk counters are not readable."))

    def build(self):
        Gtk, app = self.app.Gtk, self.app
        root = self.page_box()
        self.header(root)
        self.blocks: Dict[str, Any] = {}
        for key, title in (("interfaces", "Network interfaces"), ("gpu", "Graphics processors"),
                           ("disks", "Disks"), ("temps", "Temperature sensors")):
            card = self.card(title)
            label = app.label("Waiting for telemetry…", "ic-mono" if key != "gpu" else "ic-muted",
                              wrap=True, selectable=True)
            card.append(label)
            root.append(card)
            self.blocks[key] = label
        self.graphs: List[Any] = []
        self.captions: List[Any] = []
        self.graph_slot = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        if self.minimal:
            self.toggle = Gtk.CheckButton(label="Show graphs (uses extra CPU)")
            self.toggle.set_active(bool(app.prefs["minimal_graphs"]))
            self.toggle.connect("toggled", lambda b: (app.set_pref("minimal_graphs", b.get_active()), self._sync()))
            root.append(self.toggle)
        root.append(self.graph_slot)
        self._sync()
        self.widget = root
        return root

    def _sync(self):
        want = bool(self.app.policy.graphs_default or self.app.prefs["minimal_graphs"])
        if want and not self.graphs:
            self._cards = []
            for title, keys, suffix, n, empty in self.GRAPHS:
                g = self.graph(title, keys, suffix, n)
                card = self.card(title)
                card.append(self.graph_widget(g))
                cap = self.app.label("", "ic-caption", wrap=True)
                card.append(cap)
                self.graph_slot.append(card)
                self.graphs.append(g)
                self.captions.append((cap, g, empty))
                self._cards.append(card)
        elif not want and self.graphs:
            for card in self._cards:
                self.graph_slot.remove(card)
            self.graphs, self.captions, self._cards = [], [], []

    def update(self, sample):
        app = self.app
        s = summarize_sample(sample)
        app.set_text(self.blocks["interfaces"], s["interfaces"])
        app.set_text(self.blocks["gpu"], s["gpu"])
        app.set_text(self.blocks["disks"], live_disks(sample))
        temps = sample.get("temps") if isinstance(sample, dict) else None
        lines = []
        if isinstance(temps, list):
            for t in temps:
                if isinstance(t, (list, tuple)) and len(t) == 2 and isinstance(t[0], str):
                    val = base._finite_number(t[1])
                    if val is not None and val <= 200:
                        lines.append(f"{t[0][:40]:<40} {val:5.1f} °C")
        app.set_text(self.blocks["temps"], "\n".join(lines[:16]) or "No temperature sensors exposed by this computer")
        for cap, g, empty in self.captions:
            app.set_text(cap, "" if any(len(h) for h in g.values) else empty)   # honest: no data is said, not drawn as 0
        for g in self.graphs:
            g.redraw()

    def destroy(self):
        self.graphs, self.captions, self.blocks, self.widget = [], [], {}, None


# =========================================================================== #
# Hardware
# =========================================================================== #
class ScanPage(Page):
    """A page that shows read-only sections produced by a background scan.

    Subclasses provide ``sections(data)`` (display sections) and optionally
    ``live_title`` / ``live_text(sample)`` for a card that refreshes every tick.

    v12.15 behaviour
      * The page frame is on screen immediately; a skeleton stands in for the
        results until the worker answers.
      * One worker at a time (InventoryCache). Every request carries a generation
        number; a result for an older request is ignored (obsolete requests cancelled).
      * Watchdog: if the probe has not answered after SCAN_TIMEOUT_S the page says
        UNKNOWN (never "absent"), re-enables the button and keeps listening: a
        late answer still replaces the notice. A hung probe cannot freeze the page.
      * If the page is released meanwhile, the result and the watchdog are dropped.
    """
    live_title: Optional[str] = None
    scan_title = "Re-scan"
    SCAN_TIMEOUT_S = 20

    def make_cache(self):
        return self.app.inventory              # shared: one hardware probe for all hardware pages

    def sections(self, data):
        raise NotImplementedError

    def live_text(self, sample) -> str:
        return ""

    def build(self):
        Gtk, app = self.app.Gtk, self.app
        self._cache = self.make_cache()
        self._gen = 0
        self._watchdog = None
        self._dead = False
        root = self.page_box()
        self.header(root)
        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.button = Gtk.Button(label=self.scan_title)
        self.button.connect("clicked", lambda *_: self._scan())
        self.status = app.label("", "ic-muted")
        bar.append(self.button)
        bar.append(self.status)
        root.append(bar)
        self.live = None
        if self.live_title:
            card = self.card(self.live_title)
            self.live = app.label("Waiting for telemetry…", "ic-mono", wrap=True, selectable=True)
            card.append(self.live)
            root.append(card)
        self.body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4 if self.minimal else 12)
        root.append(self.body)
        self.note = app.label(capmap.control_summary(self.id), "ic-caption", wrap=True)
        root.append(self.note)
        self.widget = root
        if self._cache.data is not None:        # reuse the cache: no repeated probing
            self._render(self._cache.data, self._cache.error)
        else:
            self._scan()
        return root

    # ---- scanning ---------------------------------------------------------
    def _scan(self):
        self._gen += 1
        gen = self._gen
        self.button.set_sensitive(False)
        self.app.set_text(self.status, "Scanning…")
        if self._cache.data is None:            # nothing to show yet: skeleton, not a blank page
            self.clear(self.body)
            self.body.append(self.app.skeleton(4))
        started = self._cache.refresh(lambda data, err: self.app.GLib.idle_add(self._deliver, gen, data, err))
        if not started:
            self.app.set_text(self.status, "A scan is already running…")
        self._arm_watchdog(gen)

    def _arm_watchdog(self, gen):
        self._disarm_watchdog()
        self._watchdog = self.app.GLib.timeout_add_seconds(self.SCAN_TIMEOUT_S, self._on_timeout, gen)

    def _disarm_watchdog(self):
        if self._watchdog is not None:
            try:
                self.app.GLib.source_remove(self._watchdog)
            except Exception:
                pass
            self._watchdog = None

    def _on_timeout(self, gen):
        self._watchdog = None                   # this source is finished; do not remove it again
        if self._dead or self.widget is None or gen != self._gen:
            return False
        LOG.warning("probe on page %s gave no answer within %s s", self.id, self.SCAN_TIMEOUT_S)
        self.button.set_sensitive(True)
        self.app.set_text(self.status, f"No answer after {self.SCAN_TIMEOUT_S} s. Result unknown.")
        if self._cache.data is None:
            self.clear(self.body)
            self.body.append(self.app.label(
                f"UNKNOWN: the hardware probe did not answer within {self.SCAN_TIMEOUT_S} s (a slow or unhealthy "
                "device or driver). This does not mean the hardware is absent. It may still finish, in which "
                "case this page updates; or press the button to try again.", "ic-warn", wrap=True))
        return False

    def _deliver(self, gen, data, err):
        if self._dead or self.widget is None or gen != self._gen:   # page released, or a newer request exists
            return False
        self._disarm_watchdog()
        self._render(data, err)
        return False

    def _render(self, data, err):
        app = self.app
        self.button.set_sensitive(True)
        self.clear(self.body)
        if data is None:
            app.set_text(self.status, "Scan failed. Details are in Diagnostics & Logs.")
            self.body.append(app.label(f"Scan error: {err}", "ic-bad", wrap=True))
            return
        app.set_text(self.status, "Scan complete" + (f" (last re-scan failed: {err})" if err else ""))
        secs = self.sections(data)
        if not secs:
            self.body.append(app.label("Nothing to show for this computer.", "ic-muted"))
        Gtk = app.Gtk
        for sec in secs:
            holder = self.card() if not self.minimal else Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            if self.minimal:
                holder.add_css_class("ic-row")
            head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            head.append(app.label(sec["title"], "ic-section"))
            text, kind = chip_for(sec)
            head.append(self.chip(text, kind))
            holder.append(head)
            if sec["rows"]:
                grid, _ = self.kv_grid(sec["rows"])
                holder.append(grid)
            if sec["note"]:
                holder.append(app.label(sec["note"], "ic-muted", wrap=True))
            self.body.append(holder)

    def update(self, sample):
        if self.live is not None:
            self.app.set_text(self.live, self.live_text(sample))

    def destroy(self):
        self._dead = True
        self._disarm_watchdog()
        self.live = None
        self.widget = None


SEV_CHIP = {"critical": ("CRITICAL", "bad"), "warning": ("WARNING", "warn"), "info": ("INFO", "info"),
            "resolved": ("RESOLVED", "none")}
FINDING_CHIP = {"high": ("HIGH", "bad"), "medium": ("MEDIUM", "warn"), "low": ("LOW", "info")}
ACTION_LABEL = {"quarantine": "Quarantine", "restore": "Restore", "dismiss": "Dismiss"}
NOT_IN_GTK = ("Not part of this interface (available in the legacy interface, `ironclad` without --gtk): "
              "clipboard protection, USB trust and blocking, application permissions, startup and service "
              "monitoring, screen-sharing status.")


class SecurityPage(Page):
    """Security Centre: the real state of the IRONCLAD security engine, nothing else.

    Data comes from ironclad_secview (status.json written by the background watcher, alerts.json, the
    quarantine index) and from the manual-scan job owned by the application. The watcher is a separate
    process and keeps running whatever this window does. The shield picture is static.
    """
    id, title, group = "security", "Security Centre", "SECURITY"
    icon = "security-high-symbolic"
    wants_security = True
    subtitle = "Real-time monitoring, scans, alerts and quarantine from the IRONCLAD security engine."
    MAX_EVENTS = 30

    # ---- construction -----------------------------------------------------
    def build(self):
        Gtk, app = self.app.Gtk, self.app
        self._dead = False
        self._cache = app.security
        self._sig = {"events": None, "quarantine": None, "scan": None}
        self._facts: Dict[str, Any] = {}
        root = self.page_box()
        self.header(root)

        # hero: static shield + headline + evidence
        self.hero = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=22)
        self.hero.add_css_class("ic-hero")
        self.hero_kind = "none"
        self.hero.add_css_class("ic-hero-none")
        self.shield = widgets.ShieldArt(Gtk, app.is_dark, *((96, 116) if self.minimal else (132, 158)))
        if self.shield.available:
            self.hero.append(self.shield.area)
        text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        text.set_hexpand(True)
        text.set_valign(Gtk.Align.CENTER)
        self.headline = app.label("Reading security state…", "ic-hero-headline", wrap=True)
        self.detail = app.label("", "ic-muted", wrap=True)
        self.reasons = app.label("", "", wrap=True)
        text.append(self.headline)
        text.append(self.detail)
        text.append(self.reasons)
        self.chips = Gtk.FlowBox(selection_mode=Gtk.SelectionMode.NONE, homogeneous=False,
                                 min_children_per_line=1, max_children_per_line=6, column_spacing=6, row_spacing=6)
        self.chip_widgets = {k: self.chip("…", "none") for k in ("monitor", "clamav", "hashes", "alerts", "quarantine")}
        for chip in self.chip_widgets.values():
            self.chips.append(chip)
        text.append(self.chips)
        self.hero.append(text)
        root.append(self.hero)

        # Threat Guard: ONE click and ONE authentication decide every pending item (hundreds are fine)
        self._bulk_busy = False
        self._undo = None
        self._selected = set()      # paths the user ticked; 'Authorize selected' acts on exactly these
        self.bulk_card = self.card("Threat Guard")
        brow = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        self.bulk_label = app.label("Nothing is waiting for your decision.", "ic-muted", wrap=True)
        self.bulk_label.set_hexpand(True)
        self.bulk_label.set_valign(Gtk.Align.CENTER)
        brow.append(self.bulk_label)
        self.btn_authorize_all = Gtk.Button(label="Authorize all")
        self.btn_authorize_all.add_css_class("ic-primary")
        self.btn_authorize_all.set_valign(Gtk.Align.CENTER)
        self.btn_authorize_all.set_tooltip_text("Trust every pending alert and scan finding at once. You authenticate "
                                                "once (fingerprint, system dialog or password). Nothing is deleted, "
                                                "and Undo is offered afterwards.")
        self.btn_authorize_all.connect("clicked", lambda *_: self._bulk_click("ignore"))
        self.btn_authorize_all.set_sensitive(False)
        self.btn_quarantine_all = Gtk.Button(label="Quarantine all")
        self.btn_quarantine_all.add_css_class("ic-danger")
        self.btn_quarantine_all.set_valign(Gtk.Align.CENTER)
        self.btn_quarantine_all.set_tooltip_text("Move every pending file into IRONCLAD's private quarantine instead. "
                                                 "Files can be restored later.")
        self.btn_quarantine_all.connect("clicked", lambda *_: self._bulk_click("quarantine"))
        self.btn_quarantine_all.set_sensitive(False)
        # v12.17: act on ONLY the ticked files, still with one click and one authentication
        self.btn_sel_all = Gtk.Button(label="Select all")
        self.btn_sel_all.set_valign(Gtk.Align.CENTER)
        self.btn_sel_all.connect("clicked", lambda *_: self._toggle_select_all())
        self.btn_auth_sel = Gtk.Button(label="Authorize selected")
        self.btn_auth_sel.add_css_class("ic-primary")
        self.btn_auth_sel.set_valign(Gtk.Align.CENTER)
        self.btn_auth_sel.connect("clicked", lambda *_: self._bulk_click("ignore", only=set(self._selected)))
        self.btn_auth_sel.set_sensitive(False)
        self.btn_quar_sel = Gtk.Button(label="Quarantine selected")
        self.btn_quar_sel.add_css_class("ic-danger")
        self.btn_quar_sel.set_valign(Gtk.Align.CENTER)
        self.btn_quar_sel.connect("clicked", lambda *_: self._bulk_click("quarantine", only=set(self._selected)))
        self.btn_quar_sel.set_sensitive(False)
        self.btn_undo = Gtk.Button(label="Undo")
        self.btn_undo.set_valign(Gtk.Align.CENTER)
        self.btn_undo.connect("clicked", lambda *_: self._undo_bulk())
        self.btn_undo.set_visible(False)
        for b_ in (self.btn_undo, self.btn_sel_all, self.btn_quar_sel, self.btn_auth_sel,
                   self.btn_quarantine_all, self.btn_authorize_all):
            brow.append(b_)
        self.bulk_card.append(brow)
        root.append(self.bulk_card)

        # actions + progress
        bar = self.card("Manual scan")
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.btn_quick = Gtk.Button(label="Quick scan")
        self.btn_quick.set_tooltip_text("Downloads, Desktop, ~/.local/bin, temp folders and startup points. Runs at the lowest priority.")
        self.btn_quick.connect("clicked", lambda *_: self._start_scan("quick"))
        self.btn_home = Gtk.Button(label="Scan home folder")
        self.btn_home.set_tooltip_text("Your whole home folder. Can take a long time on a slow disk; it can be stopped.")
        self.btn_home.connect("clicked", lambda *_: self._start_scan("user"))
        self.btn_stop = Gtk.Button(label="Stop")
        self.btn_stop.connect("clicked", lambda *_: app.scan_job.stop())
        self.btn_refresh = Gtk.Button(label="Refresh status")
        self.btn_refresh.connect("clicked", lambda *_: self._refresh())
        for b in (self.btn_quick, self.btn_home, self.btn_stop, self.btn_refresh):
            row.append(b)
        bar.append(row)
        self.scan_status = app.label("No manual scan has been run in this session.", "ic-muted", wrap=True)
        bar.append(self.scan_status)
        self.progress = Gtk.ProgressBar()
        self.progress.set_visible(False)
        bar.append(self.progress)
        self.scan_body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        bar.append(self.scan_body)
        root.append(bar)

        # events
        ev = self.card("Security events")
        self.events_body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.events_body.append(app.skeleton(3))
        ev.append(self.events_body)
        root.append(ev)

        # quarantine
        q = self.card("Quarantine")
        self.quarantine_body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        q.append(self.quarantine_body)
        root.append(q)

        # engine facts + coverage
        eng = self.card("Security engine")
        grid, self._facts = self.kv_grid([(k, "…") for k in ("Real-time monitor", "Engine layers", "Known-bad hashes",
                                                              "Hash database updated", "ClamAV", "Folders watched", "Files checked",
                                                              "Clipboard guard", "Scheduled full scan", "Last full scan")])
        eng.append(grid)
        self.coverage = app.label("", "ic-warn", wrap=True)
        eng.append(self.coverage)
        root.append(eng)
        root.append(app.label(capmap.control_summary("security") + "  " + NOT_IN_GTK, "ic-caption", wrap=True))
        self.widget = root
        self._refresh()
        self._render()
        return root

    # ---- data ---------------------------------------------------------------
    def _refresh(self):
        if not self._cache.busy:
            self._cache.refresh(lambda *_: self.app.GLib.idle_add(self._on_data))

    def _on_data(self):
        if not self._dead and self.widget is not None:
            self._render()
        return False

    def update(self, sample):
        self._render()

    # ---- rendering ------------------------------------------------------------
    def _render(self):
        app = self.app
        data = self._cache.data
        scan = app.scan_job.snapshot()
        if data is None:
            err = self._cache.error
            self._hero("unknown", "Security state unavailable" if err else "Reading security state…",
                       f"Could not read the security state: {err}" if err else "", [], None)
            self._render_scan(scan)
            return
        a = secview.assess(data, scan)
        self._hero(a["state"], a["headline"], a["detail"], a["reasons"], data)
        self._chips(data, a)
        self._render_events(data)
        self._render_quarantine(data)
        self._render_scan(scan)
        self._render_bulk(data, scan)
        for label, value in secview.status_facts(data):
            if label in self._facts:
                app.set_text(self._facts[label], value)
        app.set_text(self.coverage, "\n".join("• " + c for c in a["coverage"]))
        self.coverage.set_visible(bool(a["coverage"]))

    def _hero(self, state, headline, detail, reasons, data):
        app = self.app
        kind = STATE_KIND[state]
        if kind != self.hero_kind:
            self.hero.remove_css_class(f"ic-hero-{self.hero_kind}")
            self.hero.add_css_class(f"ic-hero-{kind}")
            self.hero_kind = kind
        self.shield.set_state(state)
        app.set_text(self.headline, f"{widgets.SHIELD_LABEL[state]} · {headline}" if state != "protected" else headline)
        app.set_text(self.detail, detail)
        app.set_text(self.reasons, "\n".join("• " + r for r in reasons[:5]))
        self.reasons.set_visible(bool(reasons))
        try:
            self.hero.update_property([app.Gtk.AccessibleProperty.LABEL],
                                      [f"Security status: {widgets.SHIELD_LABEL[state]}. {headline}"])
        except Exception:
            pass

    def _chips(self, data, a):
        st = data.get("status") or {}
        watcher = data.get("watcher")
        self.set_chip(self.chip_widgets["monitor"], {"running": "MONITOR RUNNING", "stopped": "MONITOR OFF",
                      "unknown": "MONITOR UNKNOWN"}.get(watcher, "MONITOR UNKNOWN"),
                      "good" if watcher == "running" else "bad" if watcher == "stopped" else "warn")
        self.set_chip(self.chip_widgets["clamav"], "CLAMAV ON" if st.get("clamd") else "CLAMAV OFF" if st else "CLAMAV UNKNOWN",
                      "good" if st.get("clamd") else "none" if st else "warn")
        sigs = st.get("signatures")
        self.set_chip(self.chip_widgets["hashes"], f"{sigs:,} HASHES" if isinstance(sigs, int) else "HASHES UNKNOWN",
                      "good" if sigs else "warn")
        self.set_chip(self.chip_widgets["alerts"], f"{a['open_alerts']} OPEN ALERT(S)",
                      "bad" if a["critical"] else "warn" if a["open_alerts"] else "good")
        self.set_chip(self.chip_widgets["quarantine"], f"{a['quarantined']} QUARANTINED", "info" if a["quarantined"] else "none")

    # ---- events -------------------------------------------------------------------
    def _render_events(self, data):
        events = data.get("events", [])[:self.MAX_EVENTS]
        sig = tuple((e["id"], e["resolved"], e["action_taken"], e["qid"]) for e in events)
        if sig == self._sig["events"]:
            return                                          # unchanged: do not rebuild widgets
        self._sig["events"] = sig
        self.clear(self.events_body)
        if data.get("alerts_error"):
            self.events_body.append(self.app.label(f"Alert history could not be read: {data['alerts_error']}", "ic-warn", wrap=True))
        elif not events:
            self.events_body.append(self.app.label(
                "No security events have been recorded." if data.get("watcher") == "running" else
                "No security events are recorded. Note: real-time monitoring is not confirmed to be running, "
                "so this is not evidence that nothing happened.", "ic-muted", wrap=True))
        for e in events:
            self.events_body.append(self._event_row(e))
        total = len(data.get("events", []))
        if total > len(events):
            self.events_body.append(self.app.label(
                f"Showing the newest {len(events)} of {total}. Authorize all applies to every pending item, not only these.",
                "ic-caption", wrap=True))

    def _event_row(self, e):
        Gtk, app = self.app.Gtk, self.app
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        box.add_css_class("ic-event")
        box.add_css_class(f"ic-sev-{e['severity']}")
        head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        text, kind = SEV_CHIP[e["severity"]]
        head.append(self._select_box(e.get("subject", "")))
        head.append(self.chip(text, kind))
        title = app.label(e["rule"], "ic-section")
        title.set_hexpand(True)
        head.append(title)
        head.append(app.label(secview.time_ago(e["time"]), "ic-caption"))
        box.append(head)
        if e["description"]:
            box.append(app.label(e["description"], "", wrap=True))
        box.append(app.label(e["subject"], "ic-mono", wrap=True, selectable=True))
        box.append(app.label(f"Source: {e['source']} · Action taken: {e['action_taken']}", "ic-caption"))
        if e["actions"]:
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            for action in e["actions"]:
                b = Gtk.Button(label=ACTION_LABEL[action])
                b.connect("clicked", lambda _b, act=action, ev=e: self._alert_action(ev, act))
                row.append(b)
            box.append(row)
        expander = Gtk.Expander(label="Details")
        grid, _ = self.kv_grid([("Event id", e["id"] or "unknown"),
                                ("Recorded", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["time"])) if e["time"] else "unknown"),
                                ("Backend severity", e["original_severity"]), ("Confidence", e["confidence"] or "unknown"),
                                ("Quarantine id", e["qid"] or "none")])
        expander.set_child(grid)
        box.append(expander)
        return box

    # ---- quarantine ------------------------------------------------------------------
    def _render_quarantine(self, data):
        q = data.get("quarantine", {})
        items = q.get("items", [])[:50]
        sig = (tuple(i["qid"] for i in items), q.get("error"))
        if sig == self._sig["quarantine"]:
            return
        self._sig["quarantine"] = sig
        Gtk, app = self.app.Gtk, self.app
        self.clear(self.quarantine_body)
        if q.get("error"):
            self.quarantine_body.append(app.label(f"Quarantine index could not be read: {q['error']}", "ic-warn", wrap=True))
        elif not items:
            self.quarantine_body.append(app.label("Nothing is in quarantine.", "ic-muted"))
        for item in items:
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
            box.add_css_class("ic-event")
            box.add_css_class("ic-sev-info")
            box.append(app.label(item["original"], "ic-mono", wrap=True, selectable=True))
            box.append(app.label(f"{item['reason']}  ·  {secview.time_ago(item['time'])}", "ic-caption", wrap=True))
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            restore = Gtk.Button(label="Restore")
            restore.connect("clicked", lambda _b, it=item: self._quarantine_action(it, "restore"))
            delete = Gtk.Button(label="Delete permanently")
            delete.add_css_class("ic-danger")
            delete.connect("clicked", lambda _b, it=item: self._quarantine_action(it, "delete"))
            row.append(restore)
            row.append(delete)
            box.append(row)
            self.quarantine_body.append(box)

    # ---- manual scan -------------------------------------------------------------------
    def _start_scan(self, mode):
        try:
            started = self.app.scan_job.start(mode)
        except Exception as exc:
            LOG.exception("scan could not start")
            self.app.toast(f"Scan could not start: {type(exc).__name__}: {exc}")
            return
        if not started:
            self.app.toast("A scan is already running.")
        self._sig["scan"] = None
        self._render()

    def _render_scan(self, scan):
        app, Gtk = self.app, self.app.Gtk
        running = scan["state"] == "running"
        self.btn_quick.set_sensitive(not running)
        self.btn_home.set_sensitive(not running)
        self.btn_stop.set_sensitive(running)
        self.progress.set_visible(running and app.animations_on())      # pulsing bar only when motion is allowed
        if running:
            if app.animations_on():
                self.progress.pulse()                                    # one step per tick: no frame-clock loop
            app.set_text(self.scan_status, f"Scanning ({'quick' if scan['mode'] == 'quick' else 'home folder'}): "
                         f"{scan['files']:,} files checked · {scan['current'] or 'starting…'}")
        elif scan["state"] == "idle":
            app.set_text(self.scan_status, "No manual scan has been run in this session.")
        else:
            verb = {"done": "Finished", "stopped": "Stopped", "failed": "Failed"}[scan["state"]]
            extra = f" · {scan['error']}" if scan["error"] else ""
            app.set_text(self.scan_status, f"{verb}: {scan['files']:,} files checked in {scan['elapsed']:.0f} s, "
                                           f"{len(scan['findings'])} finding(s){extra}")
        sig = (scan["state"], tuple(id(f) for f in scan["findings"]))
        if sig == self._sig["scan"]:
            return
        self._sig["scan"] = sig
        self.clear(self.scan_body)
        if running:
            return
        if len(scan["findings"]) > 50:
            self.scan_body.append(app.label(
                f"Showing the first 50 of {len(scan['findings']):,} findings. Authorize all applies to every one.",
                "ic-caption", wrap=True))
        for f in scan["findings"][:50]:
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
            box.add_css_class("ic-event")
            text, kind = FINDING_CHIP.get(f.get("severity"), ("INFO", "info"))
            box.add_css_class("ic-sev-" + {"high": "critical", "medium": "warning"}.get(f.get("severity"), "info"))
            head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            head.append(self._select_box(str(f.get("path", ""))))
            head.append(self.chip(text, kind))
            head.append(app.label(str(f.get("rule", "?")), "ic-section"))
            box.append(head)
            box.append(app.label(str(f.get("path", "?")), "ic-mono", wrap=True, selectable=True))
            box.append(app.label(str(f.get("why", "")), "", wrap=True))
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            qb = Gtk.Button(label="Quarantine")
            qb.connect("clicked", lambda _b, fd=f: self._finding_action(fd, "quarantine"))
            ib = Gtk.Button(label="Ignore from now on")
            ib.connect("clicked", lambda _b, fd=f: self._finding_action(fd, "ignore"))
            row.append(qb)
            row.append(ib)
            box.append(row)
            self.scan_body.append(box)

    # ---- selection (v12.17) ----------------------------------------------------------------
    def _select_box(self, path):
        """A tick box bound to one path. Ticking only edits a set: no re-render, so it stays instant."""
        cb = self.app.Gtk.CheckButton()
        cb.set_active(path in self._selected)
        cb.set_tooltip_text("Tick several files, then use 'Authorize selected' once.")

        def toggled(button, p=path):
            (self._selected.add if button.get_active() else self._selected.discard)(p)
            self._render_selection()
        cb.connect("toggled", toggled)
        return cb

    def _toggle_select_all(self):
        """Select every pending path, or clear the selection when everything is already selected."""
        _q, i = self._bulk_sets()
        everything = {t["path"] for t in i}
        self._selected = set() if everything and everything <= self._selected else everything
        self._sig = {"events": None, "quarantine": None, "scan": None}   # rebuild rows so ticks update
        self._render()

    def _render_selection(self):
        """Refresh the labels/sensitivity of the three selection buttons."""
        n = len(self._selected)
        busy = self._bulk_busy
        self.app.set_text(self.btn_auth_sel, f"Authorize selected ({n:,})" if n else "Authorize selected")
        self.app.set_text(self.btn_quar_sel, f"Quarantine selected ({n:,})" if n else "Quarantine selected")
        self.btn_auth_sel.set_sensitive(bool(n) and not busy)
        self.btn_quar_sel.set_sensitive(bool(n) and not busy)

    # ---- Authorize all ---------------------------------------------------------------------
    def _bulk_sets(self, data=None, scan=None):
        data = data if data is not None else self._cache.data
        scan = scan if scan is not None else self.app.scan_job.snapshot()
        events = secview.build_events((data or {}).get("alerts", []), limit=secview.MAX_BULK)
        findings = scan.get("findings", []) if scan.get("state") != "running" else []
        return (secview.bulk_targets(events, findings, "quarantine"),
                secview.bulk_targets(events, findings, "ignore"))

    def _render_bulk(self, data, scan):
        q, i = self._bulk_sets(data, scan)
        counts = secview.bulk_counts(i)                      # 'ignore' covers every open alert and finding
        n = counts["total"]
        if self._bulk_busy:
            text, enabled = "Working… this can take a moment for many files.", False
        elif n == 0:
            text, enabled = ("Nothing is waiting for your decision." if self._undo is None else
                             "Authorized. Use Undo if that was a mistake."), False
        else:
            text = (f"{n:,} item(s) are waiting: {counts['alerts']:,} alert(s) and {counts['findings']:,} scan finding(s). "
                    "One click and one authentication decide all of them.")
            enabled = True
        self.app.set_text(self.bulk_label, text)
        self.app.set_text(self.btn_authorize_all, f"Authorize all ({n:,})" if n and not self._bulk_busy else "Authorize all")
        self.app.set_text(self.btn_quarantine_all, f"Quarantine all ({len(q):,})" if q and not self._bulk_busy else "Quarantine all")
        self.btn_authorize_all.set_sensitive(enabled)
        self.btn_quarantine_all.set_sensitive(enabled and bool(q))
        self.btn_undo.set_visible(self._undo is not None and not self._bulk_busy)
        self._render_selection()

    def _bulk_click(self, action, only=None):
        """The authentication prompt IS the confirmation: exactly one prompt per click, however many files."""
        if self._bulk_busy:
            return
        q, i = self._bulk_sets()
        targets = q if action == "quarantine" else i
        if only is not None:                                  # "selected" buttons: keep just the ticked paths
            targets = [t for t in targets if t["path"] in only]
        if not targets:
            self.app.toast("Nothing is waiting for your decision." if only is None else "Tick at least one file first.")
            return
        verb = "quarantine" if action == "quarantine" else "authorize"
        scope = "all" if only is None else "the selected"
        self._run_bulk(action, f"{verb} {scope} {len(targets):,} pending items", only)

    def _run_bulk(self, action, label, only=None):
        app = self.app

        def go():
            q, i = self._bulk_sets()                         # re-read: the list may have changed while authenticating
            targets = q if action == "quarantine" else i
            if only is not None:
                targets = [t for t in targets if t["path"] in only]
            if not targets:
                app.toast("Nothing is waiting for your decision.")
                return
            self._bulk_busy = True
            self._render()

            def work():
                import ironclad_engine as engine
                import ironclad_guard as guard
                import ironclad_waybar as waybar

                def ignore_many(paths):
                    known = guard.load_ignore()
                    known.update(paths)
                    guard._save_json(guard.IGNORE_FILE, sorted(known))
                result = secview.bulk_apply(targets, action, guard.quarantine_file, ignore_many,
                                            stop=lambda: self._dead)
                if result["alert_changes"]:                  # one read + one write for every alert touched
                    alerts = engine.load_alerts()
                    for a in alerts:
                        change = result["alert_changes"].get(a.get("id"))
                        if change:
                            a.update(change)
                    guard._save_json(engine.ALERTS_FILE, alerts)
                try:
                    waybar.poke_waybar()
                except Exception:
                    LOG.warning("waybar could not be notified", exc_info=True)
                return result

            def done(result, error):
                self._bulk_busy = False
                if error or not isinstance(result, dict):
                    app.toast(f"Authorize all could not complete: {error}", 12.0)
                else:
                    app.scan_job.remove_findings(result["done_paths"])
                    self._selected -= set(result["done_paths"])
                    app.toast(secview.bulk_summary(result), 12.0)
                    if action == "ignore" and result["done"]:
                        self._undo = {"paths": list(result["done_paths"]), "ids": list(result["alert_changes"])}
                    else:
                        self._undo = None
                self._sig = {"events": None, "quarantine": None, "scan": None}
                if not self._dead and self.widget is not None:
                    self._render()
                self._cache.refresh(lambda *_: app.GLib.idle_add(self._on_data))
            app.run_bg(work, done)
        app.require_auth(label, go)

    def _undo_bulk(self):
        """Take the last 'Authorize all' back. This only makes IRONCLAD stricter, so it needs no authentication."""
        undo, app = self._undo, self.app
        if not undo or self._bulk_busy:
            return
        self._bulk_busy = True
        self._render()

        def work():
            import ironclad_engine as engine
            import ironclad_guard as guard
            known = guard.load_ignore()
            known.difference_update(undo["paths"])
            guard._save_json(guard.IGNORE_FILE, sorted(known))
            ids = set(undo["ids"])
            alerts = engine.load_alerts()
            for a in alerts:
                if a.get("id") in ids and a.get("status") == "dismissed":
                    a["status"] = "new"
            guard._save_json(engine.ALERTS_FILE, alerts)
            return len(ids)

        def done(count, error):
            self._bulk_busy = False
            if error:
                app.toast(f"Undo could not complete: {error}", 12.0)
            else:
                self._undo = None
                app.toast(f"Authorization undone: {count:,} alert(s) are open again. "
                          "Run a scan to list scan findings again.", 12.0)
            self._sig = {"events": None, "quarantine": None, "scan": None}
            if not self._dead and self.widget is not None:
                self._render()
            self._cache.refresh(lambda *_: app.GLib.idle_add(self._on_data))
        app.run_bg(work, done)

    # ---- actions (each: confirm -> authenticate -> worker thread -> refresh) ---------------
    def _after(self, ok_text):
        def done(result, error):
            if error:
                self.app.toast(f"Could not complete the action: {error}")
            else:
                self.app.toast(ok_text if not isinstance(result, str) or not result else f"{ok_text} {result}")
            self._cache.refresh(lambda *_: self.app.GLib.idle_add(self._on_data))
        return done

    def _alert_action(self, e, action):
        app = self.app
        name = os.path.basename(e["subject"]) or e["subject"]

        def go():
            def work():
                import ironclad_engine as engine
                import ironclad_guard as guard
                import ironclad_waybar as waybar
                note = ""
                if action == "quarantine":
                    qid = guard.quarantine_file(e["subject"], f"{e['rule']}: {e['description']}")
                    engine.update_alert(e["id"], action="quarantined", qid=qid)
                elif action == "restore":
                    note = "Restored to " + guard.restore_quarantined(e["qid"])
                    engine.update_alert(e["id"], status="dismissed")
                else:
                    engine.update_alert(e["id"], status="dismissed")
                try:
                    waybar.poke_waybar()
                except Exception:
                    LOG.warning("waybar could not be notified", exc_info=True)
                return note
            app.run_bg(work, self._after(f"{ACTION_LABEL[action]} done: {name}."))
        if action == "dismiss":
            app.require_auth("dismiss this alert", go)
        else:
            body = ({"quarantine": f"{e['subject']} will be moved to IRONCLAD's private quarantine. You can restore it later.",
                     "restore": f"{e['subject']} was flagged as {e['rule']}. Restoring puts it back where it was."}[action])
            app.confirm(f"{ACTION_LABEL[action]} this file?", body, ACTION_LABEL[action],
                        lambda: app.require_auth(f"{action} {name}", go), destructive=(action == "restore"))

    def _finding_action(self, f, action):
        app = self.app
        name = os.path.basename(str(f.get("path", ""))) or str(f.get("path", ""))

        def go():
            def work():
                import ironclad_guard as guard
                if action == "quarantine":
                    guard.quarantine_file(f["path"], f"{f['rule']}: {f['why']}")
                else:
                    guard.add_ignore(f["path"])
                return ""

            def done(result, error):
                if error:
                    app.toast(f"Could not complete the action: {error}")
                else:
                    app.scan_job.remove_finding(f)
                    app.toast(("Quarantined " if action == "quarantine" else "Ignoring from now on: ") + name)
                    self._sig["scan"] = None
                    self._cache.refresh(lambda *_: app.GLib.idle_add(self._on_data))
            app.run_bg(work, done)
        body = (f"{f['path']} will be moved to IRONCLAD's private quarantine. You can restore it later." if action == "quarantine"
                else f"IRONCLAD will stop reporting {f['path']} in future scans.")
        app.confirm("Quarantine this file?" if action == "quarantine" else "Ignore this finding?", body,
                    "Quarantine" if action == "quarantine" else "Ignore",
                    lambda: app.require_auth(f"{action} {name}", go))

    def _quarantine_action(self, item, action):
        app = self.app

        def go():
            def work():
                import ironclad_guard as guard
                if action == "restore":
                    return "Restored to " + guard.restore_quarantined(item["qid"])
                guard.delete_quarantined(item["qid"])
                return ""
            app.run_bg(work, self._after("Restore done." if action == "restore" else "Deleted from quarantine."))
        if action == "delete":
            app.confirm("Delete permanently?", f"{item['original']} will be deleted from quarantine. This cannot be undone.",
                        "Delete", lambda: app.require_auth("delete a quarantined file", go), destructive=True)
        else:
            app.confirm("Restore this file?", f"{item['original']} was quarantined: {item['reason'] or 'no reason recorded'}. "
                        "Restoring puts it back where it was.", "Restore",
                        lambda: app.require_auth("restore a quarantined file", go), destructive=True)

    def on_hide(self):
        pass

    def destroy(self):
        self._dead = True
        self.widget = None


class InventoryPage(ScanPage):
    """Shows chosen sections of the shared hardware inventory (all of them if titles is None)."""
    titles: Optional[Tuple[str, ...]] = None
    scan_title = "Re-scan hardware"

    def sections(self, data):
        every = describe_inventory(data)
        return every if self.titles is None else [s for s in every if s["title"] in self.titles]


class HardwareInventoryPage(InventoryPage):
    id, title, group = "hardware", "Hardware Inventory", "SYSTEM"
    icon = "computer-symbolic"
    subtitle = ("Read-only discovery from /proc and /sys. UNKNOWN means this computer does not expose "
                "enough to tell; it is never treated as ABSENT.")


class DisplayPage(InventoryPage):
    id, title, group = "display", "Display & Graphics", "SYSTEM"
    icon = "video-display-symbolic"
    subtitle = "Graphics devices and display connectors."
    titles = ("Graphics devices", "Displays")


import ironclad_gtk_hw as _hw           # v12.19: fan control lives in its own module (no import cycle)
CoolingPage = _hw.make_cooling_page(Page)


BatteryPage = _hw.make_battery_page(Page)       # v12.19: charge limit (ironclad_power)


BiometricsPage = _hw.make_biometrics_page(Page)    # v12.19: fingerprint + face for sudo/login
KeyboardPage = _hw.make_keyboard_page(Page)      # v12.19: backlight + per-key RGB (ironclad_gtk_hw / ironclad_kbd)


class FingerprintPage(Page):
    """Fingerprint reader: detection, naming, sensor lock and setup guidance (v12.18).

    Detection is ironclad_bio (USB ids against libfprint's own list, descriptor names,
    input table). The lock deauthorizes the sensor through ironclad_core's audited plan:
    the kernel drops the USB device, so login falls back to the password. Naming is a
    local preference (ironclad's own config); it is never written to the device.
    """
    id, title, group = "fingerprint", "Fingerprint Reader", "SECURITY"
    icon = "auth-fingerprint-symbolic"
    subtitle = ("Detection, naming and the sensor lock. IRONCLAD cannot read prints or force a match; "
                "enrolment is done by fprintd.")
    NICK_KEY = "fingerprint_names"

    def build(self):
        Gtk, app = self.app.Gtk, self.app
        self._dead = False
        root = self.page_box()
        self.header(root)
        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        rescan = Gtk.Button(label="Scan again")
        rescan.connect("clicked", lambda *_: self._scan())
        self.status = app.label("", "ic-muted")
        bar.append(rescan)
        bar.append(self.status)
        root.append(bar)

        self.lock_card = self.card("Sensor control")
        self.lock_body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.lock_card.append(self.lock_body)
        root.append(self.lock_card)

        self.body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6 if self.minimal else 12)
        root.append(self.body)
        self.widget = root
        self._scan()
        return root

    # ---- data -----------------------------------------------------------------------
    def _probe(self):
        import ironclad_bio
        return ironclad_bio.fingerprint_inventory()

    def _scan(self):
        if self._dead or self.widget is None:
            return
        self.app.set_text(self.status, "Scanning…")
        self.app.run_bg(self._probe, self._render)

    def _nicknames(self):
        names = self.app.prefs.get(self.NICK_KEY)
        return names if isinstance(names, dict) else {}

    def _set_nickname(self, bus_path, name):
        names = dict(self._nicknames())
        name = (name or "").strip()[:40]
        if name:
            names[bus_path] = name
        else:
            names.pop(bus_path, None)
        self.app.set_pref(self.NICK_KEY, names, apply=False)
        if getattr(self, "_data", None) is not None:
            self._render(self._data, None)

    def _render(self, data, error):
        if self._dead or self.widget is None:
            return
        app, Gtk = self.app, self.app.Gtk
        if error or not isinstance(data, dict):
            self.app.set_text(self.status, f"Fingerprint scan failed: {error}")
            return
        self._data = data
        self.app.set_text(self.status, f"Scan complete ({data.get('state', 'UNKNOWN')})")
        self.clear(self.body)
        for sec in devices_view.fingerprint_sections(data, self._nicknames()):
            holder = self.card() if not self.minimal else Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            head.append(app.label(sec["title"], "ic-section"))
            text, kind = chip_for(sec)
            head.append(self.chip(text, kind))
            holder.append(head)
            if sec["rows"]:
                grid, _ = self.kv_grid(sec["rows"])
                holder.append(grid)
            if sec["note"]:
                holder.append(app.label(sec["note"], "ic-muted", wrap=True))
            self.body.append(holder)
        self._render_control(data)

    def _render_control(self, data):
        """The lock switch, offered only when a USB sensor with a bus path exists."""
        app, Gtk = self.app, self.app.Gtk
        self.clear(self.lock_body)
        controls = devices_view.fingerprint_controls(data)
        if not controls["controllable"]:
            self.lock_body.append(app.label(controls["reason"] or "No controllable reader.", "ic-muted", wrap=True))
            return
        rows = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        for device in [d for d in (data.get("devices") or []) if isinstance(d, dict)]:
            line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            label = app.label(devices_view.nickname_for(device, self._nicknames()), "ic-section")
            label.set_hexpand(True)
            line.append(label)
            rename = Gtk.Button(label="Rename…")
            rename.set_tooltip_text("A local label for IRONCLAD; it is never written to the device.")
            rename.connect("clicked", lambda _b, d=device: self._rename(d))
            line.append(rename)
            rows.append(line)
        if controls["can_lock"]:
            b = Gtk.Button(label="Deauthorize the sensor")
            b.add_css_class("ic-danger")
            b.set_tooltip_text("Kernel-level: the computer stops seeing the reader. Login falls back to the password.")
            b.connect("clicked", lambda *_: self._set_lock(True))
            rows.append(b)
            rows.append(app.label("The sensor is currently authorized and usable for login.", "ic-muted", wrap=True))
        else:
            b = Gtk.Button(label="Authorize the sensor again")
            b.connect("clicked", lambda *_: self._set_lock(False))
            rows.append(b)
            rows.append(app.label("The sensor is deauthorized right now: fprintd and login cannot use it.",
                                  "ic-warn", wrap=True))
        self.lock_body.append(rows)

    def _set_lock(self, lock):
        import ironclad_core as core
        import ironclad_devices as view
        feature = core.fingerprint_feature()
        plan, preview = view.fingerprint_lock_plan(feature, lock)
        if not preview.get("ok"):
            self.app.toast(preview.get("reason", "Cannot change this."))
            return
        body = ("The fingerprint sensor is deauthorized in the kernel (authorized=0). Login and sudo fall back to "
                "your password until you switch it back on." if lock else
                "The sensor is authorized again and can be used by fprintd.")
        self.app.run_plan(plan, then=lambda _r=None: self._scan(), scope="apply",
                          confirm=("Deauthorize the sensor" if lock else "Authorize the sensor", body,
                                   "Deauthorize" if lock else "Authorize", lock),
                          reason=("deauthorize the fingerprint sensor" if lock else "authorize the fingerprint sensor"))

    # ---- naming (preference only, no privileges) ------------------------------------
    def _rename(self, device):
        self.app.dialog("Name this reader", "A local label for IRONCLAD. Leave it empty to use the device's own name.",
                        [("Cancel", None, None),
                         ("Save", "ic-primary", lambda text: self._set_nickname(device.get("bus_path"), text))],
                        entry="text", initial=devices_view.nickname_for(device, self._nicknames()))

    def destroy(self):
        self._dead = True
        self.widget = None


class StoragePage(InventoryPage):
    id, title, group = "storage", "Storage", "SYSTEM"
    icon = "drive-harddisk-symbolic"
    subtitle = "Drives and filesystem usage. Read-only."
    titles = ("Storage",)
    live_title = "Filesystems (live)"

    def live_text(self, sample):
        return live_disks(sample)


class HealthPage(ScanPage):
    id, title, group = "health", "System Health", "SECURITY"
    icon = "emblem-ok-symbolic"
    subtitle = ("Checks run on live data. A check with no data is shown as NOT CHECKED, "
                "never as OK.")
    live_title = "Checks (live)"
    scan_title = "Re-check services"

    def make_cache(self):
        return self.app.health                     # shared with the Overview summary

    def sections(self, data):
        return describe_failed_units(data)

    def live_text(self, sample):
        import ironclad_health
        return format_findings(ironclad_health.evaluate(sample, self._cache.data))


DisplayPage = _hw.make_display_page(DisplayPage)   # v12.19: brightness / resolution / scale / rotation
HealthPage = _hw.make_health_page(HealthPage)     # v12.19: why / restart / clear for failed services
AudioPage = _hw.make_audio_page(Page)           # v12.19: volume, output, combined outputs (ironclad_audio)


class RadiosPage(ScanPage):
    id, title, group = "radios", "Wi-Fi & Bluetooth", "SYSTEM"
    icon = "network-wireless-symbolic"
    subtitle = "Radio adapters and their block state. Read-only."
    scan_title = "Re-scan"

    def make_cache(self):
        import ironclad_peripherals
        return InventoryCache(ironclad_peripherals.radios)

    def sections(self, data):
        return describe_radios(data)


class NetworkPage(ScanPage):
    id, title, group = "network", "Network", "SYSTEM"
    icon = "network-wired-symbolic"
    subtitle = "Live traffic per interface and link state. Read-only."
    live_title = "Traffic (live)"
    scan_title = "Re-scan links"

    def make_cache(self):
        import ironclad_connectivity
        return InventoryCache(ironclad_connectivity.network_links)

    def sections(self, data):
        return describe_links(data)

    def live_text(self, sample):
        return summarize_sample(sample)["interfaces"]


class UsbPage(Page):
    """USB devices and charge-only lockdown, with real controls (v12.18).

    Every button builds a plan in ironclad_core and hands it to App.run_plan, which
    confirms, authenticates and executes it through the audited root helper. This page
    never runs anything itself, and it never changes a device's trust on its own.
    """
    id, title, group = "usb", "USB Devices", "SYSTEM"
    icon = "media-removable-symbolic"
    subtitle = ("Decide exactly which USB devices may talk to this computer. Charging always works. "
                "Nothing is authorized automatically.")

    def build(self):
        Gtk, app = self.app.Gtk, self.app
        self._dead = False
        self._lockdown_on = None
        root = self.page_box()
        self.header(root)

        # ---- charge-only mode ---------------------------------------------------------
        self.lock_card = self.card("Charge-only mode")
        head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.lock_title = app.label("USB port lockdown", "ic-section")
        self.lock_title.set_hexpand(True)
        self.lock_switch = Gtk.Switch()
        self.lock_switch.set_valign(Gtk.Align.CENTER)
        try:
            self.lock_switch.update_property([Gtk.AccessibleProperty.LABEL], ["USB port lockdown"])
        except Exception:
            pass
        self.lock_switch.connect("notify::active", self._on_lockdown_switch)
        self.lock_chip = self.chip("READING…", "none")
        head.append(self.lock_title)
        head.append(self.lock_chip)
        head.append(self.lock_switch)
        self.lock_card.append(head)
        self.lock_detail = app.label("", "ic-muted", wrap=True)
        self.lock_card.append(self.lock_detail)
        self.boot_note = app.label("", "ic-caption", wrap=True)
        self.lock_card.append(self.boot_note)
        root.append(self.lock_card)

        # ---- connected devices --------------------------------------------------------
        self.dev_card = self.card("Connected devices")
        self.dev_body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6 if self.minimal else 10)
        self.dev_card.append(self.dev_body)
        self.dev_note = app.label("", "ic-caption", wrap=True)
        self.dev_card.append(self.dev_note)
        root.append(self.dev_card)

        # ---- authorized but not connected ---------------------------------------------
        self.reg_card = self.card("Authorized, not connected right now")
        self.reg_body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.reg_card.append(self.reg_body)
        root.append(self.reg_card)

        self.foot = app.label(
            "Every authorization gets a unique AUTH ID that only the root helper can create; it cannot be "
            "edited or duplicated, and the list is tamper-evident. A malicious gadget can still LIE about its "
            "serial number, so authorize only devices you trust. Hubs stay allowed so the port you use keeps "
            "working; the devices plugged into them are still checked.", "ic-caption", wrap=True)
        root.append(self.foot)
        self.widget = root
        self._refresh()
        return root

    # ---- data -----------------------------------------------------------------------
    def _load(self):
        """Read everything this page shows. Runs in a worker (registry files + /proc)."""
        import ironclad_core as core
        import ironclad_devices as devices
        feature = core.usb_lockdown_feature()
        state = devices.lockdown_state(feature)
        connected = core.enumerate_usb_devices()
        active = core.registry_active(core.registry_load())
        rows = devices.usb_rows(connected, active, active, bool(state.get("locked")))
        present = {core.dev_identity(d)[1] for d in connected}
        absent = [e for fp, e in active.items() if fp not in present]
        return {"feature": feature, "state": state, "rows": rows, "absent": absent,
                "boot": devices.restore_service_state(),
                "summary": devices.usb_summary(rows, bool(state.get("locked"))),
                "warn": devices.enrolment_warning(connected), "connected": connected}

    def _refresh(self):
        if self._dead or self.widget is None:
            return
        self.app.set_text(self.lock_detail, "Reading USB state…")
        self.app.run_bg(self._load, self._render)

    def _render(self, data, error):
        if self._dead or self.widget is None:
            return
        app, Gtk = self.app, self.app.Gtk
        if error or not isinstance(data, dict):
            app.set_text(self.lock_detail, f"USB state could not be read: {error}. Nothing is claimed.")
            return
        state = data["state"]
        self._data = data
        self._lockdown_on = state.get("locked")

        text, kind = state["chip"]
        self.set_chip(self.lock_chip, text, kind)
        self.lock_switch.handler_block_by_func(self._on_lockdown_switch)
        try:
            self.lock_switch.set_active(bool(state.get("locked")))
            self.lock_switch.set_sensitive(bool(state.get("available")))
        finally:
            self.lock_switch.handler_unblock_by_func(self._on_lockdown_switch)
        app.set_text(self.lock_detail, state["summary"]
                     + ("\n" + " ".join(state.get("gaps") or []) if state.get("gaps") else ""))
        app.set_text(self.boot_note, data["boot"]["detail"])

        # ---- devices
        self.clear(self.dev_body)
        if not data["rows"]:
            self.dev_body.append(app.label("No USB devices are connected.", "ic-muted"))
        for row in data["rows"]:
            self.dev_body.append(self._device_row(row))
        app.set_text(self.dev_note, data["summary"])

        # ---- registry
        self.clear(self.reg_body)
        self.reg_card.set_visible(bool(data["absent"]))
        for entry in data["absent"]:
            line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            label = app.label(f"{entry.get('label', '?')}", "ic-muted")
            label.set_hexpand(True)
            line.append(label)
            line.append(app.label(f"ID {entry.get('auth_id', '?')} · {entry.get('vid', '?')}:{entry.get('pid', '?')}"
                                  + (f" · port {entry['port']}" if entry.get("port") else ""), "ic-caption"))
            revoke = Gtk.Button(label="Revoke")
            revoke.add_css_class("ic-danger")
            revoke.connect("clicked", lambda _b, e=entry: self._revoke_absent(e))
            line.append(revoke)
            self.reg_body.append(line)

    def _device_row(self, row):
        Gtk, app = self.app.Gtk, self.app
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        box.add_css_class("ic-event")
        head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        name = app.label(str(row["name"]), "ic-section", wrap=True)
        name.set_hexpand(True)
        head.append(name)
        if row["suspicious"]:
            head.append(self.chip("REVIEW", "warn"))
        head.append(self.chip(row["status"], row["chip"]))
        box.append(head)
        details = f"{row['ident']} · port {row['bus_path']} · {row['classes']}"
        if row["serial"]:
            details += f" · serial {row['serial']}"
        if row["auth_id"]:
            details += f"\nAUTH ID {row['auth_id']}"
        box.append(app.label(details, "ic-caption", wrap=True))

        if row["can"]:
            actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            device = row["device"]
            if "allow_once" in row["can"]:
                b = Gtk.Button(label="Allow once")
                b.set_tooltip_text("Works until the device is unplugged. Nothing is remembered.")
                b.connect("clicked", lambda _b, d=device: self._allow_once(d))
                actions.append(b)
            if "trust" in row["can"]:
                b = Gtk.Button(label="Trust…")
                b.set_tooltip_text("Remembers this device across reboots, bound to its serial number or this port.")
                b.connect("clicked", lambda _b, d=device: self._trust(d))
                actions.append(b)
            if "block" in row["can"]:
                b = Gtk.Button(label="Block")
                b.add_css_class("ic-danger")
                b.connect("clicked", lambda _b, d=device: self._block(d))
                actions.append(b)
            if "revoke" in row["can"]:
                b = Gtk.Button(label="Revoke")
                b.add_css_class("ic-danger")
                b.connect("clicked", lambda _b, d=device: self._block(d))
                actions.append(b)
            box.append(actions)
        return box

    # ---- actions (each one is a plan; App.run_plan executes it) ----------------------
    def _on_lockdown_switch(self, switch, _param):
        if self._dead:
            return
        want = bool(switch.get_active())
        if want == bool(getattr(self, "_lockdown_on", None)):
            return
        import ironclad_devices as devices
        feature = (getattr(self, "_data", {}) or {}).get("feature")
        plan, preview = devices.lockdown_plan(feature, want,
                                              connected=(getattr(self, "_data", {}) or {}).get("connected"))
        if not preview.get("ok"):
            self.app.toast(preview.get("reason", "Cannot change this."))
            self.lock_switch.set_active(bool(getattr(self, "_lockdown_on", None)))
            return
        if want:
            body = ("Charge-only mode blocks every USB data device that you have not authorized, now and at "
                    "every boot. Charging still works.\n\n" + (getattr(self, "_data", {}) or {}).get("warn", ""))
            if preview.get("needs_input"):
                body += "\n\nYour keyboard or mouse is one of them. Authorize it first if you need it."
            self.app.run_plan(plan, then=self._after_change, scope="apply",
                              confirm=("Turn on charge-only mode", body, "Turn it on", True),
                              reason="turn on USB charge-only mode")
        else:
            self.app.run_plan(plan, then=self._after_change, scope="apply",
                              confirm=("Turn off charge-only mode",
                                       "Every USB device will be allowed to talk to this computer again, and the "
                                       "boot rule is removed.", "Turn it off", True),
                              reason="turn off USB charge-only mode")

    def _allow_once(self, device):
        import ironclad_core as core
        self.app.run_plan(core.plan_usb_allow_once(device), then=self._after_change,
                          reason=f"allow {device.name} until it is unplugged")

    def _trust(self, device):
        import ironclad_core as core
        how = f"serial {device.serial}" if device.serial else "no serial number: bound to this USB port"

        def submit(name):
            label = (name or device.name or f"{device.vid}:{device.pid}")[:40]
            self.app.run_plan(core.plan_usb_enroll(device, label), then=self._after_change,
                              reason=f"trust {device.name}")

        def ask():
            self.app.dialog("Trust this device",
                            f"{device.name} ({device.vid}:{device.pid}, {how}) will be authorized at every boot "
                            "until you revoke it. Give it a name:",
                            [("Cancel", None, None), ("Trust it", "ic-primary", submit)], entry="text",
                            initial=(device.name or "")[:40])
        self.app.confirm("Trust this device", f"{device.name} ({device.vid}:{device.pid}, {how})", "Continue", ask)

    def _block(self, device):
        import ironclad_core as core
        self.app.run_plan(core.plan_usb_revoke(device), then=self._after_change,
                          reason=f"block {device.name}")

    def _revoke_absent(self, entry):
        import ironclad_core as core
        self.app.run_plan([core.a_device_revoke(entry["auth_id"]), core.RELOAD_UDEV],
                          then=self._after_change, reason=f"revoke {entry['auth_id']}")

    def _after_change(self, _result=None):
        self._refresh()

    def destroy(self):
        self._dead = True
        self.widget = None


# =========================================================================== #
# Other
# =========================================================================== #
class DiagnosticsPage(Page):
    id, title, group = "diagnostics", "Diagnostics & Logs", "SECURITY"
    icon = "utilities-terminal-symbolic"
    subtitle = "What this session is running on, and the most recent log lines."

    def build(self):
        Gtk, app = self.app.Gtk, self.app
        root = self.page_box()
        self.header(root)
        self.grid, self.vals = self.kv_grid([(k, "…") for k in (
            "IRONCLAD", "Python", "GTK", "libadwaita", "pycairo", "Session", "UI mode", "Animations", "Refresh interval",
            "Telemetry", "Sampler", "Security state", "Pages in memory", "Preferences file", "Log file")])
        card = self.card("Environment")
        card.append(self.grid)
        root.append(card)
        logcard = self.card("Recent log")
        self.log = app.label("", "ic-mono", wrap=True, selectable=True)
        logcard.append(self.log)
        root.append(logcard)
        self.widget = root
        self._last_log = None
        self._fill_static()
        return root

    def _fill_static(self):
        app, v = self.app, self.vals
        try:
            import ironclad_core
            v["IRONCLAD"].set_text(f"v{ironclad_core.VERSION}")
        except Exception as exc:
            v["IRONCLAD"].set_text(f"unknown ({type(exc).__name__})")
        v["Python"].set_text(platform.python_version())
        Gtk = app.Gtk
        v["GTK"].set_text(f"{Gtk.get_major_version()}.{Gtk.get_minor_version()}.{Gtk.get_micro_version()}")
        v["libadwaita"].set_text(app.adw_version or ("not loaded (Minimal mode does not use it)" if self.minimal else "not installed"))
        try:
            import cairo
            v["pycairo"].set_text(f"{cairo.version} (graphs available)")
        except ImportError:
            v["pycairo"].set_text("missing: graphs cannot be drawn. Install python-cairo / python3-gi-cairo.")
        session = os.environ.get("XDG_SESSION_TYPE") or ("wayland" if os.environ.get("WAYLAND_DISPLAY")
                                                         else "x11" if os.environ.get("DISPLAY") else "unknown")
        v["Session"].set_text(session)
        v["Preferences file"].set_text(uicore.prefs_path())
        v["Log file"].set_text(app.log_file or "unavailable (in-memory log only)")

    def update(self, sample):
        app, v = self.app, self.vals
        st = app.set_text
        st(v["UI mode"], f"{app.mode} (preference: {app.prefs['ui_mode']})")
        enabled, why = uicore.animations_effective(app.prefs, app.mode, app.system_animations_enabled())
        st(v["Animations"], "on" if enabled else f"off ({why})")
        st(v["Refresh interval"], f"{app.policy.refresh_seconds:g} s")
        t = app.telemetry.latest()
        err = t.get("telemetry_error")
        st(v["Telemetry"], f"{t.get('telemetry_samples', 0)} samples" + (f" · last error: {str(err)[:160]}" if err else " · healthy"))
        st(v["Sampler"], "paused (window hidden)" if app.telemetry.paused else "running")
        age = app.security.age()
        st(v["Security state"], ("read " + (f"{age:.0f} s ago" if age is not None else "never")) +
           (f" · last error: {app.security.error}" if app.security.error else ""))
        st(v["Pages in memory"], f"{len(app._pages)} (limit {app.policy.max_cached_pages})")
        lines = uicore.recent_log_lines(40)
        text = "\n".join(lines) if lines else "(no log records yet)"
        if text != self._last_log:                  # avoid re-layout when nothing changed
            self.log.set_text(text)
            self._last_log = text

    def destroy(self):
        self.vals, self.widget = {}, None


class PreferencesPage(Page):
    id, title, group = "preferences", "Preferences", "SETTINGS"
    icon = "preferences-system-symbolic"
    subtitle = "Interface mode and appearance. These settings only change this window."

    def build(self):
        Gtk, app = self.app.Gtk, self.app
        root = self.page_box()
        self.header(root)

        mode_card = self.card("Interface mode")
        self.modern_btn = Gtk.CheckButton(label="Modern: richer dashboard, 1 s refresh, graphs, subtle transitions")
        self.minimal_btn = Gtk.CheckButton(label="Minimal: flat and compact, 4 s refresh, graphs on demand, "
                                                 "pages released when you leave them")
        self.minimal_btn.set_group(self.modern_btn)
        (self.minimal_btn if app.prefs["ui_mode"] == uicore.MINIMAL else self.modern_btn).set_active(True)
        self.modern_btn.connect("toggled", self._mode_toggled, uicore.MODERN)
        self.minimal_btn.connect("toggled", self._mode_toggled, uicore.MINIMAL)
        mode_card.append(self.modern_btn)
        mode_card.append(self.minimal_btn)
        mode_card.append(app.label("Changing mode never restarts or alters the security daemon, permissions "
                                   "or hardware settings. Both modes use the same backend and telemetry.",
                                   "ic-muted", wrap=True))
        root.append(mode_card)

        rec = app.recommendation
        rec_card = self.card("Recommendation for this computer")
        rec_card.append(app.label(f"Suggested mode: {rec['mode'].capitalize()}", "ic-section"))
        rec_card.append(app.label(sentence_case("; ".join(rec["reasons"])) + ".", "ic-muted", wrap=True))
        rec_card.append(app.label(rec["note"], "ic-muted", wrap=True))
        root.append(rec_card)

        look = self.card("Appearance")
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        row.append(app.label("Theme", "ic-muted"))
        self.theme = Gtk.DropDown.new_from_strings(["System", "Dark", "Light"])
        self.theme.set_selected(uicore.THEMES.index(app.prefs["theme"]))
        self.theme.connect("notify::selected", self._theme_changed)
        row.append(self.theme)
        look.append(row)
        arow = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        col.set_hexpand(True)
        col.append(app.label("Animations", "ic-section"))
        self.anim_note = app.label("", "ic-caption", wrap=True)
        col.append(self.anim_note)
        arow.append(col)
        self.anim = Gtk.Switch()
        self.anim.set_valign(Gtk.Align.CENTER)
        self.anim.set_active(bool(app.prefs["animations"]) and not self.minimal)
        self.anim.set_sensitive(not self.minimal)
        try:
            self.anim.update_property([Gtk.AccessibleProperty.LABEL], ["Animations"])
        except Exception:
            pass
        self._anim_handler = self.anim.connect("notify::active", self._anim_toggled)
        arow.append(self.anim)
        look.append(arow)
        self._anim_text()
        root.append(look)
        self.widget = root
        return root

    def _mode_toggled(self, button, mode):
        if button.get_active() and mode != self.app.prefs["ui_mode"]:
            self.app.set_mode(mode)

    def _anim_text(self):
        app = self.app
        enabled, why = uicore.animations_effective(app.prefs, app.mode, app.system_animations_enabled())
        app.set_text(self.anim_note, ("Page cross-fades, hover fades, gauge easing and loading shimmer are on. "
                                      "The security shield is never animated." if enabled else
                                      f"Off: {why}. Everything is drawn statically; the security shield is always static."))

    def _anim_toggled(self, switch, _param):
        self.app.set_pref("animations", bool(switch.get_active()), apply=True)
        self._anim_text()

    def _theme_changed(self, dropdown, _param):
        self.app.set_pref("theme", uicore.THEMES[dropdown.get_selected()], apply=True)


class AboutPage(Page):
    id, title, group = "about", "About IRONCLAD", "SETTINGS"
    icon = "help-about-symbolic"
    subtitle = "Linux control centre."

    def build(self):
        root = self.page_box()
        self.header(root)
        try:
            import ironclad_core
            version = ironclad_core.VERSION
        except Exception:
            version = "unknown"
        card = self.card()
        grid, _ = self.kv_grid([
            ("Version", version),
            ("Status", "GTK application (Modern + Minimal). Hardware pages are read-only except Cooling & Fans; the Security Centre can scan, "
                       "quarantine, restore and dismiss. Not yet built here: hardware controls, service/startup/package "
                       "management, application permissions (use the legacy interface for those)."),
            ("Implemented pages", ", ".join(spec.title for spec in PAGES)),
            ("Backend", "Existing IRONCLAD Python backend. This window never runs as root; security changes ask for "
                        "fingerprint / system authentication first.")])
        card.append(grid)
        root.append(card)
        self.widget = root
        return root


class ErrorPage(Page):
    """Shown instead of a page whose build() raised. Details go to the log, not the screen."""

    def __init__(self, app, cls, exc):
        super().__init__(app)
        self.cls, self.exc = cls, exc
        self.id, self.title = cls.id, cls.title

    def build(self):
        box = self.page_box()
        box.append(self.app.label(self.title, "ic-title"))
        box.append(self.app.label(
            f"This page could not be loaded ({type(self.exc).__name__}: {str(self.exc)[:200]}). "
            "Other pages and the security backend are unaffected. Technical details are in Diagnostics & Logs.",
            "ic-bad", wrap=True))
        self.widget = box
        return box


# =========================================================================== #
# Registry: ONLY pages with real content. No placeholder entries.
# =========================================================================== #
PAGES: List[Any] = [OverviewPage, ResourceMonitorPage, HardwareInventoryPage, DisplayPage, CoolingPage, BatteryPage,
                    NetworkPage, StoragePage, KeyboardPage, AudioPage, RadiosPage, UsbPage, FingerprintPage,
                    BiometricsPage, SecurityPage, HealthPage, DiagnosticsPage,
                    PreferencesPage, AboutPage]
