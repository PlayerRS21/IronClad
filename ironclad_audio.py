#!/usr/bin/env python3
"""Audio output control for any Linux sound server (new in v12.19). No GTK, no root.

Uses `pactl`, which both PulseAudio and PipeWire (pipewire-pulse) answer, so it does not depend on the distribution or the
laptop. It lists outputs, sets volume / mute / the default output (moving playing streams along), and creates ONE combined
output that plays the same audio on several devices at once (module-combine-sink, which resamples to keep the devices
in step). Everything is a plain argv list run as the user; nothing is applied until a button is pressed.
Limits: the combined output lasts until the sound server restarts, and Bluetooth devices add their own delay that no
software can fully remove.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

COMBINED = "ironclad_combined"
MAX_VOLUME = 150
_NAME = re.compile(r"^[A-Za-z0-9_.:@+\-]{1,200}$")


def run(argv: Sequence[str], timeout: float = 10, runner: Optional[Callable] = None) -> Tuple[int, str, str]:
    try:
        if runner is not None:
            return runner(list(argv))
        p = subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        return p.returncode, p.stdout or "", p.stderr or ""
    except FileNotFoundError:
        return 127, "", f"{argv[0]} is not installed"
    except subprocess.TimeoutExpired:
        return 124, "", f"{argv[0]} did not answer within {timeout:g} s"
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, "", f"{type(exc).__name__}: {exc}"


def setup_hint(which: Callable = shutil.which) -> List[str]:
    cmd = {"apt-get": "sudo apt install pulseaudio-utils", "dnf": "sudo dnf install pulseaudio-utils",
           "yum": "sudo yum install pulseaudio-utils", "pacman": "sudo pacman -S --needed libpulse",
           "zypper": "sudo zypper install pulseaudio-utils", "apk": "sudo apk add pulseaudio-utils",
           "xbps-install": "sudo xbps-install pulseaudio-utils", "emerge": "sudo emerge media-libs/libpulse"}
    for pm, line in cmd.items():
        if which(pm):
            return [line, "A sound server must be running too: PipeWire (with pipewire-pulse) or PulseAudio."]
    return ["Install the 'pactl' tool (package pulseaudio-utils or libpulse) and run PipeWire or PulseAudio."]


def safe_name(name: str) -> str:
    if not isinstance(name, str) or not _NAME.match(name):
        raise ValueError(f"unsafe output name {name!r}")
    return name


def _avg_percent(volume: Any) -> Optional[int]:
    vals = []
    for ch in (volume or {}).values() if isinstance(volume, dict) else []:
        m = re.match(r"\s*(\d+)", str((ch or {}).get("value_percent", "")))
        if m:
            vals.append(int(m.group(1)))
    return round(sum(vals) / len(vals)) if vals else None


def parse_sinks_json(text: str) -> List[Dict[str, Any]]:
    data = json.loads(text)
    out = []
    for s in data if isinstance(data, list) else []:
        if not isinstance(s, dict) or not _NAME.match(str(s.get("name", ""))):
            continue
        out.append({"name": s["name"], "description": str(s.get("description") or s["name"])[:80],
                    "volume": _avg_percent(s.get("volume")), "mute": bool(s.get("mute")),
                    "state": str(s.get("state", "")).upper() or "UNKNOWN"})
    return out


def parse_sinks_short(text: str) -> List[Dict[str, Any]]:
    out = []
    for line in (text or "").splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and _NAME.match(parts[1]):
            out.append({"name": parts[1], "description": parts[1], "volume": None, "mute": False,
                        "state": (parts[4] if len(parts) > 4 else "").upper() or "UNKNOWN"})
    return out


def parse_default(text: str) -> Optional[str]:
    m = re.search(r"^Default Sink:\s*(\S+)", text or "", re.M)
    first = (text or "").strip().splitlines()[0].strip() if (text or "").strip() and not m else ""
    return m.group(1) if m else (first if _NAME.match(first) else None)


def friendly(name: str) -> str:
    if name.startswith("bluez"):
        return "Bluetooth"
    if "hdmi" in name.lower() or "displayport" in name.lower():
        return "HDMI / DisplayPort"
    if "usb" in name.lower():
        return "USB"
    if name == COMBINED:
        return "Combined"
    return "Built-in / analog" if name.startswith("alsa") else "Other"


def list_outputs(runner: Optional[Callable] = None, which: Callable = shutil.which) -> Dict[str, Any]:
    out: Dict[str, Any] = {"available": bool(which("pactl")), "sinks": [], "default": None, "combined": None, "detail": "",
                           "setup": []}
    if not out["available"]:
        out["detail"] = "pactl is not installed, so volume and outputs cannot be controlled."
        out["setup"] = setup_hint(which)
        return out
    rc, text, err = run(["pactl", "--format=json", "list", "sinks"], 10, runner)
    sinks: List[Dict[str, Any]] = []
    if rc == 0:
        try:
            sinks = parse_sinks_json(text)
        except (ValueError, TypeError):
            sinks = []
    if not sinks:                                              # older PulseAudio: no JSON output
        rc2, short, err2 = run(["pactl", "list", "short", "sinks"], 10, runner)
        if rc2 != 0:
            out["detail"] = "The sound server did not answer: " + ((err2 or err).strip().splitlines() or ["is PipeWire or PulseAudio running?"])[0][:160]
            return out
        sinks = parse_sinks_short(short)
        for s in sinks:
            vr = run(["pactl", "get-sink-volume", s["name"]], 5, runner)
            m = re.search(r"(\d+)%", vr[1])
            s["volume"] = int(m.group(1)) if m else None
            s["mute"] = "yes" in run(["pactl", "get-sink-mute", s["name"]], 5, runner)[1].lower()
    rc3, dtext, _e = run(["pactl", "get-default-sink"], 5, runner)
    default = parse_default(dtext) if rc3 == 0 else None
    if default is None:
        default = parse_default(run(["pactl", "info"], 5, runner)[1])
    out["default"] = default
    for s in sinks:
        s["default"] = s["name"] == default
        s["kind"] = friendly(s["name"])
    out["sinks"] = sinks
    out["combined"] = next((s["name"] for s in sinks if s["name"] == COMBINED), None)
    if not sinks:
        out["detail"] = "The sound server reports no output device."
    return out


# ---- commands (argv lists; the page runs them as the user) ---------------------------------------------------------------
def volume_argv(name: str, percent) -> List[str]:
    return ["pactl", "set-sink-volume", safe_name(name), f"{max(0, min(MAX_VOLUME, int(percent)))}%"]


def mute_argv(name: str, mute: Optional[bool] = None) -> List[str]:
    return ["pactl", "set-sink-mute", safe_name(name), "toggle" if mute is None else ("1" if mute else "0")]


def default_argv(name: str) -> List[str]:
    return ["pactl", "set-default-sink", safe_name(name)]


def move_streams(name: str, runner: Optional[Callable] = None) -> int:
    """Move every playing stream to `name`, so the change is heard at once. Returns how many were moved."""
    rc, text, _e = run(["pactl", "list", "short", "sink-inputs"], 5, runner)
    moved = 0
    for line in text.splitlines() if rc == 0 else []:
        sid = line.split("\t")[0].strip()
        if sid.isdigit() and run(["pactl", "move-sink-input", sid, safe_name(name)], 5, runner)[0] == 0:
            moved += 1
    return moved


def set_default(name: str, runner: Optional[Callable] = None) -> Tuple[bool, str]:
    rc, _o, err = run(default_argv(name), 8, runner)
    if rc != 0:
        return False, (err.strip().splitlines() or ["could not set the default output"])[0][:160]
    return True, f"{move_streams(name, runner)} playing stream(s) moved"


def combined_module_id(runner: Optional[Callable] = None) -> Optional[str]:
    rc, text, _e = run(["pactl", "list", "short", "modules"], 5, runner)
    for line in text.splitlines() if rc == 0 else []:
        parts = line.split("\t")
        if len(parts) >= 3 and parts[1] == "module-combine-sink" and f"sink_name={COMBINED}" in parts[2]:
            return parts[0]
    return None


def combine_argv(names: Sequence[str], adjust: bool = True) -> List[str]:
    names = [safe_name(n) for n in dict.fromkeys(names) if n != COMBINED]
    if len(names) < 2:
        raise ValueError("choose at least two outputs")
    argv = ["pactl", "load-module", "module-combine-sink", f"sink_name={COMBINED}",
            "sink_properties=device.description=IRONCLAD-combined", "slaves=" + ",".join(names)]
    return argv + (["adjust_time=1"] if adjust else [])


def start_combined(names: Sequence[str], runner: Optional[Callable] = None) -> Tuple[bool, str]:
    """(Re)create the combined output and make it the default. Tries with latency adjustment, then without it
    (some sound servers do not know that option)."""
    stop_combined(runner)
    argv = combine_argv(names, True)
    rc, _o, err = run(argv, 15, runner)
    if rc != 0:
        rc, _o, err = run(combine_argv(names, False), 15, runner)
    if rc != 0:
        return False, (err.strip().splitlines() or ["the sound server refused to combine these outputs"])[0][:200]
    ok, note = set_default(COMBINED, runner)
    return True, "Playing on " + str(len(set(names))) + " outputs." + (f" {note}." if ok else "")


def stop_combined(runner: Optional[Callable] = None) -> bool:
    mid = combined_module_id(runner)
    return bool(mid) and run(["pactl", "unload-module", mid], 8, runner)[0] == 0
