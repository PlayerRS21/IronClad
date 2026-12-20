#!/usr/bin/env python3
"""GTK-independent support code for the IRONCLAD GTK application (v12.16).

Nothing in this file imports GTK, so everything here can be unit-tested and used
from a TTY (``python3 ironclad_gtk.py --recommend``).

Contents
--------
* MODES / ModePolicy ...... what differs between Modern and Minimal mode
* load_prefs / save_prefs . validated, atomically-written user preferences
* recommend_mode() ........ cheap heuristic that *suggests* (never forces) a mode
* setup_logging() ......... rotating file log + small in-memory ring for the UI

Design rule: switching mode only changes how the UI draws and how often it
refreshes. It never touches the security daemon, permissions or hardware.
"""
from __future__ import annotations

import collections
import dataclasses
import json
import logging
import logging.handlers
import os
import tempfile
from typing import Any, Dict, List, Optional, Tuple

LOG = logging.getLogger("ironclad.ui")

MODERN = "modern"
MINIMAL = "minimal"
MODES = (MODERN, MINIMAL)
THEMES = ("system", "dark", "light")


# --------------------------------------------------------------------------- #
# Mode policy
# --------------------------------------------------------------------------- #
@dataclasses.dataclass(frozen=True)
class ModePolicy:
    """Rendering and refresh rules for one UI mode (immutable, easy to test)."""
    name: str
    refresh_seconds: float        # UI + shared telemetry sampling interval
    history_points: int           # samples kept for graphs
    graphs_default: bool          # draw graphs without being asked?
    page_transitions: bool        # animated page switches allowed?
    keep_pages_alive: bool        # keep visited pages in memory? (False = release on leave)
    max_cached_pages: int         # most pages held at once (least recently used is released first)
    graph_height: int             # pixels
    sidebar_width: int            # pixels
    tween_ms: int = 0             # gauge/graph easing time when animations are on (0 = never ease)
    transition_ms: int = 0        # page cross-fade time when animations are on
    decorations: bool = True      # gradients / icons / rounded cards (False = flat)


POLICIES: Dict[str, ModePolicy] = {
    MODERN: ModePolicy(MODERN, refresh_seconds=1.0, history_points=60, graphs_default=True,
                       page_transitions=True, keep_pages_alive=True, max_cached_pages=4,
                       graph_height=150, sidebar_width=236, tween_ms=320, transition_ms=160, decorations=True),
    # Minimal samples every 4 s (spec: 3-5 s), keeps fewer points, and releases
    # pages when you leave them so a 2 GB machine holds one page at a time.
    MINIMAL: ModePolicy(MINIMAL, refresh_seconds=4.0, history_points=30, graphs_default=False,
                        page_transitions=False, keep_pages_alive=False, max_cached_pages=1,
                        graph_height=84, sidebar_width=176, tween_ms=0, transition_ms=0, decorations=False),
}


def policy_for(mode: str) -> ModePolicy:
    """Return the policy for *mode*; unknown values fall back to Modern."""
    return POLICIES.get(mode, POLICIES[MODERN])


def animations_effective(prefs: Dict[str, Any], mode: str, system_enabled: bool = True) -> Tuple[bool, str]:
    """Decide whether ANY decorative motion may run, and say why not.

    One switch governs everything that moves: page cross-fades, hover fades,
    gauge/graph easing and skeleton shimmer. It is off when
      * the mode is Minimal (that mode never animates),
      * the user turned the toggle off, or
      * the desktop asks for reduced motion (gtk-enable-animations = false).
    The static security shield is never animated, whatever this returns.
    Returns (enabled, human-readable reason).
    """
    if mode == MINIMAL:
        return False, "Minimal mode never animates"
    if not prefs.get("animations", True):
        return False, "turned off in Preferences"
    if not system_enabled:
        return False, "the desktop is set to reduce motion"
    return True, "on"


# --------------------------------------------------------------------------- #
# Preferences (small JSON file, validated on load, atomic on save)
# --------------------------------------------------------------------------- #
DEFAULT_PREFS: Dict[str, Any] = {
    "ui_mode": MODERN,        # "modern" | "minimal"
    "theme": "system",        # "system" | "dark" | "light"
    "animations": True,       # only honoured by Modern mode
    "minimal_graphs": False,  # Minimal mode: draw graphs on demand
    "recommendation_dismissed": False,
    "fingerprint_names": {},  # your own labels for fingerprint readers, keyed by USB bus path
}

MAX_NICKS = 32
MAX_NICK_LEN = 40


def config_dir() -> str:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "ironclad")


def state_dir() -> str:
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(base, "ironclad")


def prefs_path() -> str:
    return os.path.join(config_dir(), "gtk-ui.json")


def sanitize_prefs(raw: Any) -> Dict[str, Any]:
    """Keep only known keys with valid types/values; everything else is default."""
    prefs = dict(DEFAULT_PREFS)
    if not isinstance(raw, dict):
        return prefs
    if raw.get("ui_mode") in MODES:
        prefs["ui_mode"] = raw["ui_mode"]
    if raw.get("theme") in THEMES:
        prefs["theme"] = raw["theme"]
    for key in ("animations", "minimal_graphs", "recommendation_dismissed"):
        if isinstance(raw.get(key), bool):          # reject 0/1/"yes" on purpose
            prefs[key] = raw[key]
    prefs["fingerprint_names"] = _sanitize_nicknames(raw.get("fingerprint_names"))
    return prefs


def _sanitize_nicknames(raw: Any) -> Dict[str, str]:
    """Keep plain 'bus path -> label' strings only; bounded in count and length.

    These are display labels written to a JSON file, never used as paths or commands,
    so the rules are about keeping the file small and the UI honest, not about trust.
    """
    out: Dict[str, str] = {}
    if not isinstance(raw, dict):
        return out
    for key, value in list(raw.items())[:MAX_NICKS]:
        if not isinstance(key, str) or not isinstance(value, str):
            continue
        key = key.strip()[:32]
        value = " ".join(value.split())[:MAX_NICK_LEN]
        if key and value and "\x00" not in value:
            out[key] = value
    return out


def load_prefs(path: Optional[str] = None) -> Tuple[Dict[str, Any], bool]:
    """Return (prefs, existed). A corrupt file is logged and replaced by defaults in memory.

    The corrupt file itself is left untouched until the next save, so a user can
    still inspect it.
    """
    path = path or prefs_path()
    try:
        with open(path, "r", encoding="utf-8") as stream:
            return sanitize_prefs(json.load(stream)), True
    except FileNotFoundError:
        return dict(DEFAULT_PREFS), False
    except (OSError, ValueError) as exc:               # JSONDecodeError is a ValueError
        LOG.warning("preferences unreadable (%s: %s); using defaults", type(exc).__name__, exc)
        return dict(DEFAULT_PREFS), True


def save_prefs(prefs: Dict[str, Any], path: Optional[str] = None) -> bool:
    """Atomically write preferences (temp file + os.replace). Returns success."""
    path = path or prefs_path()
    clean = sanitize_prefs(prefs)
    tmp = None
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".gtk-ui.", suffix=".tmp", dir=os.path.dirname(path))
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(clean, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)                           # atomic on POSIX
        return True
    except OSError as exc:
        LOG.error("could not save preferences to %s: %s", path, exc)
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        return False


# --------------------------------------------------------------------------- #
# Low-resource recommendation (cheap: three file reads, no benchmarks)
# --------------------------------------------------------------------------- #
def _mem_total_bytes(meminfo_path: str = "/proc/meminfo") -> Optional[int]:
    try:
        with open(meminfo_path, "r", encoding="utf-8", errors="replace") as stream:
            for line in stream:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


def recommend_mode(mem_total_bytes: Optional[int] = None, cpu_count: Optional[int] = None,
                   load_1min: Optional[float] = None,
                   screen: Optional[Tuple[int, int]] = None,
                   software_rendering: Optional[bool] = None) -> Dict[str, Any]:
    """Suggest a mode from cheap signals. Any signal may be None (= unknown, ignored).

    Scoring is deliberately simple and explained in ``reasons`` so the user can
    see *why*. It is a recommendation only; the CPU model/year is never used.
    """
    score, reasons = 0, []
    gib = 1024 ** 3
    if mem_total_bytes is not None:
        if mem_total_bytes < 3 * gib:
            score += 2
            reasons.append(f"{mem_total_bytes / gib:.1f} GiB RAM is below 3 GiB")
        elif mem_total_bytes < 4 * gib:
            score += 1
            reasons.append(f"{mem_total_bytes / gib:.1f} GiB RAM is modest")
    if cpu_count is not None and cpu_count <= 2:
        score += 1
        reasons.append(f"only {cpu_count} logical CPU(s)")
    if load_1min is not None and cpu_count:
        if load_1min / cpu_count > 0.85:
            score += 1
            reasons.append(f"system is already busy (1-min load {load_1min:.2f})")
    if screen is not None and screen[0] > 0 and screen[1] > 0 and screen[0] * screen[1] <= 1366 * 768:
        score += 1
        reasons.append(f"low-resolution display ({screen[0]}x{screen[1]})")
    if software_rendering:
        score += 2
        reasons.append("graphics appear to be software-rendered")
    mode = MINIMAL if score >= 2 else MODERN
    if not reasons:
        reasons.append("no resource constraints detected")
    return {"mode": mode, "score": score, "reasons": reasons,
            "note": "Recommendation only; you can choose either mode in Preferences."}


def probe_system(screen: Optional[Tuple[int, int]] = None) -> Dict[str, Any]:
    """Collect the cheap signals for recommend_mode() from the running system."""
    try:
        load = os.getloadavg()[0]
    except (OSError, AttributeError):
        load = None
    # GSK_RENDERER=cairo / LIBGL_ALWAYS_SOFTWARE are the explicit software-render switches.
    software = (os.environ.get("GSK_RENDERER", "").lower() in ("cairo", "gl-software")
                or os.environ.get("LIBGL_ALWAYS_SOFTWARE", "") not in ("", "0")) or None
    return recommend_mode(_mem_total_bytes(), os.cpu_count(), load, screen, software)


# --------------------------------------------------------------------------- #
# Logging
# --------------------------------------------------------------------------- #
class RingHandler(logging.Handler):
    """Keeps the last N formatted records so the Diagnostics page can show them."""

    def __init__(self, capacity: int = 200):
        super().__init__(level=logging.INFO)
        self.records: "collections.deque[str]" = collections.deque(maxlen=capacity)
        self.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s", "%H:%M:%S"))

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.records.append(self.format(record))
        except Exception:                               # logging must never raise into the UI
            self.handleError(record)


_RING: Optional[RingHandler] = None


def setup_logging(log_dir: Optional[str] = None) -> Tuple[RingHandler, Optional[str]]:
    """Install a rotating file handler (256 KiB x 3) and an in-memory ring. Idempotent.

    Returns (ring, log_file_path_or_None). If the log directory is not writable
    the app still runs with the ring only, and the missing file log is reported.
    """
    global _RING
    root = logging.getLogger("ironclad")
    root.setLevel(logging.INFO)
    if _RING is None:
        _RING = RingHandler()
        root.addHandler(_RING)
    log_file = None
    already = [h for h in root.handlers if isinstance(h, logging.handlers.RotatingFileHandler)]
    if already:
        return _RING, already[0].baseFilename
    try:
        directory = log_dir or state_dir()
        os.makedirs(directory, mode=0o700, exist_ok=True)
        log_file = os.path.join(directory, "gtk.log")
        handler = logging.handlers.RotatingFileHandler(log_file, maxBytes=256 * 1024, backupCount=3,
                                                       encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        root.addHandler(handler)
    except OSError as exc:
        LOG.warning("file logging unavailable (%s); using in-memory log only", exc)
        log_file = None
    return _RING, log_file


def recent_log_lines(limit: int = 60) -> List[str]:
    return list(_RING.records)[-limit:] if _RING else []


def recent_events(limit: int = 5) -> List[str]:
    """Last WARNING/ERROR/CRITICAL records from this session (for the Overview page)."""
    if not _RING:
        return []
    wanted = [line for line in _RING.records if any(f" {lvl}" in line[:20] for lvl in ("WARNING", "ERROR", "CRITICAL"))]
    return wanted[-limit:]
