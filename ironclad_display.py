#!/usr/bin/env python3
"""Display settings for any desktop (new in v12.19, step 7). No GTK, no root for the common paths.

Brightness: /sys/class/backlight panels, set through systemd-logind (no password), then brightnessctl, then a
root plan through ironclad_core as a last resort (never below ~2 %).
Resolution / refresh rate / scale / rotation: through the tool that matches the running session:
    Hyprland          hyprctl            (JSON)
    wlroots (sway...) wlr-randr          (JSON)
    KDE Plasma        kscreen-doctor     (JSON)
    X11 (any DE)      xrandr             (text)
    GNOME (Wayland)   Mutter's DisplayConfig D-Bus API (through PyGObject, which the GTK app already needs)
External monitors' own brightness uses DDC/CI through `ddcutil` when it is installed.
A mode change is always followed by a 15 s "keep these settings?" check that reverts on its own.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

ROTATIONS = ("normal", "left", "inverted", "right")
SCALES = (1.0, 1.25, 1.5, 1.75, 2.0)
_NAME = re.compile(r"^[A-Za-z0-9_.:@+\-]{1,80}$")
_HYPR_T = {0: "normal", 1: "left", 2: "inverted", 3: "right"}
_WLR_T = {"normal": "normal", "90": "left", "180": "inverted", "270": "right"}
_KDE_R = {1: "normal", 2: "left", 4: "inverted", 8: "right"}


def run(argv: Sequence[str], timeout: float = 8, runner: Optional[Callable] = None) -> Tuple[int, str, str]:
    try:
        if argv and argv[0] == "@mutter":                       # in-process D-Bus call, not a command
            return mutter_apply(json.loads(argv[1])) if runner is None else runner(list(argv))
        if runner is not None:
            return runner(list(argv))
        p = subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        return p.returncode, p.stdout or "", p.stderr or ""
    except FileNotFoundError:
        return 127, "", f"{argv[0]} is not installed"
    except subprocess.TimeoutExpired:
        return 124, "", f"{argv[0]} did not answer"
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, "", f"{type(exc).__name__}: {exc}"


def safe_name(name: str) -> str:
    if not isinstance(name, str) or not _NAME.match(name):
        raise ValueError(f"unsafe name {name!r}")
    return name


def _read(path, default="") -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(64).strip()
    except (OSError, ValueError):
        return default


# ---------------------------------------------------------------------------------------------------- brightness
def backlights(root="/") -> List[Dict[str, Any]]:
    base = Path(root) / "sys/class/backlight"
    out = []
    for d in sorted(base.glob("*")) if base.is_dir() else []:
        try:
            cur, top = int(_read(d / "brightness")), int(_read(d / "max_brightness"))
        except ValueError:
            continue
        if top <= 0:
            continue
        out.append({"name": d.name, "path": str(d / "brightness"), "type": _read(d / "type") or "raw",
                    "cur": cur, "max": top, "pct": round(100 * cur / top)})
    order = {"firmware": 0, "platform": 1, "raw": 2}          # the kernel's own preference order
    return sorted(out, key=lambda b: order.get(b["type"], 3))


def pct_to_value(batt: Dict[str, Any], pct) -> int:
    top = int(batt["max"])
    return max(max(1, top // 50), min(top, round(top * max(0, min(100, float(pct))) / 100)))


def set_brightness(batt: Dict[str, Any], pct, runner: Optional[Callable] = None,
                   which: Callable = shutil.which) -> Tuple[bool, str]:
    """No-password routes first. Returns (ok, note); note == 'privilege' means the caller should use brightness_plan()."""
    name, value = safe_name(batt["name"]), pct_to_value(batt, pct)
    rc, _o, _e = run(["busctl", "call", "org.freedesktop.login1", "/org/freedesktop/login1/session/auto",
                      "org.freedesktop.login1.Session", "SetBrightness", "ssu", "backlight", name, str(value)], 5, runner)
    if rc == 0:
        return True, "logind"
    if which("brightnessctl") and run(["brightnessctl", "-q", "-d", name, "set", str(value)], 5, runner)[0] == 0:
        return True, "brightnessctl"
    return False, "privilege"


def brightness_plan(batt: Dict[str, Any], pct) -> list:
    import ironclad_core as core
    return [core.a_sysfs(os.path.realpath(batt["path"]), str(pct_to_value(batt, pct)))]


# ---------------------------------------------------------------------------------------------------- backend choice
def _gi_ok() -> bool:
    try:
        import gi  # noqa: F401
        return True
    except ImportError:
        return False


def pick_backend(env: Optional[Dict[str, str]] = None, which: Callable = shutil.which,
                 gi_ok: Callable = _gi_ok) -> Dict[str, Any]:
    env = os.environ if env is None else env
    wayland = bool(env.get("WAYLAND_DISPLAY")) or env.get("XDG_SESSION_TYPE") == "wayland"
    desk = (env.get("XDG_CURRENT_DESKTOP") or "").lower()
    if env.get("HYPRLAND_INSTANCE_SIGNATURE") and which("hyprctl"):
        return {"name": "hyprctl"}
    if wayland and "kde" in desk and which("kscreen-doctor"):
        return {"name": "kscreen-doctor"}
    if wayland and which("wlr-randr") and "gnome" not in desk:
        return {"name": "wlr-randr"}
    if not wayland and env.get("DISPLAY") and which("xrandr"):
        return {"name": "xrandr"}
    if wayland and "gnome" in desk:
        if gi_ok():
            return {"name": "mutter"}
        return {"name": None, "reason": "GNOME display control needs PyGObject (python3-gi); use GNOME Settings > Displays meanwhile."}
    if wayland:
        return {"name": None, "reason": "This Wayland compositor needs wlr-randr (wlroots compositors) or kscreen-doctor (KDE).",
                "setup": ["Install the package 'wlr-randr' with your package manager."]}
    return {"name": None, "reason": "No display tool found.",
            "setup": ["Install xrandr (Arch: xorg-xrandr, Debian/Ubuntu: x11-xserver-utils, Fedora: xrandr)."]}


# ---------------------------------------------------------------------------------------------------- parsers
def _mode(w, h, rate, cur=False) -> Dict[str, Any]:
    return {"w": int(w), "h": int(h), "rate": round(float(rate), 2), "current": bool(cur)}


def _finish(o: Dict[str, Any]) -> Dict[str, Any]:
    cur = next((m for m in o["modes"] if m["current"]), None)
    o["cur"] = cur
    return o


def parse_hyprctl(text: str) -> List[Dict[str, Any]]:
    outs = []
    for m in json.loads(text):
        if not isinstance(m, dict) or not _NAME.match(str(m.get("name", ""))):
            continue
        modes, seen = [], set()
        for s in m.get("availableModes", []):
            g = re.match(r"(\d+)x(\d+)@([\d.]+)", str(s))
            if g and (g.groups() not in seen):
                seen.add(g.groups())
                modes.append(_mode(*g.groups()))
        cw, ch, cr = m.get("width"), m.get("height"), round(float(m.get("refreshRate", 0)), 2)
        for md in modes:
            md["current"] = (md["w"], md["h"]) == (cw, ch) and abs(md["rate"] - cr) < 0.6
        outs.append(_finish({"name": m["name"], "label": str(m.get("description") or m["name"])[:60], "modes": modes,
                             "scale": float(m.get("scale", 1)), "rotation": _HYPR_T.get(int(m.get("transform", 0)), "normal"),
                             "x": int(m.get("x", 0)), "y": int(m.get("y", 0)), "enabled": not m.get("disabled")}))
    return outs


def parse_wlr(text: str) -> List[Dict[str, Any]]:
    outs = []
    for m in json.loads(text):
        if not isinstance(m, dict) or not _NAME.match(str(m.get("name", ""))):
            continue
        modes = [_mode(x["width"], x["height"], x["refresh"], x.get("current")) for x in m.get("modes", []) if isinstance(x, dict)]
        pos = m.get("position") or {}
        outs.append(_finish({"name": m["name"], "label": str(m.get("description") or m["name"])[:60], "modes": modes,
                             "scale": float(m.get("scale", 1)), "rotation": _WLR_T.get(str(m.get("transform", "normal")), "normal"),
                             "x": int(pos.get("x", 0)), "y": int(pos.get("y", 0)), "enabled": bool(m.get("enabled", True))}))
    return outs


def parse_kscreen(text: str) -> List[Dict[str, Any]]:
    outs = []
    for m in json.loads(text).get("outputs", []):
        if not isinstance(m, dict) or not _NAME.match(str(m.get("name", ""))):
            continue
        cur_id = m.get("currentModeId")
        modes = [_mode(x["size"]["width"], x["size"]["height"], x["refreshRate"], x.get("id") == cur_id)
                 for x in m.get("modes", []) if isinstance(x, dict) and "size" in x]
        pos = m.get("pos") or {}
        outs.append(_finish({"name": m["name"], "label": m["name"], "modes": modes, "scale": float(m.get("scale", 1)),
                             "rotation": _KDE_R.get(int(m.get("rotation", 1)), "normal"),
                             "x": int(pos.get("x", 0)), "y": int(pos.get("y", 0)), "enabled": bool(m.get("enabled", True))}))
    return outs


def parse_xrandr(text: str) -> List[Dict[str, Any]]:
    outs: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    for line in (text or "").splitlines():
        g = re.match(r"^(\S+) connected\b(.*)$", line)
        if g:
            if not _NAME.match(g.group(1)):
                cur = None
                continue
            rest = g.group(2)
            geo = re.search(r"(\d+)x(\d+)\+(\d+)\+(\d+)", rest)
            rot = re.search(r"\d+\+\d+ (left|right|inverted) \(", rest)
            cur = {"name": g.group(1), "label": g.group(1), "modes": [], "scale": 1.0, "rotation": rot.group(1) if rot else "normal",
                   "x": int(geo.group(3)) if geo else 0, "y": int(geo.group(4)) if geo else 0, "enabled": bool(geo)}
            outs.append(cur)
            continue
        if re.match(r"^\S", line):
            cur = None if "disconnected" in line or not line.startswith(" ") else cur
            continue
        mm = re.match(r"^\s+(\d+)x(\d+)i?\s+(.*)$", line)
        if cur is not None and mm:
            for tok in re.finditer(r"(\d+(?:\.\d+)?)([*+ ]{0,2})", mm.group(3)):
                cur["modes"].append(_mode(mm.group(1), mm.group(2), tok.group(1), "*" in tok.group(2)))
    return [_finish(o) for o in outs]



# ---------------------------------------------------------------------------------------------------- GNOME / Mutter
_MUT_T = {"normal": 0, "left": 1, "inverted": 2, "right": 3}
_MUT_R = {v: k for k, v in _MUT_T.items()}
_MUT = ("org.gnome.Mutter.DisplayConfig", "/org/gnome/Mutter/DisplayConfig", "org.gnome.Mutter.DisplayConfig")


def mutter_state() -> Any:
    """GetCurrentState as plain Python values: (serial, monitors, logical_monitors, props)."""
    from gi.repository import Gio
    bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    return bus.call_sync(_MUT[0], _MUT[1], _MUT[2], "GetCurrentState", None, None, Gio.DBusCallFlags.NONE, 5000, None).unpack()


def parse_mutter(state: Any) -> List[Dict[str, Any]]:
    serial, monitors, logicals, _props = state
    lay = {}
    for lx, ly, lscale, ltr, _prim, mons, _p in logicals:
        for m in mons:
            lay[m[0]] = (lx, ly, lscale, ltr)
    outs = []
    for (conn, vendor, product, _ser), modes, mprops in monitors:
        if not _NAME.match(str(conn)):
            continue
        ms, scales = [], set()
        for mid, w, h, rate, _pref, supp, mp in modes:
            ms.append(_mode(w, h, rate, bool(mp.get("is-current"))))
            ms[-1]["id"] = mid
            scales |= set(supp)
        x, y, sc, tr = lay.get(conn, (0, 0, 1.0, 0))
        outs.append(_finish({"name": conn, "label": f"{vendor} {product}".strip()[:60] or conn, "modes": ms, "scale": float(sc),
                             "scales": sorted(scales) or [1.0], "rotation": _MUT_R.get(int(tr), "normal"), "x": int(x), "y": int(y),
                             "enabled": conn in lay}))
    return outs


def mutter_config(state: Any, change: Dict[str, Any]) -> Tuple[int, list]:
    """Rebuild the full logical-monitor list from the current state with one connector changed. Returns (serial, logicals)."""
    serial, monitors, logicals, _props = state
    modes = {m[0][0]: m[1] for m in monitors}
    conn = change["name"]
    if conn not in modes:
        raise ValueError(f"unknown output {conn}")
    want = [m for m in modes[conn] if (m[1], m[2]) == (change["w"], change["h"])]
    if not want:
        raise ValueError("that resolution is not offered by this screen")
    best = min(want, key=lambda m: abs(m[3] - change["rate"]))
    if change["scale"] not in set(best[5]):
        raise ValueError(f"scale {change['scale']:g} is not supported at this resolution (supported: "
                         + ", ".join(f"{x:g}" for x in sorted(best[5])) + ")")
    out = []
    for x, y, scale, tr, prim, mons, props in logicals:
        cfg = []
        for m in mons:
            cur = next((md for md in modes[m[0]] if md[6].get("is-current")), None)
            cfg.append((m[0], best[0] if m[0] == conn else (cur[0] if cur else modes[m[0]][0][0]), {}))
        if conn in [m[0] for m in mons]:
            scale, tr = change["scale"], _MUT_T[change["rotation"]]
        out.append((x, y, float(scale), int(tr), bool(prim), cfg))
    return serial, out


def mutter_apply(change: Dict[str, Any]) -> Tuple[int, str, str]:
    try:
        from gi.repository import Gio, GLib
        state = mutter_state()
        serial, logicals = mutter_config(state, change)
        params = GLib.Variant("(uua(iiduba(ssa{sv}))a{sv})", (serial, 2, logicals, {}))
        bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        bus.call_sync(_MUT[0], _MUT[1], _MUT[2], "ApplyMonitorsConfig", params, None, Gio.DBusCallFlags.NONE, 8000, None)
        return 0, "", ""
    except Exception as exc:          # D-Bus refusals arrive as GLib.Error; the message is the useful part
        return 1, "", str(exc)[:200]


# ---------------------------------------------------------------------------------------------------- external monitors (DDC/CI)
def parse_ddc_detect(text: str) -> List[Dict[str, Any]]:
    out = []
    for block in re.split(r"\n(?=Display \d+)", text or ""):
        m = re.match(r"Display (\d+)", block)
        if not m:
            continue
        mon = re.search(r"Monitor:\s*(\S.*)", block)
        out.append({"id": int(m.group(1)), "label": re.sub(r"[\x00-\x1f]", "", mon.group(1))[:60] if mon else f"Display {m.group(1)}"})
    return out


def parse_vcp10(text: str) -> Optional[Tuple[int, int]]:
    m = re.search(r"VCP 10 C (\d+) (\d+)", text or "")
    if m:
        return int(m.group(1)), int(m.group(2))
    m = re.search(r"current value\s*=\s*(\d+),\s*max value\s*=\s*(\d+)", text or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def ddc_setup_hint(root="/", which: Callable = shutil.which) -> List[str]:
    if not which("ddcutil"):
        return ["Install 'ddcutil' (Arch: ddcutil, Debian/Ubuntu: ddcutil, Fedora: ddcutil) to control external monitor brightness."]
    dev = Path(root, "dev")
    if not (dev.is_dir() and list(dev.glob("i2c-*"))):
        return ["Load the i2c driver:  sudo modprobe i2c-dev   (the installer makes this permanent)"]
    return []


def ddc_detect(runner: Optional[Callable] = None, which: Callable = shutil.which) -> Dict[str, Any]:
    """Slow (seconds), so the page runs it only when asked."""
    if not which("ddcutil"):
        return {"monitors": [], "detail": "ddcutil is not installed.", "setup": ddc_setup_hint(which=which)}
    rc, text, err = run(["ddcutil", "detect", "--brief"], 30, runner)
    mons = parse_ddc_detect(text) if rc == 0 else []
    for m in mons:
        v = parse_vcp10(run(["ddcutil", "--display", str(m["id"]), "getvcp", "10", "--brief"], 15, runner)[1])
        m["cur"], m["max"] = (v if v else (None, None))
    mons = [m for m in mons if m.get("max")]
    detail = "" if mons else ("No monitor answered DDC/CI. " + ((err.strip().splitlines() or [""])[0][:120]))
    return {"monitors": mons, "detail": detail, "setup": [] if mons else ddc_setup_hint(which=which)}


def ddc_set_argv(mon: Dict[str, Any], pct) -> List[str]:
    return ["ddcutil", "--display", str(int(mon["id"])), "setvcp", "10", str(max(0, min(int(mon["max"]), round(int(mon["max"]) * float(pct) / 100))))]


def list_outputs(env: Optional[Dict[str, str]] = None, runner: Optional[Callable] = None,
                 which: Callable = shutil.which, root="/", mutter: Optional[Callable] = None,
                 gi_ok: Callable = _gi_ok) -> Dict[str, Any]:
    be = pick_backend(env, which, gi_ok)
    res: Dict[str, Any] = {"backend": be["name"], "outputs": [], "detail": be.get("reason", ""), "setup": be.get("setup", []),
                           "backlights": backlights(root)}
    cmd = {"hyprctl": (["hyprctl", "monitors", "all", "-j"], parse_hyprctl), "wlr-randr": (["wlr-randr", "--json"], parse_wlr),
           "kscreen-doctor": (["kscreen-doctor", "-j"], parse_kscreen), "xrandr": (["xrandr", "--query"], parse_xrandr)}.get(be["name"])
    if be["name"] == "mutter":
        try:
            res["outputs"] = [o for o in parse_mutter((mutter or mutter_state)()) if o["modes"]]
        except Exception as exc:
            res["detail"] = f"GNOME display service did not answer: {str(exc)[:140]}"
    elif cmd:
        rc, text, err = run(cmd[0], 8, runner)
        if rc != 0:
            res["detail"] = f"{be['name']} failed: " + ((err.strip().splitlines() or ["no answer"])[0][:160])
        else:
            try:
                res["outputs"] = [o for o in cmd[1](text) if o["modes"]]
            except (ValueError, KeyError, TypeError) as exc:
                res["detail"] = f"Could not read {be['name']} output ({type(exc).__name__})."
    return res


# ---------------------------------------------------------------------------------------------------- change argv
def apply_argv(backend: str, out: Dict[str, Any], w: int, h: int, rate: float, scale: float, rotation: str) -> List[str]:
    name = safe_name(out["name"])
    w, h, rate, scale = int(w), int(h), float(rate), float(scale)
    if rotation not in ROTATIONS or not (0.5 <= scale <= 4):
        raise ValueError("bad rotation or scale")
    r = f"{rate:g}"
    if backend == "hyprctl":
        t = {v: k for k, v in _HYPR_T.items()}[rotation]
        return ["hyprctl", "keyword", "monitor", f"{name},{w}x{h}@{r},{out.get('x', 0)}x{out.get('y', 0)},{scale:g},transform,{t}"]
    if backend == "wlr-randr":
        t = {v: k for k, v in _WLR_T.items()}[rotation]
        return ["wlr-randr", "--output", name, "--mode", f"{w}x{h}@{r}", "--scale", f"{scale:g}", "--transform", t]
    if backend == "kscreen-doctor":
        return ["kscreen-doctor", f"output.{name}.mode.{w}x{h}@{round(rate)}", f"output.{name}.scale.{scale:g}",
                f"output.{name}.rotation.{rotation}"]
    if backend == "xrandr":
        return ["xrandr", "--output", name, "--mode", f"{w}x{h}", "--rate", r, "--rotate", rotation]
    if backend == "mutter":
        return ["@mutter", json.dumps({"name": name, "w": w, "h": h, "rate": rate, "scale": scale, "rotation": rotation})]
    raise ValueError("no display backend")


def current_argv(backend: str, out: Dict[str, Any]) -> List[str]:
    cur = out["cur"] or max(out["modes"], key=lambda m: m["w"] * m["h"])
    return apply_argv(backend, out, cur["w"], cur["h"], cur["rate"], out.get("scale", 1.0), out.get("rotation", "normal"))


def command_ok(backend: str, rc: int, out: str, err: str) -> Tuple[bool, str]:
    """Did the display tool really accept the change? hyprctl and kscreen-doctor can exit 0 and still print an error."""
    text = ((out or "") + "\n" + (err or "")).strip()
    first = (text.splitlines() or [""])[0][:160]
    if rc != 0:
        return False, first or f"exit code {rc}"
    if backend == "hyprctl":
        o = (out or "").strip()
        if o and not o.lower().startswith("ok"):
            return False, o.splitlines()[0][:160]
    if backend == "kscreen-doctor" and re.search(r"(?i)\b(error|invalid|could not|failed|not found|unknown)\b", text):
        return False, first
    return True, ""


def verify(info: Dict[str, Any], name: str, w: int, h: int) -> Optional[bool]:
    """After a change: True = the output now runs that size, False = it does not, None = cannot tell (output not found)."""
    for o in info.get("outputs") or []:
        if o.get("name") == name:
            cur = o.get("cur")
            if not cur:
                return None
            return (cur["w"], cur["h"]) in ((w, h), (h, w))          # a rotated output may report the swapped size
    return None


def resolutions(out: Dict[str, Any]) -> List[Tuple[int, int]]:
    return sorted({(m["w"], m["h"]) for m in out["modes"]}, key=lambda s: -s[0] * s[1])


def rates(out: Dict[str, Any], size: Tuple[int, int]) -> List[float]:
    return sorted({m["rate"] for m in out["modes"] if (m["w"], m["h"]) == tuple(size)}, reverse=True)


def main() -> int:
    print(json.dumps(list_outputs(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
