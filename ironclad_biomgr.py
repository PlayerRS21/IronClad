#!/usr/bin/env python3
"""Biometrics management: fingerprint (fprintd) and face (Howdy) for sudo and login (new in v12.19). No GTK.

Works on any Linux: nothing is tied to a laptop maker. What it does, and who does it:
  * Fingerprint enrol / list / delete / verify: fprintd's own tools, run as YOU (no root).
  * Face add / remove / list / camera: Howdy, run as root through ironclad_core's validated plan (op "howdy").
  * "Use for sudo" and "Use for login": a distro tool when one exists (pam-auth-update on Debian/Ubuntu, authselect on
    Fedora/RHEL); otherwise ONE marked `auth sufficient` line in the PAM service files, through the validated op "pam".
    The password always stays as the fallback.
Nothing here runs a plan; every function either reads, builds a plan, or runs a user-level tool.
"""
from __future__ import annotations

import configparser
import getpass
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import ironclad_core as core

PRESENT, ABSENT, UNKNOWN = "PRESENT", "ABSENT", "UNKNOWN"
MODULES = ("fprintd", "howdy")
FINGERS = tuple(f"{side}-{name}" for side in ("right", "left")
                for name in ("index-finger", "middle-finger", "ring-finger", "little-finger", "thumb"))
IR_FORMATS = ("GREY", "Y8", "Y16", "Y8I", "Z16", "Y10")
_FINGER_RE = re.compile(r"((?:left|right)-(?:thumb|index-finger|middle-finger|ring-finger|little-finger))")


def current_user() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return os.environ.get("USER", "")


def _read(path, default="", limit=65536) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(limit).strip()
    except (OSError, ValueError, TypeError):
        return default


def run(argv: Sequence[str], timeout: float = 30, runner: Optional[Callable] = None) -> Tuple[int, str, str]:
    """(returncode, stdout, stderr). Never raises: a missing tool is (127, '', 'name not installed')."""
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


# =========================================================================== #
# Fingerprint (fprintd, as the user)
# =========================================================================== #
def parse_fingers(text: str) -> List[str]:
    """Enrolled finger names from `fprintd-list USER` output (order kept, no duplicates)."""
    return list(dict.fromkeys(_FINGER_RE.findall(text or "")))


def fp_available(which: Callable = shutil.which) -> bool:
    return bool(which("fprintd-list") and which("fprintd-enroll"))


def fp_list(user: str, runner: Optional[Callable] = None) -> Dict[str, Any]:
    rc, out, err = run(["fprintd-list", user], 15, runner)
    if rc != 0 and not out.strip():
        return {"ok": False, "fingers": [], "detail": (err.strip().splitlines() or ["fprintd-list failed"])[0][:200]}
    return {"ok": True, "fingers": parse_fingers(out), "detail": ""}


def fp_enroll_argv(user: str, finger: str) -> List[str]:
    if finger not in FINGERS:
        raise ValueError(f"unknown finger {finger!r}")
    return ["fprintd-enroll", "-f", finger, user]


def fp_delete_argv(user: str, finger: Optional[str] = None) -> List[str]:
    if finger is None:
        return ["fprintd-delete", user]
    if finger not in FINGERS:
        raise ValueError(f"unknown finger {finger!r}")
    return ["fprintd-delete", user, "--finger", finger]


def fp_verify_argv(user: str, finger: Optional[str] = None) -> List[str]:
    return ["fprintd-verify", user] + (["-f", finger] if finger in FINGERS else [])


_ENROLL_TEXT = {
    "enroll-stage-passed": "Good scan. Lift your finger and touch the reader again.",
    "enroll-remove-and-retry": "Lift your finger and try again.",
    "enroll-retry-scan": "The scan was not clear. Try again.",
    "enroll-swipe-too-short": "Swipe was too short. Swipe the whole finger.",
    "enroll-finger-not-centered": "Centre your finger on the reader.",
    "enroll-data-full": "The reader's storage is full. Delete an old print first.",
    "enroll-duplicate": "That finger is already enrolled.",
    "enroll-completed": "Enrolment finished.",
    "enroll-failed": "Enrolment failed.",
    "enroll-disconnected": "The reader was disconnected.",
    "enroll-unknown-error": "The reader reported an unknown error.",
}


def enroll_progress(line: str) -> Optional[Tuple[str, str, bool]]:
    """('code', 'message for the user', finished) for one output line of fprintd-enroll, or None."""
    m = re.search(r"Enroll result:\s*([a-z\-]+)", line or "")
    if not m:
        return None
    code = m.group(1)
    return code, _ENROLL_TEXT.get(code, code.replace("-", " ")), code in (
        "enroll-completed", "enroll-failed", "enroll-disconnected", "enroll-data-full", "enroll-unknown-error",
        "enroll-duplicate")


def parse_verify(text: str) -> Tuple[bool, str]:
    m = re.search(r"Verify result:\s*([a-z\-]+)", text or "")
    code = m.group(1) if m else ""
    return code == "verify-match", {"verify-match": "Match: the fingerprint works.",
                                    "verify-no-match": "No match.", "verify-unknown-error": "Reader error."}.get(
        code, "No result from the reader." if not code else code.replace("-", " "))


# =========================================================================== #
# PAM state (read-only; /etc/pam.d is world-readable) and plans
# =========================================================================== #
def _strip(line: str) -> str:
    return line.split("#", 1)[0].strip()


def pam_effective(service: str, so: str, root="/", _seen: Optional[set] = None) -> Tuple[bool, bool]:
    """(module is in this service's auth stack, it is our own marked line). Follows @include / include / substack."""
    seen = _seen if _seen is not None else set()
    if service in seen or len(seen) > 12:
        return False, False
    seen.add(service)
    text = ""
    for d in ("etc/pam.d", "usr/lib/pam.d", "usr/etc/pam.d"):          # /etc overrides the vendor default
        if (Path(root) / d / service).is_file():
            text = _read(Path(root) / d / service)
            break
    found = ours = False
    for raw in text.splitlines():
        line = _strip(raw)
        if not line:
            continue
        parts = line.split()
        target = None
        if parts[0] == "@include" and len(parts) > 1:
            target = parts[1]
        elif parts[0].lstrip("-") == "auth" and len(parts) > 2:
            if parts[2] in ("include", "substack") and len(parts) > 3:
                target = parts[3]
            elif so in parts:
                found = True
                ours = ours or core.PAM_MARK in raw
        if target:
            f, o = pam_effective(target, so, root, seen)
            found, ours = found or f, ours or o
    return found, ours


def _pam_exists(service: str, root="/") -> bool:
    return any((Path(root) / d / service).exists() for d in ("etc/pam.d", "usr/lib/pam.d", "usr/etc/pam.d"))


def pam_status(root="/") -> Dict[str, Any]:
    """{module: {"sudo": bool, "login": bool, "sudo_ours": bool, "login_services": [...], "installed": bool}}"""
    out: Dict[str, Any] = {}
    for module, so in core.PAM_MODULES.items():
        sudo_on = sudo_ours = login_on = False
        services = []
        for svc in core.PAM_SERVICES["sudo"]:
            if _pam_exists(svc, root):
                f, o = pam_effective(svc, so, root)
                sudo_on, sudo_ours = sudo_on or f, sudo_ours or o
        for svc in core.PAM_SERVICES["login"]:
            if _pam_exists(svc, root):
                f, _o = pam_effective(svc, so, root)
                if f:
                    services.append(svc)
        login_on = bool(services)
        dirs = [Path(root) / d for d in ("lib/security", "lib64/security", "usr/lib/security", "usr/lib64/security")]
        for base in ("lib", "usr/lib"):
            try:
                dirs += list((Path(root) / base).glob("*/security"))
            except OSError:
                pass
        out[module] = {"sudo": sudo_on, "sudo_ours": sudo_ours, "login": login_on, "login_services": services,
                       "installed": any((d / so).is_file() for d in dirs)}
    return out


def mechanism(module: str, which: Callable = shutil.which, root="/", runner: Optional[Callable] = None) -> Optional[str]:
    """The distro's own tool that switches this module on for the whole login stack, or None (then edit PAM lines)."""
    if module == "fprintd" and which("authselect") and run(["authselect", "current"], 10, runner)[0] == 0:
        return "authselect"
    if which("pam-auth-update") and (Path(root) / "usr/share/pam-configs" / module).is_file():
        return "pam-auth-update"
    return None


def pam_action(module: str, target: str, enable: bool) -> dict:
    return core._a("pam", module=module, target=target, enable=bool(enable))


def plan_pam(module: str, target: str, enable: bool, status: Dict[str, Any], tool: Optional[str]) -> list:
    """Plan to turn `module` on/off for 'sudo' or 'login'. `tool` comes from mechanism()."""
    if module not in MODULES or target not in ("sudo", "login"):
        raise ValueError("unknown biometric setting")
    s = status.get(module, {})
    if target == "sudo":
        if enable and s.get("sudo") and not s.get("sudo_ours"):
            return []                                    # already covered by the system-wide setting
        return [pam_action(module, "sudo", enable)]
    if not tool:
        return [pam_action(module, "login", enable)]
    argv = {"authselect": ["authselect", "enable-feature" if enable else "disable-feature", "with-fingerprint"],
            "pam-auth-update": ["pam-auth-update", "--enable" if enable else "--disable", module]}[tool]
    plan = [pam_action(module, "sudo", False)] if (enable and s.get("sudo_ours")) else []   # avoid a double prompt
    return plan + [core.a_run(argv)]


# =========================================================================== #
# Face (Howdy, as root through the plan system)
# =========================================================================== #
def howdy_installed(which: Callable = shutil.which, root="/") -> bool:
    return bool(which("howdy")) and (Path(root) / "etc/howdy/config.ini").is_file()


def camera_is_ir(formats_text: str, name: str = "") -> Optional[bool]:
    """True when the camera streams a grey/depth format (the IR sensor). Falls back to the name; None = cannot tell."""
    if formats_text and re.search(r"\b(" + "|".join(IR_FORMATS) + r")\b", formats_text):
        return True
    if formats_text and re.search(r"\b(MJPG|YUYV|NV12|H264)\b", formats_text):
        return False
    if re.search(r"\b(ir|infrared|infra-red)\b|\bIR camera", name or "", re.I):
        return True
    return None


def cameras(root="/", runner: Optional[Callable] = None, which: Callable = shutil.which) -> List[Dict[str, Any]]:
    """Capture cameras from sysfs (metadata nodes are skipped). Uses v4l2-ctl, when present, to tell IR from colour."""
    out = []
    base = Path(root) / "sys/class/video4linux"
    try:
        nodes = sorted((p for p in base.glob("video[0-9]*")), key=lambda p: int(re.sub(r"\D", "", p.name) or 0))
    except OSError:
        nodes = []
    for node in nodes:
        if _read(node / "index") not in ("", "0"):
            continue                                     # metadata node of the same camera
        dev = "/dev/" + node.name
        name = _read(node / "name") or node.name
        fmts = ""
        if which("v4l2-ctl"):
            rc, text, _e = run(["v4l2-ctl", "-d", dev, "--list-formats"], 6, runner)
            fmts = text if rc == 0 else ""
        out.append({"dev": dev, "stable": stable_device(dev, root), "name": name[:60], "ir": camera_is_ir(fmts, name),
                    "formats": fmts[:300]})
    return out


def stable_device(dev: str, root="/") -> str:
    """A /dev/v4l/by-path (or by-id) name for the capture node `dev`, which survives reboots; `dev` itself if none exists.
    /dev/videoN numbers can swap between the colour and the IR camera after a reboot or suspend."""
    try:
        real = os.path.realpath(dev)
        for sub in ("by-path", "by-id"):
            for link in sorted(Path(root, "dev/v4l", sub).glob("*-video-index0")):
                if os.path.realpath(link) == real:
                    return "/dev/v4l/" + sub + "/" + link.name
    except OSError:
        pass
    return dev


def same_device(a: Optional[str], b: Optional[str]) -> bool:
    try:
        return bool(a and b) and os.path.realpath(a) == os.path.realpath(b)
    except OSError:
        return a == b


def ir_emitter_hint(which: Callable = shutil.which) -> str:
    """Many IR cameras (ThinkPad, Dell, HP...) open fine but their emitter stays off until configured once."""
    if which("linux-enable-ir-emitter"):
        return ("If no red emitter light shows when Howdy runs, configure it once:  sudo linux-enable-ir-emitter configure")
    return ("The IR camera also needs its emitter switched on (a dim red light while it is in use). Install "
            "'linux-enable-ir-emitter' (Arch AUR, Fedora/Debian/Ubuntu packages or github.com/EmixamPP/linux-enable-ir-emitter) "
            "and run:  sudo linux-enable-ir-emitter configure")


_TERMS = (("kitty", ["kitty"]), ("foot", ["foot"]), ("alacritty", ["alacritty", "-e"]), ("wezterm", ["wezterm", "start", "--"]),
          ("gnome-terminal", ["gnome-terminal", "--"]), ("kgx", ["kgx", "-e"]), ("konsole", ["konsole", "-e"]),
          ("xfce4-terminal", ["xfce4-terminal", "-x"]), ("tilix", ["tilix", "-e"]), ("terminator", ["terminator", "-x"]),
          ("lxterminal", ["lxterminal", "-e"]), ("x-terminal-emulator", ["x-terminal-emulator", "-e"]), ("xterm", ["xterm", "-e"]))


def emitter_setup_argv(which: Callable = shutil.which) -> Optional[List[str]]:
    """argv that opens a terminal running the one-time IR emitter setup (needs sudo, so it must be a real terminal); None if impossible."""
    if not which("linux-enable-ir-emitter"):
        return None
    script = "sudo linux-enable-ir-emitter configure; echo; read -r -p 'Press Enter to close' _"
    for exe, prefix in _TERMS:
        if which(exe):
            return prefix + ["sh", "-c", script]
    return None


def howdy_config(root="/") -> Dict[str, Any]:
    cp = configparser.ConfigParser(strict=False, interpolation=None)
    try:
        cp.read_string(_read(Path(root) / "etc/howdy/config.ini"))
        return {"device_path": cp.get("video", "device_path", fallback="").strip() or None}
    except configparser.Error:
        return {"device_path": None}


def parse_models(text: str) -> List[Dict[str, str]]:
    return [{"id": m.group(1), "date": m.group(2), "label": m.group(3).strip()}
            for m in re.finditer(r"^\s*(\d+)\s+(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})\s+(.*)$", text or "", re.M)]


def howdy_action(kind: str, user: str, **kw) -> dict:
    return core._a("howdy", kind=kind, user=user, **kw)


def plan_face_add(user: str) -> list:
    """Add a model, then list models in the SAME plan (one authentication)."""
    return [howdy_action("add", user), howdy_action("list", user)]


def plan_face_remove(user: str, model_id) -> list:
    return [howdy_action("remove", user, id=str(int(model_id))), howdy_action("list", user)]


def plan_face_clear(user: str) -> list:
    return [howdy_action("clear", user), howdy_action("list", user)]


def plan_face_camera(user: str, device: str) -> list:
    return [howdy_action("camera", user, device=device)]


def outputs_text(result: Any, kind: str) -> str:
    for o in (result or {}).get("outputs", []) if isinstance(result, dict) else []:
        if isinstance(o, dict) and o.get("howdy") == kind:
            return str(o.get("text", ""))
    return ""


# =========================================================================== #
# Install hints (shown by the page and by install.sh)
# =========================================================================== #
def _pm(which: Callable) -> str:
    return next((pm for pm in ("apt-get", "dnf", "yum", "pacman", "zypper", "apk", "xbps-install", "emerge") if which(pm)), "")


def fprintd_setup(which: Callable = shutil.which) -> List[str]:
    cmd = {"apt-get": "sudo apt install fprintd libpam-fprintd", "dnf": "sudo dnf install fprintd fprintd-pam",
           "yum": "sudo yum install fprintd fprintd-pam", "pacman": "sudo pacman -S --needed fprintd",
           "zypper": "sudo zypper install fprintd fprintd-pam", "apk": "sudo apk add fprintd fprintd-pam",
           "xbps-install": "sudo xbps-install fprintd", "emerge": "sudo emerge sys-auth/fprintd"}.get(_pm(which))
    return [cmd] if cmd else ["Install fprintd and its PAM module with your package manager."]


def howdy_setup(which: Callable = shutil.which) -> List[str]:
    """Howdy is not in the main repositories of most distributions, so this only points to the maintained sources."""
    lines = {"pacman": "yay -S howdy-bin    (AUR)", "dnf": "sudo dnf copr enable principis/howdy && sudo dnf install howdy",
             "apt-get": "download the .deb from https://github.com/boltgolt/howdy/releases (or the packaging your distribution provides)",
             "zypper": "build from https://github.com/boltgolt/howdy (see its INSTALL guide)"}.get(
        _pm(which), "see https://github.com/boltgolt/howdy for your distribution")
    return [lines, "Face unlock works best with an infrared camera; a normal webcam is easy to fool with a photo."]


def fingerprint_status(user: Optional[str] = None, root="/", runner: Optional[Callable] = None) -> Dict[str, Any]:
    user = user or current_user()
    out: Dict[str, Any] = {"user": user, "available": fp_available(), "reader": UNKNOWN, "reader_detail": "",
                           "fingers": [], "list_error": "", "pam": pam_status(root).get("fprintd", {}),
                           "tool": None, "setup": []}
    try:
        import ironclad_bio
        inv = ironclad_bio.fingerprint_inventory()
        out["reader"] = inv.get("state", UNKNOWN) if isinstance(inv, dict) else UNKNOWN
        out["reader_detail"] = str((inv or {}).get("reason", ""))[:200] if isinstance(inv, dict) else ""
    except Exception as exc:
        out["reader_detail"] = f"reader detection failed: {type(exc).__name__}"
    if out["available"]:
        res = fp_list(user, runner=runner)
        out["fingers"], out["list_error"] = res["fingers"], res["detail"]
        out["tool"] = mechanism("fprintd", root=root, runner=runner)
    else:
        out["setup"] = fprintd_setup()
    return out


def face_status(user: Optional[str] = None, root="/", runner: Optional[Callable] = None) -> Dict[str, Any]:
    user = user or current_user()
    cams = cameras(root, runner)
    cfg = howdy_config(root)
    return {"user": user, "installed": howdy_installed(root=root), "cameras": cams, "device_path": cfg["device_path"],
            "pam": pam_status(root).get("howdy", {}), "tool": mechanism("howdy", root=root, runner=runner),
            "setup": [] if howdy_installed(root=root) else howdy_setup(),
            "has_ir": any(c["ir"] for c in cams)}
