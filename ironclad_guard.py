#!/usr/bin/env python3
"""
ironclad_guard.py  -  threat detection for IRONCLAD

WHAT IS HERE
  1. analyze_text()   : rules that recognise dangerous shell commands (used for the clipboard AND files)
  2. ClipboardGuard   : holds back dangerous clipboard text until you authenticate
  3. Scanner          : low-priority, throttled scan of persistence points, risky locations and scripts
  4. Quarantine       : reversible isolation of a file (never deletes; everything can be restored)
  5. authenticate     : fingerprint if available, otherwise password (polkit does both for us)

HONEST LIMITS (please read)
  * This is a HEURISTIC scanner, not an antivirus engine. It finds suspicious places and commands.
    It cannot recognise unknown malware inside compiled programs. If ClamAV is installed we can
    drive it for signature scans (the "ClamAV" button); we do not bundle signatures.
  * Nothing here can stop a program from executing: that needs kernel hooks (fanotify) and a root
    daemon, which is heavy and risky on old laptops. Instead we protect the places where code
    most often sneaks in: the clipboard, startup files, temp folders and downloaded scripts.
  * Quarantine only moves files YOU own. System files are reported, never touched.
"""
import glob
import hashlib
import json
import logging
import os
import re
import shutil
import secrets
import stat
import subprocess
import threading
import time
from pathlib import Path

import ironclad_core as core
from ironclad_core import read

HOME = Path.home()
DATA_DIR = Path(os.environ.get("XDG_DATA_HOME", HOME / ".local/share")) / "ironclad"
CONFIG_DIR = Path(os.environ.get("XDG_CONFIG_HOME", HOME / ".config")) / "ironclad"
QUARANTINE_DIR = DATA_DIR / "quarantine"
QUARANTINE_INDEX = QUARANTINE_DIR / "index.json"
IGNORE_FILE = CONFIG_DIR / "ignore.json"
BLOCKLIST_FILE = CONFIG_DIR / "blocklist.sha256"     # optional: one SHA-256 per line

SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1}

# ==========================================================================
# 1. RULES  (id, severity, regex, plain-language reason)
# ==========================================================================
RULES = [
    ("pipe-to-shell", "high", r"\b(?:curl|wget|fetch)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b",
     "Downloads code from the internet and runs it immediately, without letting you read it."),
    ("base64-exec", "high", r"base64\s+(?:-d|--decode)[^\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b",
     "Decodes hidden text and executes it. Attackers use this to disguise what a command really does."),
    ("eval-download", "high", r"\beval\s*[\"'(]*\s*\$\(\s*(?:curl|wget)",
     "Runs whatever a remote server sends back."),
    ("reverse-shell", "high",
     r"(?:/dev/tcp/|\bnc(?:at)?\b[^\n]*\s-e\s|\bbash\s+-i\s*>&|mkfifo[^\n]*\bnc\b|socat[^\n]*exec:)",
     "Opens a remote-control shell so an attacker can use this computer."),
    ("python-remote-exec", "high",
     r"python[23]?\s+-c\s+[\"'][^\n]*(?:socket|urllib|requests)[^\n]*(?:exec|subprocess|os\.system)",
     "A one-line Python program that connects out and executes commands."),
    ("destructive-rm", "high",
     r"\brm\s+(?:-[A-Za-z]+\s+)*-[A-Za-z]*[rR][A-Za-z]*\s+(?:-[A-Za-z]+\s+)*(?:--no-preserve-root\s+)?(?:/|~|\$HOME)(?:/?\*)?(?:\s|$)",
     "Recursively deletes your entire system or home folder."),
    ("fork-bomb", "high", r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:",
     "A fork bomb: it freezes the computer by spawning processes endlessly."),
    ("disk-wipe", "high",
     r"\b(?:dd\s+[^\n]*of=/dev/(?:sd|nvme|hd|mmcblk)|mkfs(?:\.\w+)?\s+/dev/|shred\s+[^\n]*/dev/)",
     "Overwrites or formats a whole disk."),
    ("crypto-miner", "high", r"(?:xmrig|stratum\+tcp|minerd\b|cpuminer)",
     "Mining software that secretly uses your CPU to earn money for someone else."),
    ("persistence", "medium",
     r"(?:>>\s*~?/?[^\n]*(?:\.bashrc|\.zshrc|\.profile|authorized_keys)|crontab\s+-\s*$|/etc/cron\.)",
     "Changes startup files or schedules so the code keeps coming back."),
    ("raw-ip-download", "medium", r"\b(?:curl|wget)\b[^\n]*https?://\d{1,3}(?:\.\d{1,3}){3}",
     "Downloads from a bare IP address instead of a named website (typical of throw-away malware servers)."),
    ("chmod-777-root", "medium", r"chmod\s+-R\s+777\s+/(?:\s|$)", "Makes the whole system writable by everyone."),
]
COMPILED = [(i, sev, re.compile(rx, re.I | re.M), why) for i, sev, rx, why in RULES]
HIDDEN_RE = re.compile("[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
COMMANDY = re.compile(r"\b(?:sudo|curl|wget|chmod|rm|sh|bash|python3?)\b")


def analyze_text(text: str, clipboard: bool = False) -> list:
    """Return a list of {id, severity, why}. Empty list = nothing suspicious found."""
    found = [{"id": i, "severity": sev, "why": why} for i, sev, rx, why in COMPILED if rx.search(text)]
    if clipboard:
        if HIDDEN_RE.search(text):
            found.append({"id": "hidden-characters", "severity": "medium",
                          "why": "Contains invisible characters, so what you see is not what you paste."})
        if "\n" in text.strip() and COMMANDY.search(text):
            found.append({"id": "multi-line-command", "severity": "medium",
                          "why": "Several command lines at once: a terminal runs them the moment you paste."})
    return found


def verdict(findings: list) -> str:
    if any(f["severity"] == "high" for f in findings):
        return "high"
    return "medium" if findings else "clean"


# ==========================================================================
# 2. AUTHENTICATION GATE: fingerprint if present, otherwise password
# ==========================================================================
def fingerprint_enrolled() -> bool:
    if not (shutil.which("fprintd-list") and shutil.which("fprintd-verify")):
        return False
    try:
        out = subprocess.run(["fprintd-list", os.environ.get("USER", "")], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return re.search(r"#\d+:|-finger", out) is not None


def auth_method(broker) -> str:
    """
    'root'        - already root, nothing to ask
    'polkit'      - a polkit agent is running: IT asks for fingerprint or password, whatever your PAM setup uses
    'fingerprint' - no agent, but a fingerprint is enrolled: try it first, password is the fallback
    'password'    - last resort
    """
    if broker.method() == "root":
        return "root"
    if broker.polkit_verify_available():
        return "polkit"
    return "fingerprint" if fingerprint_enrolled() else "password"


def run_auth(method: str, broker) -> bool:
    """Blocking, non-interactive part. Call from a worker thread. Returns True if identity confirmed."""
    if method == "root":
        return True
    if method == "polkit":
        return broker.polkit_verify()
    if method == "fingerprint":
        try:
            return subprocess.run(["fprintd-verify"], capture_output=True, timeout=25).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False
    return False


def verify_password(pw: str) -> bool:
    """Check YOUR password with sudo (-k forgets any cached ticket so a cached login cannot bypass this)."""
    if not shutil.which("sudo"):
        return False
    try:
        res = subprocess.run(["sudo", "-S", "-k", "-v", "-p", ""], input=pw + "\n", capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return False
    return res.returncode == 0


# ==========================================================================
# 3. CLIPBOARD
# ==========================================================================
class ClipboardGuard:
    """Pure logic (no GUI). The GUI feeds it clipboard text every ~2 s while the guard is switched on."""

    def __init__(self):
        self._last = None
        self.held_text = None      # the blocked text, kept ONLY in memory
        self.held_findings = []

    def inspect(self, text):
        """Returns None if unchanged/empty/clean, else {'verdict','findings','text'}."""
        if not text:
            self._last = None      # clipboard is empty again: copying the same text later must be re-checked
            return None
        if text == self._last:
            return None
        self._last = text
        findings = analyze_text(text, clipboard=True)
        if not findings:
            return None
        v = verdict(findings)
        if v == "high":
            self.held_text, self.held_findings = text, findings
        return {"verdict": v, "findings": findings, "text": text}

    def release(self):
        text, self.held_text, self.held_findings = self.held_text, None, []
        self._last = text
        return text


def read_clipboard_external():
    """Fallback readers for setups where Tk cannot see the clipboard (some pure-Wayland sessions)."""
    for cmd in (["wl-paste", "-n"], ["xclip", "-selection", "clipboard", "-o"], ["xsel", "-ob"]):
        if shutil.which(cmd[0]):
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=1.5)
                if res.returncode == 0:
                    return res.stdout
            except (OSError, subprocess.SubprocessError):
                continue
    return ""


def clear_clipboard_external():
    for cmd in (["wl-copy", "--clear"], ["xclip", "-selection", "clipboard", "-i", "/dev/null"]):
        if shutil.which(cmd[0]):
            try:
                subprocess.run(cmd, capture_output=True, timeout=1.5)
            except (OSError, subprocess.SubprocessError):
                pass


# ==========================================================================
# 4. QUARANTINE (reversible)
# ==========================================================================
def _load_json(path, default):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return default


def _save_json(path, data, mode=0o600):
    """Atomically replace a small JSON state file without following a stale temp symlink."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(tmp), flags, mode)
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(json.dumps(data, indent=1))
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(str(tmp), mode)
        os.replace(str(tmp), str(path))
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _safe_quarantine_dir() -> Path:
    """Create/verify a private quarantine directory owned by this user."""
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    st = QUARANTINE_DIR.lstat()
    if not QUARANTINE_DIR.is_dir() or QUARANTINE_DIR.is_symlink():
        raise ValueError("quarantine path is not a real directory")
    if st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise PermissionError("quarantine directory must be owned by this user and mode 0700")
    return QUARANTINE_DIR


def _valid_qid(qid: str) -> bool:
    return isinstance(qid, str) and re.fullmatch(r"q-[0-9a-f]{32}", qid) is not None


def _load_quarantine_index() -> dict:
    if QUARANTINE_INDEX.is_symlink():
        raise PermissionError("quarantine index must not be a symlink")
    data = _load_json(QUARANTINE_INDEX, {})
    if not isinstance(data, dict):
        raise ValueError("quarantine index is malformed")
    return {k: v for k, v in data.items() if _valid_qid(k) and isinstance(v, dict)}


def list_quarantine() -> dict:
    try:
        return _load_quarantine_index()
    except (OSError, ValueError, PermissionError):
        logging.exception("Unable to read quarantine index")
        return {}


def quarantine_file(path: str, reason: str) -> str:
    """Copy-verify-index-unlink a user-owned regular file into private quarantine."""
    src = Path(path)
    if src.is_symlink() or not src.is_file():
        raise ValueError("only regular files can be quarantined")
    src = src.resolve(strict=True)
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    quarantine_dir = _safe_quarantine_dir()
    fd = os.open(str(src), flags)
    qid = "q-" + secrets.token_hex(16)
    dest = quarantine_dir / qid
    tmp = dest.with_name(dest.name + ".partial")
    indexed = False
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid():
            raise PermissionError("only regular files owned by this user can be quarantined")
        mode = before.st_mode & 0o7777
        digest = hashlib.sha256()
        out_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            out_flags |= os.O_NOFOLLOW
        out_fd = os.open(str(tmp), out_flags, 0o400)
        try:
            with os.fdopen(out_fd, "wb") as out, os.fdopen(os.dup(fd), "rb") as inp:
                while True:
                    chunk = inp.read(1024 * 1024)
                    if not chunk:
                        break
                    digest.update(chunk)
                    out.write(chunk)
                out.flush()
                os.fsync(out.fileno())
            os.chmod(str(tmp), 0o400)
            after = os.stat(str(src), follow_symlinks=False)
            if (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) != (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns):
                raise RuntimeError("source changed while quarantine was being prepared")
            os.replace(str(tmp), str(dest))
            index = _load_quarantine_index()
            index[qid] = {"original": str(src), "reason": str(reason)[:1000],
                          "sha256": digest.hexdigest(), "mode": mode, "time": int(time.time())}
            _save_json(QUARANTINE_INDEX, index)
            indexed = True
            # Remove only the exact inode that was copied; never follow a replacement symlink.
            current = os.stat(str(src), follow_symlinks=False)
            if (current.st_dev, current.st_ino) != (before.st_dev, before.st_ino):
                index.pop(qid, None)
                _save_json(QUARANTINE_INDEX, index)
                raise RuntimeError("source was replaced; original file was not removed")
            os.unlink(src)
            return qid
        except Exception:
            if indexed:
                try:
                    index = _load_quarantine_index()
                    index.pop(qid, None)
                    _save_json(QUARANTINE_INDEX, index)
                except Exception:
                    logging.exception("Unable to roll back quarantine index after a failed move")
            for candidate in (tmp, dest):
                try:
                    candidate.unlink()
                except OSError:
                    pass
            raise
    finally:
        os.close(fd)


def restore_quarantined(qid: str) -> str:
    if not _valid_qid(qid):
        raise ValueError("invalid quarantine identifier")
    _safe_quarantine_dir()
    index = _load_quarantine_index()
    entry = index.get(qid)
    if not entry or not isinstance(entry.get("original"), str):
        raise KeyError("unknown quarantine id")
    source = QUARANTINE_DIR / qid
    if source.is_symlink() or not source.is_file():
        raise ValueError("quarantined object is missing or is not a regular file")
    qst = source.stat()
    if qst.st_uid != os.geteuid():
        raise PermissionError("quarantined object has unexpected ownership")
    requested = Path(entry["original"])
    parent = requested.parent.resolve(strict=True)
    target = parent / requested.name
    if target.exists() or target.is_symlink():
        target = parent / (requested.name + ".restored")
        suffix = 1
        while target.exists() or target.is_symlink():
            target = parent / f"{requested.name}.restored-{suffix}"
            suffix += 1
    # Exclusive destination creation prevents overwriting a file created during restore.
    in_fd = os.open(str(source), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        out_fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except Exception:
        os.close(in_fd)
        raise
    try:
        digest = hashlib.sha256()
        with os.fdopen(in_fd, "rb") as inp, os.fdopen(out_fd, "wb") as out:
            while True:
                chunk = inp.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
        expected = entry.get("sha256")
        if expected and expected != "too-large" and digest.hexdigest() != expected:
            target.unlink(missing_ok=True)
            raise ValueError("quarantine integrity check failed; refusing restore")
        os.chmod(str(target), int(entry.get("mode", 0o644)) & 0o666)
        source.unlink()
        index.pop(qid, None)
        try:
            _save_json(QUARANTINE_INDEX, index)
        except Exception:
            # Reconstitute the quarantine object if committing the index fails.
            rollback_fd = os.open(str(source), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o400)
            with os.fdopen(rollback_fd, "wb") as rollback, open(target, "rb") as restored:
                shutil.copyfileobj(restored, rollback, 1024 * 1024)
                rollback.flush()
                os.fsync(rollback.fileno())
            os.chmod(str(source), 0o400)
            raise
        return str(target)
    except Exception:
        try:
            target.unlink()
        except OSError:
            pass
        raise


def delete_quarantined(qid: str) -> None:
    if not _valid_qid(qid):
        raise ValueError("invalid quarantine identifier")
    _safe_quarantine_dir()
    index = _load_quarantine_index()
    if qid not in index:
        raise KeyError("unknown quarantine id")
    source = QUARANTINE_DIR / qid
    if source.is_symlink() or not source.is_file():
        raise ValueError("quarantined object is missing or is not a regular file")
    source.unlink()
    index.pop(qid, None)
    _save_json(QUARANTINE_INDEX, index)


def load_ignore() -> set:
    return set(_load_json(IGNORE_FILE, []))


def add_ignore(path: str) -> None:
    ignored = load_ignore()
    ignored.add(path)
    _save_json(IGNORE_FILE, sorted(ignored))


# ==========================================================================
# 5. SCANNER
# ==========================================================================
SKIP_FSTYPES = {"proc", "sysfs", "devpts", "devtmpfs", "cgroup", "cgroup2", "securityfs", "debugfs", "tracefs",
                "configfs", "fusectl", "pstore", "bpf", "mqueue", "hugetlbfs", "autofs", "nfs", "nfs4", "cifs",
                "smb3", "smbfs", "9p"}
SKIP_ALWAYS = ("/proc", "/sys", "/dev", "/run", "/snap", "/var/lib/docker", "/var/lib/containers")
SKIP_NAMES = {".cache", ".git", "node_modules", "__pycache__", ".steam", ".wine"}
SCRIPT_EXT = {".sh", ".bash", ".zsh", ".py", ".pl", ".rb", ".js", ".php", ".desktop", ".service", ".timer", ".command", ""}
CONTENT_PREFIXES = (str(HOME), "/home/", "/root/", "/tmp/", "/var/tmp/", "/dev/shm/", "/srv/")
TEMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")
STD_SUID_DIRS = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/",
                 "/usr/local/bin/", "/usr/local/sbin/", "/lib/", "/lib64/", "/var/lib/flatpak/")


def skip_mountpoints() -> set:
    out = set()
    for line in read("/proc/mounts").splitlines():
        f = line.split()
        if len(f) > 2 and (f[2] in SKIP_FSTYPES or (f[2].startswith("fuse.") and f[2] != "fuse.ntfs-3g")):
            out.add(f[1].replace("\\040", " "))
    return out - {"/"}


def clamav_ready() -> bool:
    return bool(shutil.which("clamscan")) and bool(glob.glob("/var/lib/clamav/*.c[lv]d"))


class Scanner:
    """
    Low-impact scanner for old machines:
      * runs at the lowest CPU priority (nice 19) and pauses briefly every few dozen files;
      * never follows symlinks, never crosses into network/virtual filesystems;
      * reads at most 64 KB of any script and ignores big binaries (except hash checks if you made a blocklist);
      * keeps only the findings in memory.
    """

    def __init__(self, on_progress=None):
        self.findings = []
        self.files = 0
        self.current = ""
        self.stop = threading.Event()
        self.on_progress = on_progress
        self.engine = None
        self.ignored = load_ignore()
        self.skip = skip_mountpoints() | {str(QUARANTINE_DIR)}
        self.own_dirs = (os.path.dirname(os.path.realpath(__file__)), core.INSTALL_DIR)
        self.blocklist = {ln.strip().lower() for ln in read(BLOCKLIST_FILE).splitlines() if len(ln.strip()) == 64}

    # ---- reporting ---------------------------------------------------------
    def add(self, path, severity, rule, why):
        if path not in self.ignored and not any(f["path"] == path and f["rule"] == rule for f in self.findings):
            self.findings.append({"path": path, "severity": severity, "rule": rule, "why": why})

    # ---- entry point -------------------------------------------------------
    def run(self, mode: str) -> list:
        """mode: 'quick' | 'user' | 'full'"""
        try:
            os.nice(19)          # affects this worker thread only on Linux
        except (OSError, AttributeError):
            pass
        self.check_persistence()
        if mode == "quick":
            roots = [HOME / "Downloads", HOME / "Desktop", HOME / ".local/bin", Path("/tmp"), Path("/var/tmp"), Path("/dev/shm")]
        elif mode == "user":
            roots = [HOME]
        else:
            self.check_ld_preload()
            roots = [Path("/")]
        for root in roots:
            if root.is_dir() and not self.stop.is_set():
                self.walk(root)
        return sorted(self.findings, key=lambda f: -SEVERITY_ORDER[f["severity"]])

    def walk(self, root: Path):
        stack = [str(root)]
        while stack and not self.stop.is_set():
            current = stack.pop()
            self.current = current
            try:
                with os.scandir(current) as it:
                    entries = list(it)
            except OSError:
                continue
            for e in entries:
                try:
                    if e.is_symlink():
                        continue
                    if e.is_dir(follow_symlinks=False):
                        if (e.path in self.skip or e.path in SKIP_ALWAYS or e.name in SKIP_NAMES
                                or e.path.startswith(self.own_dirs)):
                            continue
                        stack.append(e.path)
                    elif e.is_file(follow_symlinks=False):
                        self.check_file(e.path, e.stat(follow_symlinks=False))
                except OSError:
                    continue
                except Exception:
                    logging.getLogger("ironclad.scanner").exception("Scanner failed while inspecting %s", e.path)
            if self.on_progress:
                self.on_progress(self.files, current)

    # ---- individual checks ---------------------------------------------------
    def check_file(self, path, st):
        # Never scan IRONCLAD's own detector source as user content: its rule
        # definitions intentionally contain malware indicators and trigger themselves.
        real_path = os.path.realpath(path)
        for own_dir in self.own_dirs:
            try:
                if os.path.commonpath((real_path, os.path.realpath(own_dir))) == os.path.realpath(own_dir):
                    return
            except ValueError:
                continue
        self.files += 1
        if self.files % 40 == 0:
            time.sleep(0.01)      # breathe: keeps old disks and CPUs responsive
        is_exec = bool(st.st_mode & 0o111)
        name = os.path.basename(path)

        if is_exec and st.st_mode & 0o6000 and not path.startswith(STD_SUID_DIRS):
            self.add(path, "high", "unexpected-suid", "Runs with extra privileges (setuid/setgid) but is not in a standard system folder.")
        if is_exec and path.startswith(TEMP_PREFIXES) and st.st_size > 0:
            self.add(path, "high" if name.startswith(".") else "medium", "exec-in-temp",
                     "Executable file in a temporary folder. Malware often hides and runs from here.")
        elif is_exec and path.startswith(str(HOME / "Downloads")):
            self.add(path, "low", "downloaded-exec", "A downloaded file that has permission to run.")

        # every layer of the shared engine: test signature, hash blocklist, ClamAV (if running), heuristics
        if self.engine is None:
            import ironclad_engine
            self.engine = ironclad_engine.Engine()
        for f in self.engine.inspect_file(path, st, text_rules=path.startswith(CONTENT_PREFIXES)):
            self.add(path, f["severity"], f["rule"], f["why"])

    @staticmethod
    def sha256(path):
        h = hashlib.sha256()
        try:
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
        except OSError:
            return ""
        return h.hexdigest()

    def check_ld_preload(self):
        text = read("/etc/ld.so.preload")
        if text.strip():
            self.add("/etc/ld.so.preload", "high", "ld-preload",
                     "Forces a library into EVERY program. This is a classic rootkit technique.")

    def check_persistence(self):
        """Places where code gets itself started again and again."""
        for rc in (".bashrc", ".bash_profile", ".profile", ".zshrc", ".xprofile", ".xinitrc", ".config/fish/config.fish"):
            p = HOME / rc
            hits = [f for f in analyze_text(read(p)) if f["severity"] == "high"]
            if hits:
                self.add(str(p), "high", "startup-file", "Shell startup file contains a dangerous command: " + hits[0]["why"])
        for folder, pattern in ((HOME / ".config/autostart", "*.desktop"), (HOME / ".config/systemd/user", "*.service")):
            for f in sorted(folder.glob(pattern)) if folder.is_dir() else []:
                text = read(f)
                exec_lines = re.findall(r"^(?:Exec|ExecStart)=(.+)$", text, re.M)
                if any(l.split()[0:1] and l.split()[0].startswith(TEMP_PREFIXES) for l in exec_lines):
                    self.add(str(f), "high", "autostart-temp", "Starts a program from a temporary folder at every login.")
                elif [h for h in analyze_text(text) if h["severity"] == "high"]:
                    self.add(str(f), "high", "autostart-cmd", "Autostart entry contains a dangerous command.")
        if shutil.which("crontab"):
            try:
                cron = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=3).stdout
            except (OSError, subprocess.SubprocessError):
                cron = ""
            hits = [f for f in analyze_text(cron) if f["severity"] == "high"]
            if hits:
                self.add("crontab (your user)", "high", "cron-job", "Scheduled job contains a dangerous command: " + hits[0]["why"])
        keys = read(HOME / ".ssh/authorized_keys")
        if re.search(r"^command=", keys, re.M):
            self.add(str(HOME / ".ssh/authorized_keys"), "medium", "ssh-forced-command",
                     "An SSH key is allowed to log in and run a forced command. Make sure you created it.")


def run_clamav(paths, on_hit, stop: threading.Event):
    """Optional signature scan through ClamAV, low priority. Calls on_hit(path, signature) per infected file."""
    cmd = ["nice", "-n", "19"] if shutil.which("nice") else []
    if shutil.which("ionice"):
        cmd = ["ionice", "-c3"] + cmd
    proc = subprocess.Popen(cmd + ["clamscan", "-r", "-i", "--no-summary"] + [str(p) for p in paths],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        for line in proc.stdout:
            if stop.is_set():
                proc.terminate()
                break
            m = re.match(r"^(.*): (.+) FOUND$", line.strip())
            if m:
                on_hit(m.group(1), m.group(2))
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait()
