#!/usr/bin/env python3
"""
ironclad_engine.py - layered file inspection shared by the real-time watcher and the manual scanner.

LAYERS (cheapest first; the first CERTAIN hit stops the chain)
  1. Test signature     : the harmless EICAR test file, so you can verify the whole alert pipeline.
  2. Hash blocklist     : SHA-256 of known malware. Memory-light: a sorted file searched with mmap + bisect,
                          so even millions of hashes cost almost no RAM on an old laptop.
  3. ClamAV (clamd)     : the real signature engine (millions of signatures). Used automatically when the
                          clamd daemon is running; we talk to its socket directly (INSTREAM), no extra processes.
  4. Heuristics         : things signatures miss - executables disguised as documents, packed/encrypted
                          binaries, Office macros, active PDFs, web shells, miners, ransomware notes,
                          dangerous script commands.

HONEST LIMITS
  Hash lists and heuristics only catch what they know or can recognise. Brand-new (zero-day) or heavily
  obfuscated malware, fileless attacks, and kernel rootkits can still get through. Running clamd raises
  coverage a lot; it does not make "100%" possible.
"""
import hashlib
import json
import math
import mmap
import os
import re
import socket
import stat
import struct
import subprocess
import tempfile
import threading
import time
import urllib.request
import urllib.parse
import zipfile
from collections import Counter
from pathlib import Path

import ironclad_guard as guard
from ironclad_core import read

CACHE_DIR = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "ironclad"
CONFIG_DIR = guard.CONFIG_DIR
HASH_DB_FILE = CACHE_DIR / "hashes.sha256"
ALERTS_FILE = CACHE_DIR / "alerts.json"
STATUS_FILE = CACHE_DIR / "status.json"
WATCH_CONF = CONFIG_DIR / "watch.json"

DEFAULT_CONF = {
    # off      : only flag
    # certain  : quarantine automatically when a hash/ClamAV/test signature matches (default)
    # all      : also quarantine every HIGH-severity heuristic hit
    "auto_quarantine": "certain",
    "max_mb": 64,              # files larger than this are not hashed
    "sweep_minutes": 30,       # catch-up scan for folders that exceed the inotify watch budget
    "clamd": "auto",           # "auto" | "off" | "/path/to/clamd.sock"
    "feeds": ["https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt",
              # MalwareBazaar (abuse.ch): SHA-256 of every sample submitted recently.
              "https://bazaar.abuse.ch/export/txt/sha256/recent/"],
    # Optional free key from https://auth.abuse.ch . Any feed URL may contain {KEY}; it is replaced by this value.
    "abusech_key": "",
    "notify": True,
}


def load_conf() -> dict:
    """Load user configuration defensively; malformed values must never kill protection."""
    conf = dict(DEFAULT_CONF)
    try:
        raw = json.loads(read(WATCH_CONF))
        if isinstance(raw, dict):
            conf.update(raw)
    except (TypeError, ValueError):
        pass
    mode = conf.get("auto_quarantine")
    if mode not in ("off", "certain", "all"):
        conf["auto_quarantine"] = DEFAULT_CONF["auto_quarantine"]
    try:
        conf["max_mb"] = max(1, min(2048, int(conf.get("max_mb", 64))))
    except (TypeError, ValueError, OverflowError):
        conf["max_mb"] = DEFAULT_CONF["max_mb"]
    try:
        conf["sweep_minutes"] = max(5, min(1440, int(conf.get("sweep_minutes", 30))))
    except (TypeError, ValueError, OverflowError):
        conf["sweep_minutes"] = DEFAULT_CONF["sweep_minutes"]
    feeds = conf.get("feeds", DEFAULT_CONF["feeds"])
    if not isinstance(feeds, list):
        feeds = DEFAULT_CONF["feeds"]
    conf["feeds"] = [u.strip() for u in feeds if isinstance(u, str) and u.strip()][:20]
    for default_feed in DEFAULT_CONF["feeds"]:          # never lose the built-in feeds (incl. MalwareBazaar)
        if default_feed not in conf["feeds"]:
            conf["feeds"].append(default_feed)
    clamd = conf.get("clamd", "auto")
    conf["clamd"] = clamd if clamd == "auto" or clamd == "off" or (isinstance(clamd, str) and clamd.startswith("/")) else "auto"
    conf["abusech_key"] = conf.get("abusech_key", "") if isinstance(conf.get("abusech_key", ""), str) else ""
    conf["notify"] = conf.get("notify", True) is True
    return conf


def save_default_conf() -> None:
    if not WATCH_CONF.exists():
        guard._save_json(WATCH_CONF, DEFAULT_CONF, mode=0o600)   # 0600: it may hold an API key


# ==========================================================================
# 1. HASH DATABASE (sorted, fixed-width, memory-mapped)
# ==========================================================================
HEX64 = re.compile(rb"\b[0-9a-fA-F]{64}\b")


class HashDB:
    """Each record is 64 hex characters + newline = 65 bytes, sorted. Lookup = binary search on the mmap."""
    REC = 65

    def __init__(self, path=HASH_DB_FILE):
        self.path, self.count, self._f, self._m = path, 0, None, None
        self._lock = threading.RLock()
        self.reload()

    def reload(self):
        with self._lock:
            self.close()
            try:
                size = self.path.stat().st_size
                if size >= self.REC and size % self.REC == 0:
                    fh = open(str(self.path), "rb")
                    mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
                    first, last = mm[:64], mm[-self.REC:-1]
                    if re.fullmatch(rb"[0-9a-f]{64}", first) and re.fullmatch(rb"[0-9a-f]{64}", last):
                        self._f, self._m, self.count = fh, mm, size // self.REC
                    else:
                        mm.close()
                        fh.close()
            except (OSError, ValueError):
                self.close()

    def close(self):
        with self._lock:
            for h in (self._m, self._f):
                if h:
                    try:
                        h.close()
                    except (OSError, ValueError):
                        pass
            self._m = self._f = None
            self.count = 0

    def __contains__(self, hexdigest: str) -> bool:
        with self._lock:
            if not self._m or not isinstance(hexdigest, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", hexdigest):
                return False
            key, lo, hi = hexdigest.lower().encode(), 0, self.count
            while lo < hi:
                mid = (lo + hi) // 2
                rec = self._m[mid * self.REC: mid * self.REC + 64]
                if rec == key:
                    return True
                if rec < key:
                    lo = mid + 1
                else:
                    hi = mid
            return False

    @staticmethod
    def update(feeds, key="", extra_files=(), progress=None) -> int:
        """Fetch and merge valid SHA-256 indicators; never replace a good DB with an empty/partial one."""
        CACHE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        raw = tempfile.NamedTemporaryFile(dir=str(CACHE_DIR), delete=False, prefix="raw-")
        raw_path = raw.name
        got_hashes = 0
        new_hashes = 0
        errors = []
        max_feed_bytes = 300 * 2 ** 20
        try:
            # Retain last-known-good indicators so one failed source cannot shrink coverage.
            try:
                with open(str(HASH_DB_FILE), "rb") as old:
                    for line in old:
                        token = line.strip()
                        if re.fullmatch(rb"[0-9a-f]{64}", token):
                            raw.write(token + b"\n")
                            got_hashes += 1
            except OSError:
                pass

            for original_url in feeds if isinstance(feeds, (list, tuple)) else ():
                if not isinstance(original_url, str) or not original_url.strip():
                    errors.append("ignored an invalid feed URL")
                    continue
                url = original_url.strip()
                if "{KEY}" in url:
                    if not key:
                        errors.append("skipped a feed requiring an API key")
                        continue
                    url = url.replace("{KEY}", urllib.parse.quote(str(key), safe=""))
                parsed = urllib.parse.urlparse(url)
                if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
                    errors.append("rejected a feed URL that is not a plain HTTPS URL")
                    continue
                # A feed is accepted only if it yields at least one valid hash and stays under its size cap.
                feed_tmp = tempfile.SpooledTemporaryFile(max_size=2 * 2 ** 20, mode="w+b")
                feed_count = 0
                total = 0
                try:
                    req = urllib.request.Request(url, headers={"User-Agent": "ironclad-watch/1", "Auth-Key": key})
                    with urllib.request.urlopen(req, timeout=45) as resp:
                        final_url = urllib.parse.urlparse(resp.geturl())
                        if final_url.scheme != "https":
                            raise ValueError("feed redirected away from HTTPS")
                        while True:
                            line = resp.readline(1024 * 1024 + 1)
                            if not line:
                                break
                            total += len(line)
                            if total > max_feed_bytes:
                                raise ValueError("feed exceeded 300 MiB limit")
                            for match in HEX64.finditer(line):
                                feed_tmp.write(match.group(0).lower() + b"\n")
                                feed_count += 1
                    if feed_count:
                        feed_tmp.seek(0)
                        while True:
                            chunk = feed_tmp.read(1024 * 1024)
                            if not chunk:
                                break
                            raw.write(chunk)
                        got_hashes += feed_count
                        new_hashes += feed_count
                    else:
                        errors.append(f"{parsed.hostname}: response contained no SHA-256 indicators")
                except (OSError, ValueError, urllib.error.URLError) as exc:
                    errors.append(f"{parsed.hostname}: {type(exc).__name__}: {exc}")
                finally:
                    feed_tmp.close()

            for extra in extra_files if isinstance(extra_files, (list, tuple)) else ():
                try:
                    with open(str(extra), "rb") as fh:
                        for line in fh:
                            for match in HEX64.finditer(line):
                                raw.write(match.group(0).lower() + b"\n")
                                got_hashes += 1
                                new_hashes += 1
                except OSError as exc:
                    errors.append(f"local blocklist unavailable: {exc}")

            raw.flush()
            os.fsync(raw.fileno())
            raw.close()
            if new_hashes <= 0:
                raise OSError("no new valid SHA-256 indicators were obtained; existing database was preserved. " + "; ".join(errors))

            out = str(HASH_DB_FILE) + ".new"
            try:
                subprocess.run(["sort", "-u", "-o", out, raw_path], check=True,
                               env=dict(os.environ, LC_ALL="C"), timeout=600)
            except (OSError, subprocess.SubprocessError):
                with open(raw_path, "rb") as fh:
                    lines = sorted(set(x for x in fh.read().split() if re.fullmatch(rb"[0-9a-f]{64}", x)))
                with open(out, "wb") as fh:
                    fh.write(b"\n".join(lines) + b"\n")
                    fh.flush()
                    os.fsync(fh.fileno())
            # Validate the finished fixed-width database before atomic replacement.
            size = os.stat(out).st_size
            if size < HashDB.REC or size % HashDB.REC:
                os.unlink(out)
                raise OSError("generated signature database failed structural validation")
            with open(out, "rb") as fh:
                first = last = b""
                for line in fh:
                    token = line.rstrip(b"\n")
                    if not re.fullmatch(rb"[0-9a-f]{64}", token):
                        os.unlink(out)
                        raise OSError("generated signature database contains malformed records")
                    if not first:
                        first = token
                    last = token
            if not first or not last:
                os.unlink(out)
                raise OSError("generated signature database contains malformed records")
            fd = os.open(out, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(out, str(HASH_DB_FILE))
            dir_fd = os.open(str(CACHE_DIR), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
            return size // HashDB.REC
        finally:
            try:
                raw.close()
            except Exception:
                pass
            try:
                os.unlink(raw_path)
            except OSError:
                pass


def sha256_file(path, limit=None) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()


# ==========================================================================
# 2. CLAMAV (clamd socket, INSTREAM protocol)
# ==========================================================================
class ClamD:
    CANDIDATES = ("/run/clamav/clamd.ctl", "/var/run/clamav/clamd.ctl", "/run/clamd.scan/clamd.sock",
                  "/var/run/clamd.scan/clamd.sock", "/run/clamav/clamd.sock", "/tmp/clamd.socket")
    STREAM_MAX = 25 * 2 ** 20      # clamd's default StreamMaxLength

    def __init__(self, setting="auto"):
        self.path = None if setting == "off" else self._find(setting)

    @staticmethod
    def _find(setting):
        cands = [] if setting == "auto" else [setting]
        for conf in ("/etc/clamav/clamd.conf", "/etc/clamd.d/scan.conf", "/etc/clamd.conf"):
            m = re.search(r"^\s*LocalSocket\s+(\S+)", read(conf), re.M)
            if m:
                cands.append(m.group(1))
        for c in cands + list(ClamD.CANDIDATES):
            try:
                if stat.S_ISSOCK(os.stat(c).st_mode):
                    return c
            except OSError:
                continue
        return None

    def _command(self, cmd: bytes, payload_iter=None, timeout=60) -> str:
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(timeout)
        try:
            s.connect(self.path)
            s.sendall(cmd)
            if payload_iter:
                for chunk in payload_iter:
                    s.sendall(struct.pack("!I", len(chunk)) + chunk)
                s.sendall(struct.pack("!I", 0))
            data = b""
            while True:
                part = s.recv(4096)
                if not part:
                    break
                data += part
                if data.endswith(b"\0") or data.endswith(b"\n"):
                    break
            return data.rstrip(b"\0\n").decode("utf-8", "replace")
        finally:
            s.close()

    def ping(self) -> bool:
        try:
            return self.path is not None and self._command(b"zPING\0", timeout=3) == "PONG"
        except OSError:
            return False

    def scan_file(self, path):
        """Return the signature name if infected, None if clean. Raises OSError if clamd fails."""
        def chunks():
            with open(path, "rb") as fh:
                for c in iter(lambda: fh.read(65536), b""):
                    yield c
        reply = self._command(b"zINSTREAM\0", chunks())
        if reply.endswith("FOUND"):
            return reply.split(": ", 1)[-1].rsplit(" FOUND", 1)[0]
        if reply.endswith("OK"):
            return None
        raise OSError(reply or "empty reply from clamd")


# ==========================================================================
# 3. HEURISTICS
# ==========================================================================
# The EICAR test string is split so this source file itself is never flagged by an antivirus.
# The full 68-character string defined by the EICAR standard, assembled from pieces.
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!" + b"$H+H*"

MAGIC = ((b"\x7fELF", "elf"), (b"MZ", "pe"), (b"#!", "script"), (b"\xca\xfe\xba\xbe", "macho"),
         (b"PK\x03\x04", "zip"), (b"\xd0\xcf\x11\xe0", "ole"), (b"%PDF", "pdf"), (b"\x89PNG", "image"),
         (b"\xff\xd8\xff", "image"), (b"GIF8", "image"), (b"RIFF", "media"), (b"ID3", "media"),
         (b"\x1aE\xdf\xa3", "media"), (b"OggS", "media"), (b"fLaC", "media"))
INTERESTING = {"elf", "pe", "script", "macho", "zip", "ole", "pdf"}
SKIP_CLAM = {"media"}
DOC_EXTS = {".pdf", ".jpg", ".jpeg", ".png", ".gif", ".txt", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
            ".odt", ".csv", ".mp3", ".mp4", ".mkv", ".zip"}
DOUBLE_EXT = re.compile(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt|mp3|mp4)\.(exe|scr|com|bat|vbs|js|sh|run|cmd)$", re.I)
OFFICE_EXTS = {".docm", ".xlsm", ".pptm", ".docx", ".xlsx", ".pptx", ".dotm", ".xlam"}
MACRO_MARKS = (b"AutoOpen", b"Auto_Open", b"Document_Open", b"Workbook_Open", b"vbaProject")
MINER_STRINGS = (b"stratum+tcp", b"xmrig", b"cryptonight", b"randomx", b"donate.v2")
RANSOM_NOTE = re.compile(r"(how[_ -]?to[_ -]?(decrypt|recover|restore)|readme[_-]?(to[_-]?)?(decrypt|restore|recover)|"
                         r"decrypt[_-]?(instructions|files|your)|recover[_-]?your[_-]?files|restore[_-]?files|"
                         r"!+\s?read[_-]?me|@please_read_me@)", re.I)
RANSOM_EXTS = {".locked", ".crypt", ".crypted", ".encrypted", ".enc", ".cerber", ".locky", ".zepto", ".wncry",
               ".wcry", ".wnry", ".ryk", ".conti", ".lockbit", ".akira", ".basta", ".royal", ".hive", ".phobos",
               ".djvu", ".stop", ".gandcrab", ".petya", ".rnsmwr"}
WEBSHELL = re.compile(r"(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|str_rot13|gzuncompress)|"
                      r"\b(?:system|exec|passthru|shell_exec)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)", re.I)
HEAD_BYTES = 262144


def sniff(head: bytes) -> str:
    for magic, kind in MAGIC:
        if head.startswith(magic):
            return kind
    return "text" if head and b"\0" not in head[:2048] else "data"


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def finding(path, severity, rule, why, certain=False):
    return {"path": path, "severity": severity, "rule": rule, "why": why,
            "confidence": "certain" if certain else "suspicious"}


# ---- v12.17: archive + string heuristics ---------------------------------------------------------
# MalwareBazaar (and most malware-sharing sites) deliver samples as a ZIP encrypted with this password.
SAMPLE_PASSWORDS = (b"infected", b"malware")
EXEC_NAMES = (".exe", ".dll", ".scr", ".bat", ".cmd", ".vbs", ".js", ".jse", ".ps1", ".sh", ".elf", ".bin", ".msi", ".lnk")
# Groups of strings that are rare in honest programs. Needing several DIFFERENT hits keeps false alarms low.
ELF_MARKS = (b"/dev/tcp/", b"LD_PRELOAD", b"authorized_keys", b"/etc/cron", b"iptables -F", b"pastebin.com",
             b"busybox", b"rm -rf /", b"chmod 777", b"/proc/self/exe", b"ptrace", b"telnetd", b"nc -e", b"mkfifo")
PE_MARKS = (b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread", b"IsDebuggerPresent", b"URLDownloadToFile",
            b"SetWindowsHookEx", b"GetAsyncKeyState", b"CurrentVersion\\Run", b"cmd.exe /c", b"powershell -",
            b"vssadmin delete", b"bcdedit", b"NtUnmapViewOfSection")


def marks_found(blob: bytes, marks) -> list:
    """Which of the marker strings appear in the data (case-sensitive, cheap substring tests)."""
    return [m.decode("latin-1") for m in marks if m in blob]



class Engine:
    """Holds the hash DB and the ClamAV connection; inspect_file() runs every layer on one file."""

    def __init__(self, conf=None, use_clam=True):
        self.conf = conf or load_conf()
        self.db = HashDB()
        self.clam = ClamD(self.conf["clamd"]) if use_clam else None
        if self.clam and not (self.clam.path and self.clam.ping()):
            self.clam = None                  # not installed / not running: silently use the other layers
        self.max_bytes = int(self.conf["max_mb"]) * 2 ** 20

    def describe(self) -> str:
        parts = ["test signature", f"{self.db.count:,} known-bad hashes", "heuristics"]
        parts.insert(2, "ClamAV (clamd)" if self.clam and self.clam.path else "ClamAV: not running")
        return ", ".join(parts)


    def _inspect_zip(self, path, kind_hint="zip"):
        """
        Look INSIDE a zip without extracting anything to disk:
          * every member is hashed in memory and compared with the known-bad database
          * a member that is encrypted with the standard sample password ("infected") is opened with it,
            because that is exactly how MalwareBazaar ships samples
        Returns a list of findings (may be empty).
        """
        out = []
        try:
            z = zipfile.ZipFile(path)
        except (OSError, zipfile.BadZipFile, RuntimeError):
            return out
        encrypted_exec = sample_pw = False
        with z:
            for info in z.infolist()[:200]:                      # cap: zip bombs / huge archives
                if info.is_dir() or info.file_size > self.max_bytes:
                    continue
                locked = bool(info.flag_bits & 0x1)
                data_hash, member_head = None, b""
                pwds = (None,) + SAMPLE_PASSWORDS if locked else (None,)
                for pw in pwds:
                    try:
                        h = hashlib.sha256()
                        with z.open(info, pwd=pw) as fh:         # streamed: never holds the whole file in RAM
                            member_head = fh.read(4096)
                            h.update(member_head)
                            for chunk in iter(lambda: fh.read(1 << 20), b""):
                                h.update(chunk)
                        data_hash = h.hexdigest()
                        sample_pw = sample_pw or (locked and pw is not None)
                        break
                    except (RuntimeError, NotImplementedError, zipfile.BadZipFile, OSError, EOFError):
                        continue                                 # wrong password / AES / damaged: try next
                if data_hash and self.db.count and data_hash in self.db:
                    return [finding(path, "high", "known-malware-hash-in-archive",
                                    f"'{info.filename}' inside this archive matches a known malware sample.", certain=True)]
                inner = sniff(member_head)
                if data_hash is None and locked and info.filename.lower().endswith(EXEC_NAMES):
                    encrypted_exec = True
                if data_hash and inner in ("elf", "pe") and sample_pw:
                    out.append(finding(path, "high", "malware-sample-archive",
                                       "Archive protected with the standard malware-sample password and it holds a program. "
                                       "This is how malware samples are shared."))
        if encrypted_exec and not out:
            out.append(finding(path, "medium", "encrypted-archive-executable",
                               "Password-protected archive containing a program. Encryption hides it from scanners, "
                               "a common malware delivery trick."))
        return out[:1]

    def _string_marks(self, path, kind, size):
        """Heuristic: several different suspicious strings inside a program => 'suspicious' (never auto-quarantined)."""
        if size > 8 * 2 ** 20:
            return []
        try:
            with open(path, "rb") as fh:
                blob = fh.read()
        except OSError:
            return []
        hits = marks_found(blob, ELF_MARKS if kind == "elf" else PE_MARKS)
        if len(hits) >= 4:
            return [finding(path, "medium", "suspicious-strings",
                            "Program contains several strings typical of malware: " + ", ".join(hits[:5]) + ".")]
        return []

    def inspect_file(self, path, st, text_rules=True) -> list:
        if not stat.S_ISREG(st.st_mode) or st.st_size == 0:
            return []
        try:
            with open(path, "rb") as fh:
                head = fh.read(HEAD_BYTES)
        except OSError:
            return []
        size, name = st.st_size, os.path.basename(path).lower()
        ext = os.path.splitext(name)[1]
        kind = sniff(head)
        is_exec = bool(st.st_mode & 0o111)

        # ---- layer 1: EICAR test file ---------------------------------------------------------------
        if size <= 1024 and EICAR in head:
            return [finding(path, "high", "eicar-test", "This is the harmless EICAR antivirus TEST file. "
                            "Your detection pipeline works.", certain=True)]

        # ---- layer 2: known-bad hash ------------------------------------------------------------------
        interesting = kind in INTERESTING or is_exec or ext in guard.SCRIPT_EXT or (kind == "data" and size <= 8 * 2 ** 20)
        if interesting and self.db.count and size <= self.max_bytes:
            if sha256_file(path) in self.db:
                return [finding(path, "high", "known-malware-hash", "Its SHA-256 matches a known malware sample.", certain=True)]

        # ---- layer 3: ClamAV --------------------------------------------------------------------------
        if self.clam and self.clam.path and kind not in SKIP_CLAM and size <= ClamD.STREAM_MAX:
            try:
                sig = self.clam.scan_file(path)
                if sig:
                    return [finding(path, "high", f"clamav:{sig}", f"ClamAV signature match: {sig}", certain=True)]
            except (OSError, ValueError):
                pass

        # ---- layer 3b: look inside zip archives (hash members, try the standard sample password) ----------
        if kind == "zip":
            inner = self._inspect_zip(path)
            if inner:
                return inner

        # ---- layer 4: heuristics ----------------------------------------------------------------------
        out = []
        if kind in ("elf", "pe"):
            out += self._string_marks(path, kind, size)
        if ext in DOC_EXTS and kind in ("elf", "pe"):
            out.append(finding(path, "high", "disguised-executable",
                               f"Named like a document ({ext}) but it is really a program. A classic trick to make you run it."))
        if DOUBLE_EXT.search(name):
            out.append(finding(path, "high", "double-extension", "Double file extension that hides an executable type."))
        if kind == "elf" and b"UPX!" in head:
            out.append(finding(path, "medium", "upx-packed", "Packed with UPX. Legitimate programs rarely are, malware often is."))
        elif kind in ("elf", "pe") and entropy(head) > 7.4 and head[8:11] != b"AI\x02" and ext != ".appimage":
            out.append(finding(path, "low", "high-entropy-binary", "Program data looks encrypted or compressed (possible packer)."))
        if kind == "zip" and (ext in OFFICE_EXTS or ext == ".zip"):
            try:
                with zipfile.ZipFile(path) as z:
                    if any(n.lower().endswith("vbaproject.bin") for n in z.namelist()[:500]):
                        out.append(finding(path, "medium", "office-macro", "Office document containing VBA macros."))
            except (OSError, zipfile.BadZipFile, RuntimeError):
                pass
        elif kind == "ole" and any(m in head for m in MACRO_MARKS):
            out.append(finding(path, "medium", "office-macro", "Old-style Office document with auto-run macros."))
        elif kind == "pdf" and (b"/Launch" in head or (b"/JavaScript" in head and b"/OpenAction" in head)):
            out.append(finding(path, "medium", "active-pdf", "PDF that runs code or launches programs when opened."))
        if kind == "elf" and size <= 16 * 2 ** 20 and str(path).startswith((str(guard.HOME),) + guard.TEMP_PREFIXES):
            try:
                with open(path, "rb") as fh:
                    blob = fh.read().lower()
                if any(s in blob for s in MINER_STRINGS):
                    out.append(finding(path, "high", "crypto-miner", "Program contains cryptocurrency-mining code."))
            except OSError:
                pass
        if text_rules and kind in ("script", "text") and (is_exec or ext in guard.SCRIPT_EXT or kind == "script"):
            text = head.decode("utf-8", "ignore")
            hits = [f for f in guard.analyze_text(text) if f["severity"] == "high"]
            if ext in (".php", ".phtml", ".php5", ".phar") and WEBSHELL.search(text):
                hits.append({"id": "php-webshell", "why": "PHP web shell: lets a remote attacker run commands through a web server."})
            for h in hits[:1]:
                out.append(finding(path, "high", h["id"], h["why"]))
        if RANSOM_NOTE.search(name) and size < 100_000:
            out.append(finding(path, "high", "ransom-note", "File name matches a ransomware ransom note."))
        if ext in RANSOM_EXTS:
            out.append(finding(path, "medium", "ransomware-extension", f"File extension {ext} is used by ransomware."))
        return out


# ==========================================================================
# 4. CONTAINMENT & ALERTS
# ==========================================================================
def contain(path: str, f: dict, conf: dict):
    """
    Act IMMEDIATELY but reversibly:
      * certain hits (hash / ClamAV / test file) -> move to quarantine (restore needs authentication)
      * other HIGH hits                          -> strip the execute permission so it cannot be run
    Returns (action, quarantine_id).
    """
    mode = conf.get("auto_quarantine", "certain")
    try:
        st = os.lstat(path)
    except OSError:
        return "gone", ""
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or mode == "off":
        return "flagged", ""          # only ever touch regular files YOU own (never a directory)
    certain = f["confidence"] == "certain"
    if certain or (mode == "all" and f["severity"] == "high"):
        try:
            return "quarantined", guard.quarantine_file(path, f"{f['rule']}: {f['why']}")
        except (OSError, ValueError):
            pass
    if f["severity"] == "high" and st.st_mode & 0o111:
        try:
            # Remove execute bits from owner, group, and other. The previous
            # 0o7666 mask accidentally retained the owner's execute bit.
            os.chmod(path, st.st_mode & ~0o111)
            return "exec-stripped", ""
        except OSError:
            pass
    return "flagged", ""


def load_alerts() -> list:
    try:
        data = json.loads(ALERTS_FILE.read_text())
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def add_alert(f: dict, action: str, qid: str = ""):
    """Returns (alert, created). created is False when the same finding is already on the list."""
    alerts = load_alerts()
    for a in alerts:
        if a["path"] == f["path"] and a["rule"] == f["rule"] and a.get("status") != "dismissed":
            return a, False
    alert = {"id": f"{int(time.time() * 1000)}", "time": int(time.time()), "path": f["path"], "rule": f["rule"],
             "severity": f["severity"], "confidence": f["confidence"], "why": f["why"],
             "action": action, "qid": qid, "status": "new"}
    guard._save_json(ALERTS_FILE, (alerts + [alert])[-200:])
    return alert, True


def update_alert(alert_id: str, **changes) -> None:
    alerts = load_alerts()
    for a in alerts:
        if a["id"] == alert_id:
            a.update(changes)
    guard._save_json(ALERTS_FILE, alerts)


def open_alerts() -> list:
    return [a for a in load_alerts() if a.get("status") != "dismissed"]
