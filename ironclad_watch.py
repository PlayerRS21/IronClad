#!/usr/bin/env python3
"""
ironclad_watch.py - IRONCLAD real-time file guard (runs in the background as YOU, never as root)

    ironclad_watch.py run            start the watcher (normally started for you by systemd / autostart)
    ironclad_watch.py status         show what it is doing
    ironclad_watch.py scan PATH...   check files/folders once, right now
    ironclad_watch.py scan-now       start the scheduled full scan right now
    ironclad_watch.py update-db      refresh the malware-hash database
    ironclad_watch.py setup-user     enable background protection + Waybar module for your user
    ironclad_watch.py remove-user    undo setup-user

HOW IT STAYS LIGHT ON OLD HARDWARE
  * Event driven: the kernel (inotify) wakes the process only when a file is written, moved in or made
    executable. With no file activity it sleeps - 0% CPU. There is no polling loop.
  * Events are collected until 3 seconds of quiet, then checked in one low-priority batch (nice 19).
  * Watches are capped at half of fs.inotify.max_user_watches (and 20,000), so other programs
    (IDEs, file managers, Syncthing) never run out. Folders beyond the budget get a periodic
    catch-up sweep instead of live watching.
"""
import ctypes
import errno
import fcntl
import json
import os
import select
import shutil
import signal
import sqlite3
import stat
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import ironclad_engine as engine
import ironclad_guard as guard
import ironclad_waybar as waybar
from ironclad_core import read

HOME = guard.HOME
IN_ATTRIB, IN_CLOSE_WRITE, IN_MOVED_TO, IN_CREATE = 0x4, 0x8, 0x80, 0x100
IN_Q_OVERFLOW, IN_IGNORED, IN_ISDIR = 0x4000, 0x8000, 0x40000000
MASK = IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_ATTRIB
QUIET_SECONDS = 3.0           # kept for compatibility; the real-time wait is now per file (conf "settle_seconds")
SETTLE_SECONDS = 1.0
# Unfinished-download markers. They are DEFERRED, not ignored: the finished file arrives under its real name (a rename, which
# is scanned at once). A marker file that is still untouched after PARTIAL_GRACE seconds is scanned like any other file, so
# naming something ".tmp" cannot hide it for ever.
PARTIAL = (".part", ".crdownload", ".download", ".aria2", ".!qb", ".opdownload", ".partial", ".filepart", ".tmp", ".temp",
           ".crswap", ".bc!", ".ut", ".td", ".fdmdownload", ".xltd", ".swp")
PARTIAL_PREFIX = ("unconfirmed ", ".com.google.chrome.", ".org.chromium.chromium.", ".syncthing.", ".~", "~$", ".goutputstream-")
PARTIAL_GRACE = 1800


def is_partial(path, mtime=None, now=None):
    """True for a file that looks like an unfinished download AND was touched within PARTIAL_GRACE seconds."""
    name = os.path.basename(path).lower()
    if not (name.endswith(PARTIAL) or name.startswith(PARTIAL_PREFIX)):
        return False
    if mtime is None:
        return True
    return (time.time() if now is None else now) - mtime < PARTIAL_GRACE


def on_battery():
    """True only when a battery exists and no mains supply reports online."""
    base = Path("/sys/class/power_supply")
    mains, bat = [], False
    try:
        for d in base.iterdir():
            kind = read(str(d / "type"), "").strip()
            if kind == "Battery" and read(str(d / "scope"), "").strip().lower() != "device":
                bat = True
            elif kind in ("Mains", "USB", "USB_C", "USB_PD"):
                mains.append(read(str(d / "online"), "0").strip() == "1")
    except OSError:
        return False
    return bat and not any(mains)


def machine_busy(limit=0.6):
    try:
        return os.getloadavg()[0] / (os.cpu_count() or 1) > limit
    except OSError:
        return False


class Manifest:
    """What the scheduled scan has already checked: path -> (mtime, size, when). Lets repeat scans skip unchanged files."""

    def __init__(self, path):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(str(path), check_same_thread=False, timeout=30)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("CREATE TABLE IF NOT EXISTS f(path TEXT PRIMARY KEY, mtime_ns INTEGER, size INTEGER, scanned INTEGER)")
        self.n = 0

    def get(self, path):
        with self.lock:
            return self.db.execute("SELECT mtime_ns,size,scanned FROM f WHERE path=?", (path,)).fetchone()

    def put(self, path, mtime_ns, size, when):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO f VALUES(?,?,?,?)", (path, mtime_ns, size, int(when)))
            self.n += 1
            if self.n % 200 == 0:
                self.db.commit()

    def prune(self, before):
        with self.lock:
            self.db.execute("DELETE FROM f WHERE scanned<?", (int(before),))
            self.db.commit()

    def close(self):
        with self.lock:
            try:
                self.db.commit()
                self.db.close()
            except sqlite3.Error:
                pass
SKIP_NAMES = {"node_modules", ".git", "__pycache__", ".cache"}
FULLSCAN_FILE = engine.CACHE_DIR / "fullscan.json"
SKIP_PREFIXES = tuple(str(HOME / p) for p in (
    ".cache", ".local/share/Trash", ".mozilla", ".config/google-chrome", ".config/chromium", ".config/BraveSoftware",
    ".local/share/ironclad", ".local/share/Steam", ".steam", ".cargo", ".rustup", ".npm", ".wine")) + (str(engine.CACHE_DIR),)
UNIT_NAME = "ironclad-watch.service"


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


class Inotify:
    """Minimal inotify wrapper using ctypes (no third-party packages)."""

    def __init__(self):
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        self.fd = self.libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1 failed")
        self.wd_path = {}

    def add(self, path):
        """Returns True on success, False if the folder vanished, raises OSError(ENOSPC) at the watch limit."""
        wd = self.libc.inotify_add_watch(self.fd, os.fsencode(path), MASK)
        if wd < 0:
            err = ctypes.get_errno()
            if err == errno.ENOSPC:
                raise OSError(err, "inotify watch limit reached")
            return False
        self.wd_path[wd] = path
        return True

    def events(self):
        try:
            data = os.read(self.fd, 65536)
        except BlockingIOError:
            return
        off = 0
        while off + 16 <= len(data):
            wd, mask, _cookie, ln = struct.unpack_from("iIII", data, off)
            name = data[off + 16: off + 16 + ln].split(b"\0", 1)[0]
            off += 16 + ln
            yield wd, mask, os.fsdecode(name)


class Watcher:
    # Class-level fallbacks so a Watcher built without __init__ (as the unit tests do) still behaves.
    settle = SETTLE_SECONDS
    lock = threading.RLock()
    retries = {}
    deferred = {}
    pending = {}
    last_event = 0.0

    def __init__(self):
        self.conf = engine.load_conf()
        self.engine = engine.Engine(self.conf)
        self.ino = Inotify()
        self.watched = set()
        self.overflow = []            # folders we could not watch live -> covered by sweeps
        self.pending = {}
        self.retries = {}
        self.deferred = {}
        self.seen = {}
        self.files_checked = 0
        self.scan_errors = 0
        self.last_error = ""
        self.db_update_error = ""
        self.db_update_running = False
        self.last_event = 0.0
        self.last_burst = 0.0
        self.running = True
        self.noisy = {}               # rule -> timestamps, to stop one incident from raising 100 alerts
        self.own_dirs = (os.path.dirname(os.path.realpath(__file__)), "/opt/ironclad")
        self.flags = {"sweep": False, "reload": False, "full": False}
        self.lock = threading.RLock()          # the scheduled-scan thread and the event loop share counters and the alert file
        self.deferred = {}                     # unfinished-download markers: path -> time to look again
        self.retries = {}
        self.full_running = False
        self.full_files = 0
        self.full_state = self.load_full_state()
        self.manifest = None
        self.settle = float(self.conf.get("settle_seconds", SETTLE_SECONDS))
        self.started = time.time()
        self.limit = int(read("/proc/sys/fs/inotify/max_user_watches", "8192") or 8192)
        self.budget = min(int(self.limit * 0.5), 20000)
        self.startup_files = {str(HOME / n) for n in (".bashrc", ".bash_profile", ".profile", ".zshrc", ".xprofile",
                                                     ".xinitrc", ".ssh/authorized_keys", ".config/fish/config.fish")}
        self.startup_dirs = {str(HOME / ".config/autostart"), str(HOME / ".config/systemd/user")}
        self.roots = [HOME / d for d in ("Downloads", "Desktop", "Documents", ".local/bin", ".config/autostart",
                                          ".config/systemd/user", ".ssh")] + [Path(p) for p in ("/tmp", "/var/tmp", "/dev/shm")]
        user = os.environ.get("USER") or HOME.name           # USB sticks and cards: files arriving from outside
        self.roots += [Path("/run/media") / user, Path("/media") / user]
        self.roots += [Path(p) for p in self.conf.get("extra_paths", [])]

    # ------------------------------------------------------------------ watching
    def excluded(self, path, name=""):
        return name in SKIP_NAMES or path.startswith(SKIP_PREFIXES) or path.startswith(self.own_dirs)

    def add_tree(self, root, recursive=True):
        stack = [str(root)]
        while stack:
            cur = stack.pop()
            if cur in self.watched or self.excluded(cur, os.path.basename(cur)):
                continue
            if len(self.watched) >= self.budget:
                self.overflow.append(cur)
                continue
            try:
                if not self.ino.add(cur):
                    continue
            except OSError:
                self.overflow.append(cur)
                self.budget = len(self.watched)
                continue
            self.watched.add(cur)
            if not recursive:
                continue
            try:
                with os.scandir(cur) as it:
                    stack.extend(e.path for e in it if e.is_dir(follow_symlinks=False))
            except OSError:
                pass

    def setup_watches(self):
        for r in self.roots:                       # most dangerous places first
            if r.is_dir():
                self.add_tree(r)
        self.add_tree(HOME, recursive=False)       # shell startup files live directly in $HOME
        self.add_tree(HOME)                        # the rest of your home, as far as the budget allows

    # ------------------------------------------------------------------ scanning
    def scan_path(self, p, settle=False):
        """Check one file. Returns True if it was inspected. settle=True (real-time path) waits for a file that is
        still changing instead of reading half a download."""
        try:
            st = os.lstat(p)
        except OSError:
            return False
        if not stat.S_ISREG(st.st_mode) or self.excluded(p):
            return False
        if is_partial(p, st.st_mtime):
            if len(self.deferred) < 2000:
                self.deferred[p] = st.st_mtime + PARTIAL_GRACE + 5
            return False
        if settle and time.time() - st.st_mtime < self.settle and self.retries.get(p, 0) < 20:
            self.retries[p] = self.retries.get(p, 0) + 1
            self.pending[p] = time.time()                  # still being written: look again shortly
            self.last_event = time.time()
            return False
        self.retries.pop(p, None)
        key = (st.st_mtime_ns, st.st_size, st.st_mode)
        if self.seen.get(p) == key:
            return True
        try:
            findings = self.engine.inspect_file(p, st, text_rules=p.startswith(guard.CONTENT_PREFIXES))
            if not findings and (p in self.startup_files or os.path.dirname(p) in self.startup_dirs):
                findings += self.check_startup(p)
        except Exception as exc:
            self.scan_errors += 1
            self.last_error = f"scan {p}: {type(exc).__name__}: {exc}"[:1000]
            log(f"ERROR {self.last_error}")
            return False  # don't mark it seen; a later event/sweep can retry
        with self.lock:
            if len(self.seen) > 5000:
                self.seen.clear()
            self.seen[p] = key
            self.files_checked += 1
        for f in findings:
            try:
                self.raise_alert(f)
            except Exception as exc:
                self.scan_errors += 1
                self.last_error = f"alert {p}: {type(exc).__name__}: {exc}"[:1000]
                log(f"ERROR {self.last_error}")
        return True

    @staticmethod
    def check_startup(p):
        text = read(p)
        hits = [f for f in guard.analyze_text(text) if f["severity"] == "high"]
        if re_tmp_exec(text):
            hits.append({"id": "autostart-temp", "why": "Starts a program from a temporary folder."})
        return [engine.finding(p, "high", "startup-file-changed",
                               "A startup file was changed and now contains: " + h["why"]) for h in hits[:1]]

    def authorized(self):
        """Paths the user authorized (Authorize all / Ignore). Re-read only when the file changed."""
        try:
            stamp = guard.IGNORE_FILE.stat().st_mtime_ns
        except OSError:
            self._auth_stamp, self._auth_paths = None, set()
            return self._auth_paths
        if getattr(self, "_auth_stamp", None) != stamp:
            self._auth_stamp, self._auth_paths = stamp, guard.load_ignore()
        return self._auth_paths

    def raise_alert(self, f):
        with self.lock:
            return self._raise_alert(f)

    def _raise_alert(self, f):
        if not isinstance(f, dict) or not isinstance(f.get("path"), str) or not isinstance(f.get("rule"), str):
            raise ValueError("malformed scanner finding")
        if f["rule"] in ("ransomware-extension", "ransom-note"):       # the burst alert covers the rest
            recent = [x for x in self.noisy.get(f["rule"], []) if time.time() - x < 60]
            self.noisy[f["rule"]] = recent + [time.time()]
            if len(recent) >= 3:
                return
        if f["path"] in self.authorized():              # the user authorized this file: no alert, no containment
            return
        action, qid = engine.contain(f["path"], f, self.conf)
        alert, created = engine.add_alert(f, action, qid)
        if not created:
            return
        log(f"ALERT [{f['severity']}] {f['rule']} {f['path']} -> {action}")
        if self.conf.get("notify", True) and shutil.which("notify-send"):
            body = f"{os.path.basename(f['path'])}\n{f['why']}\nAction taken: {action}"
            subprocess.Popen(["notify-send", "-u", "critical", "-a", "IRONCLAD", "Threat detected", body],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        waybar.poke_waybar()

    def ransomware_burst(self, paths):
        names = [p for p in paths if os.path.splitext(p)[1].lower() in engine.RANSOM_EXTS
                 or engine.RANSOM_NOTE.search(os.path.basename(p))]
        if len(names) >= 10 and time.time() - self.last_burst > 300:
            self.last_burst = time.time()
            self.raise_alert(engine.finding(os.path.dirname(names[0]), "high", "ransomware-burst",
                                            f"{len(names)} files with ransomware-style names appeared within seconds. If you "
                                            "did not do this: disconnect the network and shut the computer down."))

    def process_pending(self, only_ready=False):
        """Check queued files. only_ready=True (the event loop) takes just the files that stopped changing."""
        now = time.time()
        paths = sorted(p for p, t in self.pending.items() if not only_ready or now - t >= self.settle)
        for p in paths:
            self.pending.pop(p, None)
        try:
            self.ransomware_burst(paths)
        except Exception as exc:
            self.scan_errors += 1
            self.last_error = f"ransomware burst analysis: {type(exc).__name__}: {exc}"[:1000]
            log(f"ERROR {self.last_error}")
        for p in paths:
            self.scan_path(p, settle=only_ready)
            time.sleep(0.003)             # breathe: keeps old disks responsive
        self.flush_status()

    def sweep(self, since):
        """Catch-up scan of folders without live watches (and a start-up check of recent downloads)."""
        targets = [str(r) for r in self.roots if r.is_dir()] + list(self.overflow)
        n = 0
        for root in targets:
            stack = [root]
            while stack and self.running:
                cur = stack.pop()
                try:
                    with os.scandir(cur) as it:
                        entries = list(it)
                except OSError:
                    continue
                for e in entries:
                    try:
                        if e.is_symlink():
                            continue
                        if e.is_dir(follow_symlinks=False):
                            if not self.excluded(e.path, e.name):
                                stack.append(e.path)
                        elif e.stat(follow_symlinks=False).st_mtime >= since:
                            self.scan_path(e.path)
                            n += 1
                            if n % 50 == 0:
                                time.sleep(0.02)
                    except OSError:
                        continue
        return n

    # ------------------------------------------------------------------ scheduled full scan
    @staticmethod
    def load_full_state():
        try:
            data = json.loads(read(str(FULLSCAN_FILE), "{}") or "{}")
            return data if isinstance(data, dict) else {}
        except ValueError:
            return {}

    def next_full_scan(self):
        hours = int(self.conf.get("full_scan_hours", 24))
        if hours <= 0:
            return None
        last = self.full_state.get("last_end") or 0
        return last + hours * 3600 if last else self.started + 600     # first run: ten minutes after start-up

    def start_full_scan(self):
        if self.full_running or not self.running:
            return False
        self.full_running = True
        self.full_files = 0
        threading.Thread(target=self._full_scan, name="ironclad-full-scan", daemon=True).start()
        return True

    def _wait_for_quiet(self):
        """Pause while the computer is busy or (unless allowed) on battery. Returns False if the watcher is stopping."""
        waited = 0
        while self.running and (machine_busy() or (on_battery() and not self.conf.get("scan_on_battery"))):
            time.sleep(15)
            waited += 15
            if waited % 300 == 0:
                self.flush_status()
        return self.running

    def _full_scan(self):
        """Low-priority incremental scan: files already checked and unchanged are skipped (until rescan_days), the rest are
        checked with a duty cycle so the scan uses only a small share of one CPU. Runs in its own thread."""
        started = time.time()
        try:
            try:
                os.setpriority(os.PRIO_PROCESS, threading.get_native_id(), 19)
            except (OSError, AttributeError):
                pass
            if self.manifest is None:
                self.manifest = Manifest(engine.CACHE_DIR / "scanned.sqlite")
            rescan = int(self.conf.get("rescan_days", 7)) * 86400
            pause = max(0.0, 100.0 / int(self.conf.get("scan_duty_percent", 20)) - 1.0)
            checked = skipped = 0
            roots = [HOME] + [r for r in self.roots if r.is_dir() and not str(r).startswith(str(HOME))]
            self.log_full("started")
            for root in roots:
                stack = [str(root)]
                while stack and self.running:
                    cur = stack.pop()
                    try:
                        with os.scandir(cur) as it:
                            entries = list(it)
                    except OSError:
                        continue
                    for e in entries:
                        if not self.running:
                            break
                        try:
                            if e.is_symlink():
                                continue
                            if e.is_dir(follow_symlinks=False):
                                if not self.excluded(e.path, e.name):
                                    stack.append(e.path)
                                continue
                            st = e.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if not stat.S_ISREG(st.st_mode) or self.excluded(e.path):
                            continue
                        row = self.manifest.get(e.path)
                        if row and row[0] == st.st_mtime_ns and row[1] == st.st_size and started - row[2] < rescan:
                            skipped += 1
                            continue
                        if not self._wait_for_quiet():
                            break
                        t0 = time.perf_counter()
                        if self.scan_path(e.path):
                            self.manifest.put(e.path, st.st_mtime_ns, st.st_size, time.time())
                            checked += 1
                            self.full_files = checked
                        time.sleep(min(2.0, max(0.002, (time.perf_counter() - t0) * pause)))
            self.manifest.prune(started - 3 * rescan)             # forget files that no longer exist or were not seen for long
            if self.running:
                self.full_state = {"last_start": int(started), "last_end": int(time.time()), "checked": checked,
                                   "skipped": skipped, "seconds": int(time.time() - started)}
                guard._save_json(FULLSCAN_FILE, self.full_state)
                self.log_full(f"finished: {checked:,} checked, {skipped:,} unchanged and skipped")
        except Exception as exc:
            self.scan_errors += 1
            self.last_error = f"scheduled scan: {type(exc).__name__}: {exc}"[:1000]
            log(f"ERROR {self.last_error}")
        finally:
            self.full_running = False
            self.flush_status()

    @staticmethod
    def log_full(msg):
        log(f"scheduled scan {msg}")

    # ------------------------------------------------------------------ housekeeping
    def update_db_async(self):
        import threading
        if self.db_update_running:
            return
        self.db_update_running = True
        self.db_update_error = ""

        feeds = list(self.conf.get("feeds", []))
        api_key = self.conf.get("abusech_key", "")
        blocklist = guard.BLOCKLIST_FILE

        def work():
            try:
                try:
                    os.nice(19)
                except OSError:
                    pass
                n = engine.HashDB.update(feeds, api_key, [blocklist])
                self.engine.db.reload()
                log(f"hash database updated: {n:,} entries")
            except Exception as exc:
                self.db_update_error = f"{type(exc).__name__}: {exc}"[:1000]
                log(f"hash database update failed: {self.db_update_error}")
            finally:
                self.db_update_running = False
                self.flush_status()
        threading.Thread(target=work, name="ironclad-db-update", daemon=True).start()

    def flush_status(self, alive=True):
        try:
            db_mtime = int(engine.HASH_DB_FILE.stat().st_mtime) if engine.HASH_DB_FILE.exists() else 0
            guard._save_json(engine.STATUS_FILE, {
                "pid": os.getpid() if alive else 0, "signatures": self.engine.db.count,
                "signature_db_updated": db_mtime,
                "signature_db_age_seconds": max(0, int(time.time()) - db_mtime) if db_mtime else None,
                "signature_update_running": self.db_update_running,
                "signature_update_error": self.db_update_error,
                "clamd": bool(self.engine.clam and self.engine.clam.path), "watches": len(self.watched),
                "watch_limit": self.limit, "overflow": len(self.overflow), "files_checked": self.files_checked,
                "scan_errors": self.scan_errors, "last_error": self.last_error,
                "full_scan_hours": int(self.conf.get("full_scan_hours", 24)), "full_scan_running": self.full_running,
                "full_scan_files": self.full_files, "full_scan_last": self.full_state.get("last_end") or 0,
                "full_scan_next": self.next_full_scan() or 0, "settle_seconds": self.settle,
                "engine": self.engine.describe(), "time": int(time.time())})
        except Exception as exc:
            self.last_error = f"status write: {type(exc).__name__}: {exc}"[:1000]
            log(f"ERROR {self.last_error}")

    # ------------------------------------------------------------------ main loop
    def run(self):
        """Run the watcher and always release process-wide signal and file-descriptor state."""
        try:
            return self._run()
        finally:
            try:
                if hasattr(self, "_old_wakeup_fd"):
                    signal.set_wakeup_fd(self._old_wakeup_fd)
            except (OSError, ValueError):
                pass
            for fd in getattr(self, "_signal_pipe", ()):
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                os.close(self.ino.fd)
            except (AttributeError, OSError):
                pass
            try:
                self.flush_status(alive=False)
            except Exception:
                pass

    def _run(self):
        engine.CACHE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        lock = open(str(engine.CACHE_DIR / "watch.lock"), "w")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            log("another IRONCLAD watcher is already running")
            return 1
        try:
            os.nice(19)
        except OSError:
            pass
        r, w = os.pipe()
        self._signal_pipe = (r, w)
        os.set_blocking(w, False)
        self._old_wakeup_fd = signal.set_wakeup_fd(w)
        for sig, flag in ((signal.SIGHUP, "reload"), (signal.SIGUSR1, "sweep"), (signal.SIGUSR2, "full")):
            signal.signal(sig, lambda s, f, flag=flag: self.flags.__setitem__(flag, True))
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda s, f: setattr(self, "running", False))

        self.setup_watches()
        log(f"watching {len(self.watched):,} folders (budget {self.budget:,}, {len(self.overflow)} left to sweeps); "
            f"engine: {self.engine.describe()}")
        poll = select.poll()
        poll.register(self.ino.fd, select.POLLIN)
        poll.register(r, select.POLLIN)
        now = time.time()
        next_sweep = now + int(self.conf["sweep_minutes"]) * 60
        db_old = (not engine.HASH_DB_FILE.exists()) or now - engine.HASH_DB_FILE.stat().st_mtime > 86400
        next_update = now + (5 if db_old else 86400)
        self.sweep(now - 86400)                        # anything dropped while the watcher was off
        self.flush_status()
        waybar.poke_waybar()

        while self.running:
            now = time.time()
            next_full = self.next_full_scan()
            timeout = min(next_sweep, next_update, next_full or next_sweep) - now
            if self.pending:
                timeout = min(timeout, self.settle - (now - min(self.pending.values())))
            if self.deferred:
                timeout = min(timeout, min(self.deferred.values()) - now)
            for fd, _ev in poll.poll(max(timeout, 0.05) * 1000):
                if fd == r:
                    os.read(r, 4096)
                    continue
                for wd, mask, name in self.ino.events():
                    if mask & IN_Q_OVERFLOW:
                        self.flags["sweep"] = True
                    elif mask & IN_IGNORED:
                        self.ino.wd_path.pop(wd, None)
                    else:
                        base = self.ino.wd_path.get(wd)
                        if base is None:
                            continue
                        path = os.path.join(base, name) if name else base
                        if mask & IN_ISDIR:
                            if mask & (IN_CREATE | IN_MOVED_TO):
                                self.add_tree(path)
                                self.flags["sweep"] = bool(mask & IN_MOVED_TO) or self.flags["sweep"]
                        elif mask & (IN_CLOSE_WRITE | IN_MOVED_TO | IN_ATTRIB):
                            self.pending[path] = now
                            self.last_event = now
            now = time.time()
            if self.deferred:                                  # unfinished-download markers whose grace period ended
                for p in [p for p, t in self.deferred.items() if t <= now]:
                    del self.deferred[p]
                    self.pending[p] = now - self.settle
            if self.pending:
                self.process_pending(only_ready=len(self.pending) < 300)
            if self.flags["reload"]:
                self.flags["reload"] = False
                try:
                    new_conf = engine.load_conf()
                    new_engine = engine.Engine(new_conf)
                    self.conf, self.engine = new_conf, new_engine
                    log("configuration reloaded")
                except Exception as exc:
                    self.last_error = f"configuration reload: {type(exc).__name__}: {exc}"[:1000]
                    log(f"ERROR {self.last_error}; retaining previous configuration")
            nf = self.next_full_scan()
            if self.flags["full"] or (nf and now >= nf):
                self.flags["full"] = False
                self.start_full_scan()
            if self.flags["sweep"] or now >= next_sweep:
                self.flags["sweep"] = False
                next_sweep = now + int(self.conf["sweep_minutes"]) * 60
                self.sweep(now - int(self.conf["sweep_minutes"]) * 60 - 60)
                self.flush_status()
            if now >= next_update:
                next_update = now + 86400
                self.update_db_async()
        self.flush_status(alive=False)
        if self.manifest is not None:
            self.manifest.close()
        waybar.poke_waybar()
        log("stopped")
        return 0


def re_tmp_exec(text):
    import re
    return re.search(r"^(?:Exec|ExecStart)=\s*(?:/tmp/|/var/tmp/|/dev/shm/)", text, re.M) is not None


# ==========================================================================
# USER SETUP (systemd user service or autostart, plus Waybar)
# ==========================================================================
def systemd_user_ok():
    if not shutil.which("systemctl"):
        return False
    try:
        return subprocess.run(["systemctl", "--user", "show-environment"], capture_output=True, timeout=5).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def unit_text():
    return ("[Unit]\nDescription=IRONCLAD real-time file guard\n\n[Service]\nType=simple\n"
            f"ExecStart={sys.executable} {os.path.realpath(__file__)} run\nRestart=on-failure\nRestartSec=5\n"
            "Nice=19\nIOSchedulingClass=idle\nNoNewPrivileges=yes\n\n[Install]\nWantedBy=default.target\n")


def autostart_path():
    return Path(os.environ.get("XDG_CONFIG_HOME", HOME / ".config")) / "autostart" / "ironclad-watch.desktop"


def setup_user(with_waybar=True):
    msgs = []
    engine.save_default_conf()
    msgs.append(f"Settings file: {engine.WATCH_CONF}")
    if systemd_user_ok():
        unit = Path(os.environ.get("XDG_CONFIG_HOME", HOME / ".config")) / "systemd/user" / UNIT_NAME
        unit.parent.mkdir(parents=True, exist_ok=True)
        unit.write_text(unit_text())
        subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True)
        res = subprocess.run(["systemctl", "--user", "enable", "--now", UNIT_NAME], capture_output=True, text=True)
        subprocess.run(["systemctl", "--user", "restart", UNIT_NAME], capture_output=True)
        msgs.append("Background protection enabled (systemd user service)." if res.returncode == 0
                    else f"Could not enable the service: {res.stderr.strip()}")
    else:
        auto = autostart_path()
        auto.parent.mkdir(parents=True, exist_ok=True)
        auto.write_text("[Desktop Entry]\nType=Application\nName=IRONCLAD watcher\n"
                        f"Exec={sys.executable} {os.path.realpath(__file__)} run\nX-GNOME-Autostart-enabled=true\n"
                        "NoDisplay=true\n")
        old = json.loads(read(engine.STATUS_FILE, "{}") or "{}").get("pid")
        try:                                           # upgrading: stop the old watcher so the new code runs
            if old:
                os.kill(int(old), signal.SIGTERM)
                time.sleep(1.2)
        except (OSError, ValueError):
            pass
        subprocess.Popen([sys.executable, os.path.realpath(__file__), "run"], start_new_session=True,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        msgs.append("No systemd user session: installed an autostart entry and (re)started the watcher.")
    try:                                           # v12.19: clipboard guard (own small process, popup on a dangerous copy)
        import ironclad_clipguard
        msgs += ironclad_clipguard.setup()
    except Exception as exc:
        msgs.append(f"Clipboard guard could not be set up: {type(exc).__name__}: {exc}")
    if with_waybar and os.path.isdir(waybar.WAYBAR_DIR):
        msgs += waybar.install()[1]
    elif with_waybar:
        msgs.append("Waybar config folder not found: skipping the Waybar module.")
    return msgs


def remove_user():
    msgs = []
    if systemd_user_ok():
        subprocess.run(["systemctl", "--user", "disable", "--now", UNIT_NAME], capture_output=True)
    for p in (Path(os.environ.get("XDG_CONFIG_HOME", HOME / ".config")) / "systemd/user" / UNIT_NAME, autostart_path()):
        try:
            p.unlink()
        except OSError:
            pass
    pid = json.loads(read(engine.STATUS_FILE, "{}") or "{}").get("pid")
    if pid:
        try:
            os.kill(int(pid), signal.SIGTERM)
        except (OSError, ValueError):
            pass
    try:
        import ironclad_clipguard
        msgs += ironclad_clipguard.remove()
    except Exception:
        pass
    msgs.append("Background protection removed.")
    msgs += waybar.uninstall()[1]
    return msgs


def main(argv):
    cmd = argv[1] if len(argv) > 1 else "status"
    if cmd == "run":
        try:
            return Watcher().run()
        except Exception as exc:
            log(f"FATAL watcher stopped: {type(exc).__name__}: {exc}")
            return 1
    if cmd == "status":
        try:
            status = json.loads(read(engine.STATUS_FILE, "{}") or "{}")
            if not isinstance(status, dict):
                status = {}
        except (TypeError, ValueError):
            status = {}
        print(json.dumps(status, indent=2))
        return 0
    if cmd == "scan-now":                      # start the scheduled full scan right now (needs the watcher to be running)
        pid = json.loads(read(engine.STATUS_FILE, "{}") or "{}").get("pid")
        try:
            os.kill(int(pid), signal.SIGUSR2)
            print("Full scan requested.")
            return 0
        except (OSError, TypeError, ValueError):
            print("The watcher is not running (start it with: ironclad --setup-user).")
            return 1
    if cmd == "update-db":
        conf = engine.load_conf()
        print(f"{engine.HashDB.update(conf['feeds'], conf.get('abusech_key', ''), [guard.BLOCKLIST_FILE]):,} hashes")
        return 0
    if cmd == "scan":
        eng, total = engine.Engine(), 0
        own_dirs = (os.path.dirname(os.path.realpath(__file__)), guard.core.INSTALL_DIR)
        for target in argv[2:]:
            files = [target] if os.path.isfile(target) else [os.path.join(d, f) for d, _, fs in os.walk(target) for f in fs]
            for p in files:
                real_path = os.path.realpath(p)
                try:
                    if any(os.path.commonpath((real_path, os.path.realpath(root))) == os.path.realpath(root)
                           for root in own_dirs if os.path.exists(root)):
                        continue
                except ValueError:
                    pass
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                # Rule source and detector test fixtures are not executable user content.
                text_rules = real_path.startswith((str(guard.HOME), "/home/", "/root/", "/tmp/", "/var/tmp/", "/dev/shm/", "/srv/"))
                try:
                    findings = eng.inspect_file(p, st, text_rules=text_rules)
                except Exception as exc:
                    print(f"[ERROR ] scan failure           {p}: {type(exc).__name__}: {exc}", file=sys.stderr)
                    continue
                for f in findings:
                    total += 1
                    print(f"[{f['severity'].upper():6}] {f['rule']:22} {f['path']}\n         {f['why']}")
        print(f"{total} finding(s). Engine: {eng.describe()}")
        return 0
    if cmd == "setup-user":
        print("\n".join(setup_user()))
        return 0
    if cmd == "remove-user":
        print("\n".join(remove_user()))
        return 0
    print(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
