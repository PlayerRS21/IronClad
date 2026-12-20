#!/usr/bin/env python3
"""Security Centre data layer for the GTK application (new in v12.15). No GTK here.

Everything on the Security page comes from files the existing backend already
writes; this module only READS them (the one exception is ScanJob, which drives
the existing ``ironclad_guard.Scanner`` exactly as the Tk app does).

    ~/.cache/ironclad/status.json      written by ironclad_watch.py (the background watcher)
    ~/.cache/ironclad/alerts.json      alerts raised by the watcher
    ~/.local/share/ironclad/quarantine/index.json   quarantine index (ironclad_guard)

Honesty rules (they are enforced by tests):
  * "protected" is reported ONLY when the watcher process is alive, the status
    file is readable and there is nothing open to review. A missing or unreadable
    status file is "unknown", never "protected".
  * A failed read is never turned into "all clear".
  * Nothing is invented: no sample threats, no placeholder events.
Only features that exist in the backend are exposed: real-time file watching,
manual scans, quarantine, hash database/ClamAV status, alert history. Clipboard
protection, USB trust and the other privacy controls live in the legacy Tk
application and are NOT represented here as if they were connected.
"""
from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

LOG = logging.getLogger("ironclad.ui.security")

PROTECTED, SCANNING, WARNING, THREAT, UNKNOWN = "protected", "scanning", "warning", "threat", "unknown"
STATES = (PROTECTED, SCANNING, WARNING, THREAT, UNKNOWN)

# alert severity (backend) -> event severity (UI)
_SEVERITY = {"high": "critical", "medium": "warning", "low": "info"}
SIGNATURE_STALE_SECONDS = 7 * 86400
_QID = re.compile(r"q-[0-9a-f]{32}")


# --------------------------------------------------------------------------- #
# Reading backend files (each reader isolates its own failure)
# --------------------------------------------------------------------------- #
def default_paths() -> Dict[str, str]:
    """Locations used by the backend. Imported lazily so this module stays cheap to import."""
    import ironclad_engine as engine
    import ironclad_guard as guard
    return {"status": str(engine.STATUS_FILE), "alerts": str(engine.ALERTS_FILE),
            "quarantine": str(guard.QUARANTINE_INDEX)}


def _read_json(path: str):
    """Return (data, error). error is None on success, 'missing' if the file does not exist."""
    try:
        with open(path, "r", encoding="utf-8") as stream:
            return json.load(stream), None
    except FileNotFoundError:
        return None, "missing"
    except PermissionError:
        return None, "permission denied"
    except (OSError, ValueError) as exc:
        return None, f"{type(exc).__name__}: {exc}"[:160]


def watcher_process_state(pid: Any, proc_root: str = "/proc") -> str:
    """'running', 'stopped' or 'unknown' for the pid recorded by the watcher.

    A recycled pid (some other program now owns it) is 'stopped': the command line
    must mention ironclad_watch. If the command line cannot be read but the pid
    exists, the answer is 'unknown' rather than a guess.
    """
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return "stopped"
    if pid <= 0:
        return "stopped"
    cmd_path = os.path.join(proc_root, str(pid), "cmdline")
    try:
        with open(cmd_path, "rb") as stream:
            cmd = stream.read(4096).replace(b"\0", b" ").decode("utf-8", "replace")
    except FileNotFoundError:
        return "stopped"
    except OSError:
        return "unknown"
    return "running" if "ironclad_watch" in cmd else "stopped"


def load_quarantine(path: str) -> Dict[str, Any]:
    data, err = _read_json(path)
    if err == "missing":
        return {"items": [], "error": None}
    if err or not isinstance(data, dict):
        return {"items": [], "error": err or "index is not a dictionary"}
    items = []
    for qid, entry in data.items():
        if isinstance(qid, str) and _QID.fullmatch(qid) and isinstance(entry, dict):
            items.append({"qid": qid, "original": str(entry.get("original", "?"))[:400],
                          "reason": str(entry.get("reason", ""))[:300],
                          "time": entry.get("time") if isinstance(entry.get("time"), (int, float)) else 0})
    items.sort(key=lambda i: -i["time"])
    return {"items": items, "error": None}


def build_events(alerts: Any, limit: int = 100) -> List[Dict[str, Any]]:
    """Alerts -> timeline events, newest first. Malformed entries are skipped, never invented."""
    events = []
    for a in alerts if isinstance(alerts, list) else []:
        if not isinstance(a, dict) or not isinstance(a.get("path"), str) or not isinstance(a.get("rule"), str):
            continue
        resolved = a.get("status") == "dismissed"
        severity = "resolved" if resolved else _SEVERITY.get(a.get("severity"), "info")
        stamp = a.get("time") if isinstance(a.get("time"), (int, float)) else 0
        action = str(a.get("action", "flagged"))
        qid = a.get("qid") if isinstance(a.get("qid"), str) and _QID.fullmatch(a.get("qid", "")) else ""
        events.append({
            "id": str(a.get("id", "")), "time": stamp, "severity": severity,
            "original_severity": _SEVERITY.get(a.get("severity"), "info"),
            "source": "Real-time watcher", "rule": a["rule"][:60],
            "description": str(a.get("why", ""))[:400], "subject": a["path"][:400],
            "confidence": str(a.get("confidence", "")), "action_taken": action, "qid": qid,
            "resolved": resolved,
            "actions": available_actions(action, qid, resolved)})
    events.sort(key=lambda e: -e["time"])
    return events[:limit]


def available_actions(action_taken: str, qid: str, resolved: bool) -> List[str]:
    """Which responses the backend can really perform for this alert (same as the Tk app)."""
    if resolved:
        return []
    acts = ["dismiss"]
    if action_taken == "quarantined" and qid:
        acts.insert(0, "restore")
    elif action_taken in ("flagged", "exec-stripped"):
        acts.insert(0, "quarantine")
    return acts


# --------------------------------------------------------------------------- #
# Snapshot and overall state
# --------------------------------------------------------------------------- #
def collect(paths: Optional[Dict[str, str]] = None, now: Optional[float] = None,
            proc_root: str = "/proc") -> Dict[str, Any]:
    """Read everything once (call from a worker thread). Never raises."""
    now = time.time() if now is None else now
    try:
        paths = paths or default_paths()
    except Exception as exc:                       # backend import failure must not break the UI
        LOG.exception("security backend could not be imported")
        return {"time": now, "backend_error": f"{type(exc).__name__}: {exc}"[:200], "status": None,
                "status_error": "backend unavailable", "watcher": "unknown", "alerts": [], "alerts_error": None,
                "quarantine": {"items": [], "error": None}, "events": []}
    status, status_err = _read_json(paths["status"])
    if status_err is None and not isinstance(status, dict):
        status, status_err = None, "status file is not a dictionary"
    alerts, alerts_err = _read_json(paths["alerts"])
    if alerts_err == "missing":
        alerts, alerts_err = [], None             # no alert file simply means no alerts were ever raised
    if alerts_err is None and not isinstance(alerts, list):
        alerts, alerts_err = [], "alert file is not a list"
    watcher = watcher_process_state(status.get("pid"), proc_root) if status else (
        "stopped" if status_err == "missing" else "unknown")
    cg, _cg_err = _read_json(os.path.join(os.path.dirname(paths["status"]), "clipguard.json"))
    return {"time": now, "backend_error": None, "status": status, "status_error": status_err, "clipguard": cg if isinstance(cg, dict) else None,
            "watcher": watcher, "alerts": alerts or [], "alerts_error": alerts_err,
            "quarantine": load_quarantine(paths["quarantine"]), "events": build_events(alerts)}


def assess(snap: Dict[str, Any], scan: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Turn a snapshot (+ optional ScanJob snapshot) into the headline state and its evidence."""
    scan = scan or {}
    status = snap.get("status") or {}
    open_events = [e for e in snap.get("events", []) if not e["resolved"]]
    critical = [e for e in open_events if e["original_severity"] == "critical"]
    other_open = [e for e in open_events if e["original_severity"] != "critical"]
    reasons: List[str] = []       # why the headline is not "protected"
    coverage: List[str] = []      # honest notes that do not change the headline

    watcher = snap.get("watcher")
    monitoring_ok = watcher == "running"
    if snap.get("backend_error"):
        reasons.append(f"Security backend could not be loaded ({snap['backend_error']})")
    elif watcher == "stopped":
        reasons.append("Real-time file monitoring is not running (start it with: ironclad --setup-user)")
    elif watcher == "unknown":
        why = snap.get("status_error") or "process could not be verified"
        reasons.append(f"Real-time file monitoring could not be verified ({why})")
    if snap.get("alerts_error"):
        reasons.append(f"Alert history could not be read ({snap['alerts_error']})")
    if snap.get("quarantine", {}).get("error"):
        coverage.append(f"Quarantine index unreadable: {snap['quarantine']['error']}")

    warn_flags: List[str] = []
    if status.get("scan_errors"):
        warn_flags.append(f"The watcher reported {status['scan_errors']} scan error(s)")
    if status.get("last_error"):
        warn_flags.append(f"Watcher: {str(status['last_error'])[:160]}")
    if status.get("signature_update_error"):
        warn_flags.append(f"Signature update failed: {str(status['signature_update_error'])[:120]}")
    if scan.get("error"):
        warn_flags.append(f"Last manual scan failed: {str(scan['error'])[:120]}")

    if status:
        sigs = status.get("signatures")
        age = status.get("signature_db_age_seconds")
        if not sigs:
            coverage.append("Known-malware hash database is empty (heuristics and the test signature still work)")
        elif isinstance(age, (int, float)) and age > SIGNATURE_STALE_SECONDS:
            coverage.append(f"Hash database is {int(age // 86400)} days old")
        if not status.get("clamd"):
            coverage.append("ClamAV is not connected (hash and heuristic layers only)")
        if status.get("overflow"):
            coverage.append(f"{status['overflow']} folder(s) exceed the live-watch budget and are checked by periodic sweeps")

    findings_pending = len(scan.get("findings", [])) if scan.get("state") == "done" else 0

    if critical:
        state, headline = THREAT, f"{len(critical)} serious alert(s) need review"
        reasons = [f"{e['rule']}: {os.path.basename(e['subject']) or e['subject']}" for e in critical[:3]] + reasons
    elif scan.get("state") == "running":
        state, headline = SCANNING, "Scan in progress"
    elif other_open or warn_flags or findings_pending:
        state, headline = WARNING, "Attention recommended"
        reasons = ([f"{len(other_open)} open alert(s) of lower severity"] if other_open else []) + \
                  ([f"{findings_pending} finding(s) from the last manual scan"] if findings_pending else []) + \
                  warn_flags + reasons
    elif not monitoring_ok or reasons:
        # Monitoring not confirmed, or a state file could not be read: never claim protection.
        state, headline = UNKNOWN, "Protection status unknown"
    else:
        state, headline = PROTECTED, "No active threat detected"
        reasons = []
    detail = {
        PROTECTED: "Real-time monitoring is running and nothing is waiting for review. This reflects what the "
                   "available detectors can see; it is not a guarantee.",
        SCANNING: "A manual scan is running at low priority.",
        WARNING: "Review the items below.",
        THREAT: "Review the alerts below. Quarantined files can be restored.",
        UNKNOWN: "IRONCLAD cannot confirm that monitoring is active, so it does not claim protection.",
    }[state]
    return {"state": state, "headline": headline, "detail": detail, "reasons": reasons, "coverage": coverage,
            "monitoring_ok": monitoring_ok, "open_alerts": len(open_events), "critical": len(critical),
            "quarantined": len(snap.get("quarantine", {}).get("items", []))}


def _clip_text(cg: Any) -> str:
    if not isinstance(cg, dict) or not cg:
        return "not running (start it with: ironclad --setup-user)"
    pid = cg.get("pid")
    if not isinstance(pid, int) or pid <= 0 or not os.path.exists(f"/proc/{pid}"):
        return "not running (start it with: ironclad --setup-user)"
    return (f"running ({cg.get('backend', '?')}), {int(cg.get('blocked') or 0)} blocked, "
            f"{int(cg.get('authorized') or 0)} authorized for {int(cg.get('authorize_minutes') or 0)} min")


def _schedule_text(st: Dict[str, Any]) -> str:
    if not st:
        return "unknown"
    if st.get("full_scan_running"):
        return f"running now ({int(st.get('full_scan_files') or 0):,} files checked, low priority)"
    hours = st.get("full_scan_hours")
    if not isinstance(hours, int):
        return "unknown"
    if hours <= 0:
        return "off (new files are still checked as they arrive)"
    nxt = st.get("full_scan_next")
    when = ""
    if isinstance(nxt, (int, float)) and nxt > 0:
        d = int(nxt - time.time())
        when = ", next in " + ("less than a minute" if d < 60 else f"{d // 60} min" if d < 7200 else f"{d // 3600} h") if d > 0 else ", due now"
    return f"every {hours} h at low priority{when}"


def status_facts(snap: Dict[str, Any]) -> List[tuple]:
    """(label, value) rows for the engine card. Absent data says 'unknown', never a default."""
    st = snap.get("status") or {}

    def num(key, fmt="{:,}"):
        v = st.get(key)
        return fmt.format(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else "unknown"
    age = st.get("signature_db_age_seconds")
    age_txt = ("unknown" if not isinstance(age, (int, float)) else
               "less than an hour ago" if age < 3600 else f"{int(age // 3600)} h ago" if age < 172800 else f"{int(age // 86400)} days ago")
    watcher = {"running": "running", "stopped": "not running", "unknown": "unknown"}[snap.get("watcher", "unknown")]
    return [
        ("Real-time monitor", watcher),
        ("Engine layers", str(st.get("engine") or "unknown")[:200]),
        ("Known-bad hashes", num("signatures")),
        ("Hash database updated", age_txt + (" (update running)" if st.get("signature_update_running") else "")),
        ("ClamAV", "connected" if st.get("clamd") else "not connected" if st else "unknown"),
        ("Folders watched", num("watches") + (f" of {st['watch_limit']:,} allowed" if isinstance(st.get("watch_limit"), int) else "")),
        ("Files checked", num("files_checked")),
        ("Clipboard guard", _clip_text(snap.get("clipguard"))),
        ("Scheduled full scan", _schedule_text(st)),
        ("Last full scan", "never" if st and not st.get("full_scan_last") else time_ago(st.get("full_scan_last")) if st else "unknown"),
    ]


# --------------------------------------------------------------------------- #
# Manual scan job (wraps the existing guard.Scanner; owned by the App, not a page)
# --------------------------------------------------------------------------- #
class ScanJob:
    """One manual scan at a time, in a daemon worker thread, cancellable.

    ``scanner_factory`` defaults to ironclad_guard.Scanner (injectable for tests).
    The job outlives page rebuilds, so switching UI mode or leaving the page never
    cancels a scan; ``stop()`` is called on application shutdown.
    """
    MODES = ("quick", "user")

    def __init__(self, scanner_factory: Optional[Callable] = None):
        self._factory = scanner_factory
        self._lock = threading.Lock()
        self._scanner = None
        self._thread: Optional[threading.Thread] = None
        self.state = "idle"          # idle | running | done | stopped | failed
        self.mode = ""
        self.files = 0
        self.current = ""
        self.findings: List[Dict[str, Any]] = []
        self.error: Optional[str] = None
        self.started = 0.0
        self.finished = 0.0

    def _make(self, on_progress):
        if self._factory is not None:
            return self._factory(on_progress=on_progress)
        import ironclad_guard as guard
        return guard.Scanner(on_progress=on_progress)

    def start(self, mode: str) -> bool:
        if mode not in self.MODES:
            raise ValueError(f"unknown scan mode {mode!r}")
        with self._lock:
            if self.state == "running":
                return False
            self.state, self.mode, self.files, self.current = "running", mode, 0, ""
            self.findings, self.error, self.started, self.finished = [], None, time.time(), 0.0

        def progress(count, where):
            with self._lock:
                self.files, self.current = int(count), str(where)[:300]

        def work():
            try:
                scanner = self._make(progress)
                with self._lock:
                    self._scanner = scanner
                found = scanner.run(mode)
                with self._lock:
                    self.findings = list(found)
                    self.files = getattr(scanner, "files", self.files)
                    self.state = "stopped" if scanner.stop.is_set() else "done"
            except Exception as exc:                 # report; never crash the worker silently
                LOG.exception("manual scan failed")
                with self._lock:
                    self.state, self.error = "failed", f"{type(exc).__name__}: {exc}"[:300]
            finally:
                with self._lock:
                    self.finished = time.time()
                    self._scanner = None

        self._thread = threading.Thread(target=work, name="ironclad-manual-scan", daemon=True)
        self._thread.start()
        return True

    def stop(self) -> None:
        with self._lock:
            scanner = self._scanner
        if scanner is not None:
            scanner.stop.set()

    def remove_finding(self, finding: Dict[str, Any]) -> None:
        with self._lock:
            self.findings = [f for f in self.findings if f is not finding]

    def remove_findings(self, paths) -> None:
        """Drop every finding whose path is in ``paths`` (used after a bulk action)."""
        gone = set(paths)
        with self._lock:
            self.findings = [f for f in self.findings if f.get("path") not in gone]

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {"state": self.state, "mode": self.mode, "files": self.files, "current": self.current,
                    "findings": list(self.findings), "error": self.error,
                    "elapsed": (self.finished or time.time()) - self.started if self.started else 0.0}

    def join(self, timeout: float = 5.0) -> None:
        thread = self._thread
        if thread is not None:
            thread.join(timeout)


# --------------------------------------------------------------------------- #
# Bulk "Authorize all" (new in 12.16). GTK-free so it can be tested without a display.
# --------------------------------------------------------------------------- #
MAX_BULK = 2000          # hard ceiling per click; anything beyond stays listed for the next click
BULK_ACTIONS = ("quarantine", "ignore")


def bulk_targets(events: Any, findings: Any, action: str, limit: int = MAX_BULK) -> List[Dict[str, Any]]:
    """Everything one 'Authorize all' click would act on, de-duplicated by path.

    quarantine: open alerts the backend could quarantine, plus scan findings.
    ignore    : every open alert (dismissed) plus scan findings (added to the ignore list).
    Already-quarantined alerts are never touched by 'quarantine' (nothing left to do) and are
    only dismissed by 'ignore'.
    """
    if action not in BULK_ACTIONS:
        raise ValueError(f"unknown bulk action {action!r}")
    out: List[Dict[str, Any]] = []
    seen = set()
    for e in events if isinstance(events, list) else []:
        acts = e.get("actions") or []
        wanted = ("quarantine" in acts) if action == "quarantine" else ("dismiss" in acts)
        path = e.get("subject")
        if wanted and isinstance(path, str) and path and path not in seen:
            seen.add(path)
            out.append({"kind": "alert", "path": path, "id": e.get("id", ""),
                        "reason": f"{e.get('rule', '?')}: {e.get('description', '')}"[:300]})
    for f in findings if isinstance(findings, list) else []:
        path = f.get("path") if isinstance(f, dict) else None
        if isinstance(path, str) and path and path not in seen:
            seen.add(path)
            out.append({"kind": "finding", "path": path, "id": "",
                        "reason": f"{f.get('rule', '?')}: {f.get('why', '')}"[:300]})
    return out[:max(0, int(limit))]


def bulk_counts(targets: List[Dict[str, Any]]) -> Dict[str, int]:
    return {"alerts": sum(1 for t in targets if t["kind"] == "alert"),
            "findings": sum(1 for t in targets if t["kind"] == "finding"), "total": len(targets)}


def bulk_apply(targets: List[Dict[str, Any]], action: str, quarantine: Callable[[str, str], str],
               ignore_many: Callable[[List[str]], None], stop: Optional[Callable[[], bool]] = None,
               progress: Optional[Callable[[int, int], None]] = None) -> Dict[str, Any]:
    """Apply ``action`` to every target after ONE authentication. Worker thread only.

    One failing file never stops the others. Nothing is reported as done unless the backend call
    returned. ``alert_changes`` maps alert id -> fields to write, so the caller rewrites the alert
    file once instead of once per alert.
    """
    if action not in BULK_ACTIONS:
        raise ValueError(f"unknown bulk action {action!r}")
    done_paths: List[str] = []
    failed: List[Tuple[str, str]] = []
    alert_changes: Dict[str, Dict[str, Any]] = {}
    total = len(targets)
    cancelled = False
    if action == "ignore":
        paths = [t["path"] for t in targets]
        try:
            ignore_many(paths)
            done_paths = paths
            for t in targets:
                if t["kind"] == "alert" and t["id"]:
                    alert_changes[t["id"]] = {"status": "dismissed"}
        except Exception as exc:
            failed = [(p, f"{type(exc).__name__}: {exc}"[:160]) for p in paths]
    else:
        for n, t in enumerate(targets, 1):
            if stop is not None and stop():
                cancelled = True
                break
            try:
                qid = quarantine(t["path"], t["reason"])
                done_paths.append(t["path"])
                if t["kind"] == "alert" and t["id"]:
                    alert_changes[t["id"]] = {"action": "quarantined", "qid": qid}
            except Exception as exc:
                failed.append((t["path"], f"{type(exc).__name__}: {exc}"[:160]))
            if progress is not None and (n % 10 == 0 or n == total):
                progress(n, total)
    return {"action": action, "requested": total, "done": len(done_paths), "done_paths": done_paths,
            "failed": failed, "alert_changes": alert_changes, "cancelled": cancelled}


def bulk_summary(result: Dict[str, Any]) -> str:
    """One honest sentence for the toast."""
    verb = "Quarantined" if result["action"] == "quarantine" else "Ignored from now on:"
    text = f"{verb} {result['done']:,} of {result['requested']:,}."
    if result["failed"]:
        first = result["failed"][0]
        text += f" {len(result['failed']):,} could not be processed (first: {os.path.basename(first[0]) or first[0]} - {first[1]})."
    if result["cancelled"]:
        text += " Stopped early."
    return text


def time_ago(stamp: Any, now: Optional[float] = None) -> str:
    if not isinstance(stamp, (int, float)) or stamp <= 0:
        return "unknown time"
    delta = max(0, int((time.time() if now is None else now) - stamp))
    if delta < 60:
        return "just now"
    if delta < 3600:
        return f"{delta // 60} min ago"
    if delta < 86400:
        return f"{delta // 3600} h ago"
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(stamp))
