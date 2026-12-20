#!/usr/bin/env python3
"""System-health checks for the GTK System Health page (new in v12.14).

Two honest rules:
* A check that has no data is reported ``unchecked`` with the reason. It is never
  reported ``ok`` just because nothing looked wrong.
* Failed-service discovery runs ``systemctl`` with a timeout and a clean
  environment, and reports UNKNOWN (not "no failures") if it cannot run.
Nothing here changes the system.
"""
import math
import os
import subprocess
from typing import Any, Callable, Dict, List, Optional

MAX_UNITS = 50


def failed_units(timeout: float = 6.0, runner: Callable = subprocess.run) -> Dict[str, Any]:
    """List failed systemd (system) units. state: PRESENT = some failed, ABSENT = none, UNKNOWN = could not tell."""
    env = dict(os.environ, LC_ALL="C", SYSTEMD_COLORS="0", SYSTEMD_PAGER="")
    try:
        proc = runner(["systemctl", "--failed", "--no-legend", "--plain", "--no-pager"],
                      capture_output=True, text=True, timeout=timeout, env=env, check=False)
    except FileNotFoundError:
        return {"state": "UNKNOWN", "units": [], "error": "systemctl not found (not a systemd system?)"}
    except subprocess.TimeoutExpired:
        return {"state": "UNKNOWN", "units": [], "error": f"systemctl did not answer within {timeout:g} s"}
    except OSError as exc:
        return {"state": "UNKNOWN", "units": [], "error": f"{type(exc).__name__}: {exc}"}
    out = (proc.stdout or "").strip()
    if proc.returncode != 0 and not out:
        err = (proc.stderr or "").strip().splitlines()
        return {"state": "UNKNOWN", "units": [], "error": (err[0] if err else f"systemctl exited {proc.returncode}")[:200]}
    units = []
    for line in out.splitlines():
        parts = line.split(None, 4)
        if len(parts) >= 4 and parts[0] not in ("UNIT", "0"):
            units.append({"name": parts[0][:80], "load": parts[1], "active": parts[2], "sub": parts[3],
                          "description": (parts[4] if len(parts) > 4 else "")[:120]})
    return {"state": "PRESENT" if units else "ABSENT", "units": units[:MAX_UNITS], "error": None}


def _num(value: Any) -> Optional[float]:
    try:
        v = float(value)
    except (TypeError, ValueError):
        return None
    return v if math.isfinite(v) else None


def _check(cid, label, status, detail):
    return {"id": cid, "label": label, "status": status, "detail": detail}


def evaluate(sample: Any, failed: Optional[Dict[str, Any]]) -> List[Dict[str, str]]:
    """Return one finding per check: status is ok / warn / bad / unchecked."""
    s = sample if isinstance(sample, dict) else {}
    out = []

    # Disks: worst filesystem
    worst = None
    for d in s.get("disks", []) if isinstance(s.get("disks"), list) else []:
        if isinstance(d, (list, tuple)) and len(d) == 3 and isinstance(d[0], str) and _num(d[2]) is not None:
            if worst is None or _num(d[2]) > worst[1]:
                worst = (d[0], _num(d[2]))
    if worst is None:
        out.append(_check("disk", "Disk space", "unchecked", "no filesystem usage reported"))
    else:
        st = "bad" if worst[1] >= 97 else "warn" if worst[1] >= 90 else "ok"
        out.append(_check("disk", "Disk space", st, f"fullest filesystem {worst[0][:40]} is {worst[1]:.0f}% used"))

    mem, swap = _num(s.get("mem_used_pct")), _num(s.get("swap_used_pct"))
    if mem is None:
        out.append(_check("memory", "Memory", "unchecked", "no memory reading"))
    else:
        out.append(_check("memory", "Memory", "bad" if mem >= 97 else "warn" if mem >= 90 else "ok", f"{mem:.0f}% in use"))
    if swap is None:
        out.append(_check("swap", "Swap", "unchecked", "no swap reading"))
    else:
        out.append(_check("swap", "Swap", "warn" if swap >= 50 else "ok", f"{swap:.0f}% in use"))

    temps = [_num(t[1]) for t in s.get("temps", []) if isinstance(t, (list, tuple)) and len(t) > 1] \
        if isinstance(s.get("temps"), list) else []
    temps = [t for t in temps if t is not None and t <= 200]
    if not temps:
        out.append(_check("temperature", "Temperature", "unchecked", "this computer exposes no temperature sensor"))
    else:
        hot = max(temps)
        out.append(_check("temperature", "Temperature", "bad" if hot >= 95 else "warn" if hot >= 85 else "ok",
                          f"hottest sensor {hot:.0f} °C"))

    bat = s.get("battery")
    health = _num(bat.get("health")) if isinstance(bat, dict) else None
    if health is None:
        out.append(_check("battery", "Battery wear", "unchecked",
                          "no battery, or the battery does not report design capacity"))
    else:
        out.append(_check("battery", "Battery wear", "bad" if health < 40 else "warn" if health < 60 else "ok",
                          f"full capacity is {health:.0f}% of design capacity"))

    if not isinstance(failed, dict) or failed.get("state") == "UNKNOWN":
        reason = (failed or {}).get("error") if isinstance(failed, dict) else None
        out.append(_check("services", "Failed services", "unchecked", reason or "not checked yet"))
    elif failed.get("state") == "PRESENT":
        n = len(failed.get("units", []))
        out.append(_check("services", "Failed services", "warn", f"{n} failed unit(s); see list below"))
    else:
        out.append(_check("services", "Failed services", "ok", "systemd reports no failed system units"))

    err = s.get("telemetry_error")
    out.append(_check("telemetry", "Monitoring", "warn" if err else "ok",
                      f"sampler reported: {str(err)[:120]}" if err else "sampler running without errors"))
    return out


def summarize(findings: List[Dict[str, str]]) -> str:
    """One line for the Overview page."""
    counts = {"ok": 0, "warn": 0, "bad": 0, "unchecked": 0}
    for f in findings:
        counts[f.get("status", "unchecked")] = counts.get(f.get("status", "unchecked"), 0) + 1
    if counts["bad"] or counts["warn"]:
        text = f"{counts['bad']} problem(s), {counts['warn']} warning(s)"
    else:
        text = f"{counts['ok']} check(s) ok"
    if counts["unchecked"]:
        text += f", {counts['unchecked']} not checked"
    return text
