#!/usr/bin/env python3
"""Failed-service explanations and recovery plans (new in v12.19, step 6). No GTK.

explain(unit) answers three questions for a failed systemd unit, using only what systemd itself reports (as your own
account, nothing is changed):  what does it do, why did it fail, and what can be done.
Recovery goes through ironclad_core's plan system (administrator authentication every time) and only ever targets a
unit that systemd currently reports as FAILED:  `systemctl restart|reset-failed|start <unit>`.
"""
from __future__ import annotations

import re
import subprocess
from typing import Any, Callable, Dict, List, Optional

import ironclad_core as core

UNIT_RE = re.compile(r"^[A-Za-z0-9:_.@-]{1,100}\.(service|timer|socket|mount|automount|path|target|swap|scope)\Z")
PROPS = ("Description", "Documentation", "LoadState", "ActiveState", "SubState", "Result", "ExecMainStatus", "ExecMainCode",
         "UnitFileState", "FragmentPath", "InactiveEnterTimestamp", "StateChangeTimestamp", "Triggers", "TriggeredBy", "ConditionResult")

# Plain-language meaning of common units; the text systemd gives is used when a unit is not listed.
KNOWN: Dict[str, str] = {
    "plocate-updatedb": "Rebuilds the file-name index that the `locate` command searches. Failing only means `locate` results may be stale.",
    "updatedb": "Rebuilds the file-name index used by `locate`. Harmless if it fails; results may be stale.",
    "mlocate-updatedb": "Rebuilds the file-name index used by `locate`. Harmless if it fails.",
    "man-db": "Refreshes the manual-page search index (`man -k`). Harmless if it fails.",
    "fstrim": "Tells the SSD which blocks are free (TRIM), weekly. Failing can slow writes over time on some SSDs.",
    "logrotate": "Rotates and compresses old log files so they do not fill the disk.",
    "systemd-tmpfiles-clean": "Cleans old temporary files from /tmp and /var/tmp.",
    "archlinux-keyring-wkd-sync": "Refreshes Arch package-signing keys. If it keeps failing, update `archlinux-keyring` before a big upgrade.",
    "pacman-filesdb-refresh": "Refreshes the pacman file database (`pacman -F`).",
    "reflector": "Refreshes the list of fastest Arch mirrors. Needs the network when it runs.",
    "NetworkManager-wait-online": "Makes boot wait until the network is up. Failing usually means no network appeared in time; harmless on a laptop.",
    "systemd-networkd-wait-online": "Makes boot wait until the network is up; harmless if it fails on a laptop.",
    "bluetooth": "The Bluetooth service. While it is down, Bluetooth devices cannot connect.",
    "cups": "The printing service.",
    "docker": "The Docker container engine.",
    "sshd": "The SSH server (remote login).",
    "ufw": "The firewall rules loader. If it failed, the firewall may not be active.",
    "firewalld": "The firewall service. If it failed, the firewall may not be active.",
    "fwupd-refresh": "Checks for firmware updates (needs the network).",
    "apparmor": "Loads AppArmor security profiles.",
    "snapd": "The Snap package service.",
    "power-profiles-daemon": "Handles the power / performance profile switch.",
    "tlp": "Applies TLP battery and power settings.",
    "thermald": "Intel thermal management.",
    "bolt": "Manages Thunderbolt device authorisation.",
    "lightdm": "The graphical login screen.",
    "gdm": "The graphical login screen.",
    "sddm": "The graphical login screen.",
    "systemd-rfkill": "Restores the Wi-Fi / Bluetooth on-off state at boot.",
    "systemd-backlight": "Restores the screen brightness at boot.",
    "systemd-timesyncd": "Keeps the clock in sync over the network.",
    "systemd-resolved": "The DNS resolver. If it is down, names may not resolve.",
    "ironclad-lockdown": "IRONCLAD's boot service for charge-only USB mode.",
}

RESULTS = {
    "exit-code": "The program ran and exited with an error.",
    "signal": "The program was killed by a signal.",
    "core-dump": "The program crashed (core dump).",
    "timeout": "The program did not start or stop within its time limit.",
    "start-limit-hit": "It was restarted too often in a short time, so systemd stopped trying.",
    "resources": "systemd could not get something it needed (memory, files, processes).",
    "oom-kill": "The program was stopped because the system ran out of memory.",
    "watchdog": "The program stopped answering its watchdog.",
    "dependency": "A unit it depends on failed or was missing.",
    "protocol": "The program did not behave as systemd expected.",
    "exec-condition": "A start condition command said not to run.",
    "success": "",
}
EXIT_HINTS = {
    "200": "Could not change to the working directory.", "203": "The program could not be started: it is missing or not executable.",
    "205": "Could not set up standard input/output.", "217": "The configured user does not exist.",
    "226": "Could not set up the sandbox (namespace); a mounted path may be missing.", "227": "Could not set up the process environment.",
    "1": "The program reported a general error. The log below usually says why.", "2": "Wrong arguments or missing file; see the log.",
    "127": "A command used by the unit was not found.",
}


def run(argv: List[str], timeout: float = 8, runner: Optional[Callable] = None) -> str:
    try:
        if runner is not None:
            return runner(argv)
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL,
                           env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "SYSTEMD_COLORS": "0", "SYSTEMD_PAGER": ""})
        return (p.stdout or "") + ("" if p.returncode == 0 else (p.stderr or ""))
    except (OSError, subprocess.SubprocessError):
        return ""


def safe_unit(name: str) -> str:
    if not isinstance(name, str) or not UNIT_RE.match(name):
        raise ValueError(f"not a valid unit name: {name!r}")
    return name


def parse_show(text: str) -> Dict[str, str]:
    out = {}
    for line in (text or "").splitlines():
        k, sep, v = line.partition("=")
        if sep and k in PROPS:
            out[k] = v.strip()
    return out


def clean_log(text: str, limit: int = 14) -> List[str]:
    lines = [re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", ln)[:240] for ln in (text or "").splitlines()
             if ln.strip() and not ln.startswith("-- ")]
    return lines[-limit:]


def known_text(name: str) -> str:
    base = re.sub(r"\.(service|timer|socket|mount|path)$", "", name)
    return KNOWN.get(base) or KNOWN.get(re.sub(r"@.*$", "", base), "")


def explain(name: str, runner: Optional[Callable] = None) -> Dict[str, Any]:
    name = safe_unit(name)
    argv = ["systemctl", "show", "--no-pager"] + [x for p in PROPS for x in ("-p", p)] + [name]
    props = parse_show(run(argv, runner=runner))
    result = props.get("Result", "")
    status = props.get("ExecMainStatus", "")
    why: List[str] = []
    if RESULTS.get(result):
        why.append(RESULTS[result])
    elif result and result != "success":
        why.append(f"systemd result: {result}.")
    if status and status != "0" and status in EXIT_HINTS:
        why.append(f"Exit status {status}: {EXIT_HINTS[status]}")
    elif status and status != "0":
        why.append(f"Exit status {status}.")
    if props.get("ConditionResult") == "no":
        why.append("A start condition was not met.")
    if props.get("LoadState") == "not-found":
        why.append("The unit file is missing (the package that provided it may have been removed).")
    trig = [u for u in (props.get("Triggers", "") + " " + props.get("TriggeredBy", "")).split() if UNIT_RE.match(u)]
    log = clean_log(run(["journalctl", "-u", name, "-b", "-n", "20", "--no-pager", "-o", "short-iso"], 8, runner))
    for t in trig[:1]:                       # a failed timer's real cause is usually its service
        tl = clean_log(run(["journalctl", "-u", t, "-b", "-n", "10", "--no-pager", "-o", "short-iso"], 8, runner), 8)
        if tl:
            log += [f"--- {t} ---"] + tl
    return {"name": name, "description": props.get("Description", ""), "docs": props.get("Documentation", ""),
            "what": known_text(name) or props.get("Description", ""), "result": result, "exit_status": status,
            "since": props.get("InactiveEnterTimestamp") or props.get("StateChangeTimestamp", ""),
            "enabled": props.get("UnitFileState", ""), "file": props.get("FragmentPath", ""), "related": trig,
            "why": why or ["systemd did not record a specific reason."],
            "log": log, "log_hint": "" if log else
            "No log lines are visible to your account. Add yourself to the 'systemd-journal' (or 'wheel'/'adm') group, or run "
            f"`journalctl -u {name} -b` as root."}


def text_report(info: Dict[str, Any]) -> str:
    parts = [f"{info['name']}", "", "What it does:", "  " + (info["what"] or "unknown"), "", "Why it failed:"]
    parts += ["  " + w for w in info["why"]]
    if info.get("since"):
        parts.append("  Since: " + info["since"])
    if info.get("related"):
        parts.append("  Related: " + ", ".join(info["related"]))
    parts += ["", "Recent log:"] + (["  " + ln for ln in info["log"]] or ["  " + info["log_hint"]])
    return "\n".join(parts)[:3200]


def restart_plan(name: str) -> list:
    return [core.a_run(["systemctl", "restart", safe_unit(name)])]


def clear_plan(name: str) -> list:
    return [core.a_run(["systemctl", "reset-failed", safe_unit(name)])]
