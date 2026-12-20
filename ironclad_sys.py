#!/usr/bin/env python3
"""
ironclad_sys.py  -  system utilities for IRONCLAD (stats, performance modes, fans, health)

Design goals
  * Works on ANY Linux: only /proc and /sys are read (no psutil, no systemd needed).
  * Light on old hardware: the GUI owns a single background telemetry worker only while
    the SYSTEM tab is visible; it stops when you leave that page.
  * Everything that CHANGES the system returns a PLAN for ironclad_core's validated helper
    (scope "tune": it can only touch CPU/fan files, nothing else).
  * Honest about hardware: if a laptop does not expose a control, we say so instead of guessing.
"""
import csv
import glob
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import ironclad_core as core
from ironclad_core import read

STATE_DIR = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state")) / "ironclad"
CLK_TCK = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
PAGE = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096


# ==========================================================================
# 1. LIVE STATS
# ==========================================================================
def read_temps():
    """[(label, celsius)] from hwmon, falling back to thermal zones. Implausible values are dropped."""
    out = []
    for hw in sorted(glob.glob("/sys/class/hwmon/hwmon*")):
        chip = read(f"{hw}/name", "hwmon")
        for f in sorted(glob.glob(f"{hw}/temp*_input")):
            try:
                c = int(read(f)) / 1000.0
            except ValueError:
                continue
            label = read(f.replace("_input", "_label")) or os.path.basename(f).replace("_input", "")
            if 1 < c < 130:
                out.append((f"{chip}/{label}", c))
    if not out:
        for z in sorted(glob.glob("/sys/class/thermal/thermal_zone*")):
            try:
                c = int(read(f"{z}/temp")) / 1000.0
            except ValueError:
                continue
            if 1 < c < 130:
                out.append((read(f"{z}/type", "zone"), c))
    return out


def read_fans():
    """[(label, rpm)] for every fan the kernel can read."""
    out = []
    for hw in sorted(glob.glob("/sys/class/hwmon/hwmon*")):
        for f in sorted(glob.glob(f"{hw}/fan*_input")):
            try:
                out.append((f"{read(hw + '/name', 'fan')}/{os.path.basename(f).replace('_input', '')}", int(read(f))))
            except ValueError:
                pass
    return out


def battery_info():
    """Battery level plus WEAR: current full capacity compared with the design capacity."""
    for b in sorted(glob.glob("/sys/class/power_supply/*")):
        if read(f"{b}/type") != "Battery":
            continue
        info = {"name": os.path.basename(b), "status": read(f"{b}/status", "?"),
                "percent": read(f"{b}/capacity", "?"), "cycles": read(f"{b}/cycle_count", "n/a")}
        for full, design in (("energy_full", "energy_full_design"), ("charge_full", "charge_full_design")):
            try:
                f, d = int(read(f"{b}/{full}")), int(read(f"{b}/{design}"))
                if d > 0:
                    info["health"] = round(100.0 * f / d, 1)
                    break
            except ValueError:
                continue
        return info
    return None


def disk_usage():
    """[(mountpoint, total_gb, used_percent)] for real filesystems only."""
    real = {"ext2", "ext3", "ext4", "btrfs", "xfs", "f2fs", "vfat", "exfat", "ntfs", "ntfs3", "zfs", "jfs", "reiserfs"}
    seen, out = set(), []
    for line in read("/proc/mounts").splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[2] not in real or parts[0] in seen:
            continue
        seen.add(parts[0])
        try:
            st = os.statvfs(parts[1])
        except OSError:
            continue
        total = st.f_blocks * st.f_frsize
        if total:
            out.append((parts[1], total / 2 ** 30, 100.0 * (1 - st.f_bavail / st.f_blocks)))
    return out


class Sampler:
    """Collect system telemetry and compute monotonic per-interface rates."""

    def __init__(self, procs=True):
        # procs=False skips the per-process /proc walk (the costliest part of a sample).
        # The GTK frontend never displays processes, so it constructs Sampler(procs=False).
        self._want_procs = bool(procs)
        self._cpu = None
        self._net_ifaces = {}
        self._procs = {}
        self._t = None
        self._gpu_cache = []
        self._gpu_next_probe = 0.0
        self._disk_prev = None
        self._disk_t = None

    @staticmethod
    def _interface_rates(current, previous, elapsed):
        """Return per-interface rates; new interfaces and reset counters start at zero."""
        rates = {}
        for iface, (rx, tx) in current.items():
            old = previous.get(iface)
            down = up = 0.0
            if old and elapsed > 0:
                down = max(0, rx - old[0]) / 1024.0 / elapsed
                up = max(0, tx - old[1]) / 1024.0 / elapsed
            rates[iface] = {"down_kbs": down, "up_kbs": up}
        return rates

    @staticmethod
    def _network_counters():
        counters = {}
        for line in read("/proc/net/dev").splitlines()[2:]:
            name, sep, rest = line.partition(":")
            fields = rest.split()
            iface = name.strip()
            if not sep or not iface or iface == "lo" or len(fields) < 9:
                continue
            try:
                rx, tx = int(fields[0]), int(fields[8])
            except ValueError:
                continue
            if rx >= 0 and tx >= 0:
                counters[iface] = (rx, tx)
        return counters

    @staticmethod
    def _gpu_sysfs():
        """Read only driver-exported GPU counters; absent values remain absent."""
        devices = []
        for card in sorted(glob.glob("/sys/class/drm/card[0-9]*")):
            if not os.path.isdir(os.path.join(card, "device")):
                continue
            dev = os.path.realpath(os.path.join(card, "device"))
            vendor = read(os.path.join(dev, "vendor")).lower()
            if vendor not in ("0x10de", "0x1002", "0x8086"):
                continue
            name = read(os.path.join(dev, "product_name")) or f"GPU {os.path.basename(card)}"
            item = {"id": os.path.basename(card), "name": name, "vendor": vendor}
            for key, filename in (("utilization_pct", "gpu_busy_percent"),
                                  ("memory_used_bytes", "mem_info_vram_used"),
                                  ("memory_total_bytes", "mem_info_vram_total")):
                raw = read(os.path.join(dev, filename))
                try:
                    value = float(raw)
                    if value >= 0:
                        item[key] = value
                except (TypeError, ValueError):
                    pass
            temps = []
            for hw in glob.glob(os.path.join(dev, "hwmon", "hwmon*")):
                for temp in glob.glob(os.path.join(hw, "temp*_input")):
                    try:
                        celsius = float(read(temp)) / 1000.0
                        if 0 < celsius < 130:
                            temps.append(celsius)
                    except (TypeError, ValueError):
                        pass
            if temps:
                item["temperature_c"] = max(temps)
            devices.append(item)
        return devices

    def _gpu_telemetry(self, now):
        # NVIDIA's supported userspace interface is queried at a lower cadence to
        # avoid spawning a process on every 1-second UI tick.
        if now >= self._gpu_next_probe:
            self._gpu_next_probe = now + 2.0
            devices = self._gpu_sysfs()
            if shutil.which("nvidia-smi"):
                try:
                    result = subprocess.run(
                        ["nvidia-smi", "--query-gpu=index,name,utilization.gpu,memory.used,memory.total,temperature.gpu",
                         "--format=csv,noheader,nounits"],
                        capture_output=True, text=True, timeout=2.0, check=False)
                    if result.returncode == 0:
                        nvidia = []
                        for row in csv.reader(result.stdout.splitlines()):
                            if len(row) != 6:
                                continue
                            try:
                                index, name, util, used, total, temp = row
                                item = {"id": f"nvidia:{index.strip()}", "name": name.strip(),
                                        "vendor": "0x10de"}
                                for key, raw in (("utilization_pct", util), ("memory_used_mb", used),
                                                 ("memory_total_mb", total), ("temperature_c", temp)):
                                    raw = raw.strip()
                                    if raw not in ("[N/A]", "N/A", "Not Supported", ""):
                                        value = float(raw)
                                        if value >= 0:
                                            item[key] = value
                                nvidia.append(item)
                            except (ValueError, TypeError):
                                continue
                        if nvidia:
                            # Replace sysfs duplicates for NVIDIA cards, preserving non-NVIDIA devices.
                            devices = [d for d in devices if d.get("vendor") != "0x10de"] + nvidia
                except (OSError, subprocess.SubprocessError):
                    pass
            self._gpu_cache = devices
        return [dict(gpu) for gpu in self._gpu_cache]

    _WHOLE_DISK = re.compile(r"^(sd[a-z]+|vd[a-z]+|xvd[a-z]+|hd[a-z]+|nvme\d+n\d+|mmcblk\d+)$")

    @classmethod
    def _disk_counters(cls):
        """(sectors_read, sectors_written) summed over whole disks (partitions excluded), or None if unreadable."""
        text = read("/proc/diskstats")
        if not text:
            return None
        reads = writes = 0
        found = False
        for line in text.splitlines():
            f = line.split()
            if len(f) >= 10 and cls._WHOLE_DISK.match(f[2]):
                try:
                    reads += int(f[5])
                    writes += int(f[9])
                    found = True
                except ValueError:
                    continue
        return (reads, writes) if found else None

    def _disk_io(self, now):
        """KB/s read/written since the previous sample. Absent (not 0) when it cannot be measured."""
        current, out = self._disk_counters(), {}
        if current is not None and self._disk_prev is not None and self._disk_t is not None:
            dt = now - self._disk_t
            if dt > 0:                                   # one sector is 512 bytes = 0.5 KB
                out["disk_read_kbs"] = max(0.0, (current[0] - self._disk_prev[0]) * 0.5 / dt)
                out["disk_write_kbs"] = max(0.0, (current[1] - self._disk_prev[1]) * 0.5 / dt)
        self._disk_prev = current
        self._disk_t = now if current is not None else None
        return out

    def snapshot(self):
        now = time.monotonic()
        d = {}

        fields = read("/proc/stat").splitlines()[0].split()[1:9]
        vals = [int(x) for x in fields]
        idle, total = vals[3] + vals[4], sum(vals)
        cpu_dt = 0
        d["cpu"] = 0.0
        if self._cpu:
            cpu_dt = total - self._cpu[0]
            if cpu_dt > 0:
                d["cpu"] = max(0.0, min(100.0, 100.0 * (1 - (idle - self._cpu[1]) / cpu_dt)))
        self._cpu = (total, idle)

        mem = {}
        for line in read("/proc/meminfo").splitlines():
            k, _, v = line.partition(":")
            if v.split():
                mem[k] = int(v.split()[0])
        avail = mem.get("MemAvailable", mem.get("MemFree", 0))
        d["mem_total_mb"] = mem.get("MemTotal", 0) // 1024
        d["swap_total_mb"] = mem.get("SwapTotal", 0) // 1024
        d["mem_used_pct"] = max(0.0, min(100.0, 100.0 * (1 - avail / mem["MemTotal"]))) if mem.get("MemTotal") else 0.0
        swap = mem.get("SwapTotal", 0)
        d["swap_used_pct"] = max(0.0, min(100.0, 100.0 * (1 - mem.get("SwapFree", 0) / swap))) if swap else 0.0

        d["load"] = read("/proc/loadavg").split()[:3]
        try:
            d["uptime_s"] = float(read("/proc/uptime").split()[0])
        except (ValueError, IndexError):
            d["uptime_s"] = 0.0
        d["temps"] = read_temps()
        d["temp_max"] = max((t for _, t in d["temps"]), default=None)
        d["fans"] = read_fans()
        d["battery"] = battery_info()
        d["gpus"] = self._gpu_telemetry(now)
        # Filesystem stat calls can block on remote or unhealthy mounts; keep
        # them in the sampler worker rather than the Tk event-loop thread.
        d["disks"] = disk_usage()

        counters = self._network_counters()
        elapsed = now - self._t if self._t is not None else 0.0
        interfaces = self._interface_rates(counters, self._net_ifaces, elapsed)
        self._net_ifaces = counters
        self._t = now
        d["net_interfaces"] = interfaces
        d["net_down_kbs"] = sum(v["down_kbs"] for v in interfaces.values())
        d["net_up_kbs"] = sum(v["up_kbs"] for v in interfaces.values())

        d.update(self._disk_io(now))
        d["procs"] = self._top_processes(cpu_dt) if self._want_procs else []
        return d

    def _top_processes(self, cpu_dt, limit=6):
        """Top processes by CPU share, then memory. cpu_dt is the total CPU-tick delta across all cores."""
        ncpu = os.cpu_count() or 1
        current, rows = {}, []
        for stat in glob.glob("/proc/[0-9]*/stat"):
            try:
                raw = read(stat)
                comm = raw[raw.index("(") + 1:raw.rindex(")")]
                rest = raw[raw.rindex(")") + 2:].split()
                ticks = int(rest[11]) + int(rest[12])          # utime + stime
                pid = int(stat.split("/")[2])
                rss_mb = int(read(f"/proc/{pid}/statm").split()[1]) * PAGE / 2 ** 20
            except (ValueError, IndexError, OSError):
                continue
            current[pid] = ticks
            pct = 0.0
            if pid in self._procs and cpu_dt > 0:
                pct = 100.0 * ncpu * (ticks - self._procs[pid]) / cpu_dt
            rows.append((pct, rss_mb, pid, comm))
        self._procs = current
        rows.sort(reverse=True)
        return rows[:limit]


def fmt_uptime(sec):
    d, rem = divmod(int(sec), 86400)
    h, rem = divmod(rem, 3600)
    return (f"{d}d " if d else "") + f"{h}h {rem // 60}m"


# ==========================================================================
# 2. PERFORMANCE MODES
# ==========================================================================
class PerformanceController:
    """
    Three modes on every machine that exposes ANY of these kernel interfaces (used in this order):
      1. ACPI platform profile   (/sys/firmware/acpi/platform_profile)  - vendor firmware tuning
      2. cpufreq governor + energy-performance preference (EPP)       - the classic Linux way
      3. CPU turbo/boost switch                                        - saves heat and battery
    Not persistent across reboots (so a bad choice can never lock you into a slow machine).
    """
    MODES = ("power-saver", "balanced", "performance")
    PROFILE = {"power-saver": ["low-power", "quiet", "cool"], "balanced": ["balanced"], "performance": ["performance"]}
    GOVERNOR = {"power-saver": ["powersave"], "balanced": ["schedutil", "ondemand", "conservative", "powersave"],
                "performance": ["performance"]}
    EPP = {"power-saver": ["power", "balance_power"], "balanced": ["balance_performance", "default", "balance_power"],
           "performance": ["performance"]}
    PP = "/sys/firmware/acpi/platform_profile"

    def __init__(self):
        dirs = {os.path.realpath(d) for d in glob.glob("/sys/devices/system/cpu/cpu[0-9]*/cpufreq")}
        self.policies = sorted(dirs)       # policies are shared between cores: dedupe by real path
        self.profiles = read(self.PP + "_choices").split()
        self.govs = read(self.policies[0] + "/scaling_available_governors").split() if self.policies else []
        self.epps = read(self.policies[0] + "/energy_performance_available_preferences").split() if self.policies else []
        self.no_turbo = "/sys/devices/system/cpu/intel_pstate/no_turbo"
        self.boost = "/sys/devices/system/cpu/cpufreq/boost"

    @staticmethod
    def _pick(wanted, available):
        return next((w for w in wanted if w in available), None)

    def available(self):
        return bool(self.profiles or self.govs or os.path.exists(self.no_turbo) or os.path.exists(self.boost))

    def backends(self):
        parts = []
        if self.profiles:
            parts.append("ACPI platform profile")
        if self.govs:
            parts.append(f"cpufreq governors ({', '.join(self.govs)})")
        if self.epps:
            parts.append("energy-performance preference")
        if os.path.exists(self.no_turbo) or os.path.exists(self.boost):
            parts.append("turbo/boost switch")
        return ", ".join(parts) or "none found"

    def conflicts(self):
        tools = [t for t in ("powerprofilesctl", "tlp", "auto-cpufreq", "thermald") if shutil.which(t)]
        return ", ".join(tools)

    def current(self):
        if self.profiles:
            p = read(self.PP)
            for mode, names in self.PROFILE.items():
                if p in names:
                    return mode
        if not self.policies:
            return "unknown"
        gov, epp = read(self.policies[0] + "/scaling_governor"), read(self.policies[0] + "/energy_performance_preference")
        if gov == "performance" or epp == "performance":
            return "performance"
        if gov == "powersave" and (not epp or epp in ("power", "balance_power")):
            return "power-saver"
        return "balanced"

    def plan(self, mode):
        plan = []
        prof = self._pick(self.PROFILE[mode], self.profiles)
        if prof:
            plan.append(core.a_sysfs(self.PP, prof, soft=True))
        gov = self._pick(self.GOVERNOR[mode], self.govs)
        epp = self._pick(self.EPP[mode], self.epps)
        for pol in self.policies:
            if gov:
                plan.append(core.a_sysfs(f"{pol}/scaling_governor", gov, soft=True))
            if epp:
                plan.append(core.a_sysfs(f"{pol}/energy_performance_preference", epp, soft=True))
        off = "1" if mode == "power-saver" else "0"
        if os.path.exists(self.no_turbo):
            plan.append(core.a_sysfs(self.no_turbo, off, soft=True))
        if os.path.exists(self.boost):
            plan.append(core.a_sysfs(self.boost, "0" if mode == "power-saver" else "1", soft=True))
        return plan


# ==========================================================================
# 3. FAN CONTROL  (only where the hardware allows it)
# ==========================================================================
class FanController:
    """
    hwmon PWM fans (desktop boards, many laptops) and ThinkPad ACPI fans.
    Safety rules (enforced again inside the root helper):
      * nothing below 40% duty / ThinkPad level 2 can ever be requested - no "fan off";
      * Auto (firmware control) is always one click away;
      * manual mode is never saved: a reboot returns the fan to firmware control.
    """
    PRESETS = ("auto", "medium", "high", "max")
    PCT = {"medium": 60, "high": 80, "max": 100}
    THINKPAD = {"auto": "level auto", "medium": "level 4", "high": "level 6", "max": "level 7"}
    TP_FILE = "/proc/acpi/ibm/fan"
    SAVED = STATE_DIR / "fan_original.json"

    def __init__(self):
        self.pwms = []   # [(label, pwm_path, enable_path)]
        for hw in sorted(glob.glob("/sys/class/hwmon/hwmon*")):
            for pwm in sorted(glob.glob(f"{hw}/pwm[0-9]")):
                en = pwm + "_enable"
                if os.path.exists(en) and os.stat(pwm).st_mode & 0o200 and os.stat(en).st_mode & 0o200:
                    self.pwms.append((f"{read(hw + '/name', 'hwmon')}/{os.path.basename(pwm)}", pwm, en))
        self.thinkpad = (os.path.exists(self.TP_FILE)
                         and read("/sys/module/thinkpad_acpi/parameters/fan_control") in ("Y", "1"))

    def controllable(self):
        return bool(self.pwms or self.thinkpad)

    def reason(self):
        if self.controllable():
            return ""
        if os.path.exists(self.TP_FILE):
            return ("ThinkPad fan control is disabled. Enable it with the module option "
                    "'thinkpad_acpi fan_control=1' (file in /etc/modprobe.d), then reboot.")
        return ("This machine does not expose writable fan controls (common on laptops). "
                "RPM and temperatures are still shown. Some boards need the 'it87', 'nct6775' or 'dell-smm-hwmon' driver.")

    def _remember(self):
        """Save each fan's ORIGINAL enable value once, so AUTO can restore exactly what the firmware used."""
        try:
            saved = json.loads(self.SAVED.read_text())
        except (OSError, ValueError):
            saved = {}
        changed = False
        for _, _, en in self.pwms:
            cur = read(en)
            if en not in saved and cur and cur != "1":
                saved[en], changed = cur, True
        if changed:
            STATE_DIR.mkdir(parents=True, exist_ok=True)
            self.SAVED.write_text(json.dumps(saved))
        return saved

    def plan(self, preset):
        plan = []
        if self.thinkpad:
            plan.append(core.a_sysfs(self.TP_FILE, self.THINKPAD[preset]))
        saved = self._remember() if preset != "auto" else self._load()
        for _, pwm, en in self.pwms:
            if preset == "auto":
                plan.append(core.a_sysfs(en, saved.get(en, "2")))
            else:
                plan.append(core.a_sysfs(en, "1"))
                plan.append(core.a_sysfs(pwm, str(round(self.PCT[preset] * 255 / 100))))
        return plan

    def _load(self):
        try:
            return json.loads(self.SAVED.read_text())
        except (OSError, ValueError):
            return {}


# ==========================================================================
# 4. DEVICE HEALTH
# ==========================================================================
def smart_disks():
    """Whole internal disks that smartctl can read (not partitions, loop or RAM devices)."""
    out = []
    for d in sorted(glob.glob("/sys/block/*")):
        name = os.path.basename(d)
        if re.match(r"^(sd[a-z]{1,2}|nvme[0-9]+n[0-9]+|hd[a-z])$", name):
            out.append("/dev/" + name)
    return out


def smart_plan():
    return [core.a_smart(d) for d in smart_disks()]


def summarize_smart(outputs):
    """Turn raw smartctl text into a few human lines."""
    lines = []
    for o in outputs:
        text = o.get("text", "")
        verdict = re.search(r"(overall-health self-assessment test result|SMART Health Status):\s*(\S+)", text)
        status = verdict.group(2) if verdict else "unknown (SMART unsupported or smartmontools missing)"
        extra = []
        # ATA tables end with the RAW value after " - "; NVMe uses "Label: value". Handle both.
        for label, rx in (("temperature", r"(?:Temperature_Celsius[^\n]*\s-\s+|Temperature:\s+)(\d+)"),
                          ("wear used", r"Percentage Used:\s*(\d+)%"),
                          ("spare", r"Available Spare:\s*(\d+)%"),
                          ("power-on hours", r"(?:Power_On_Hours[^\n]*\s-\s+|Power On Hours:\s+)([\d,]+)"),
                          ("reallocated sectors", r"Reallocated_Sector_Ct[^\n]*\s-\s+(\d+)")):
            m = re.search(rx, text, re.M)
            if m:
                extra.append(f"{label}: {m.group(1)}")
        ok = status.upper() in ("PASSED", "OK")
        lines.append((o["dev"], ok, status, ", ".join(extra)))
    return lines


# ==========================================================================
# 5. APP ACTIVITY / PERMISSIONS (who is using what right now)
# ==========================================================================
def devices_in_use():
    """{'camera': [names], 'microphone': [names]} - best effort, no root needed for your own apps."""
    cam = sorted({n for _, n in core.processes_using(["/dev/video*"])})
    mic = sorted({n for _, n in core.processes_using(["/dev/snd/pcm*c*"])})
    if shutil.which("pactl"):          # PipeWire/PulseAudio: apps record through the sound server
        try:
            out = subprocess.run(["pactl", "list", "source-outputs"], capture_output=True, text=True, timeout=3).stdout
            for block in out.split("Source Output #")[1:]:
                m = re.search(r'application\.name = "([^"]+)"', block)
                if m and "Corked: no" in block:
                    mic.append(m.group(1))
        except (OSError, subprocess.SubprocessError):
            pass
    return {"camera": cam, "microphone": sorted(set(mic))}


def listening_ports():
    """[(port, scope, process)] for TCP sockets in LISTEN state. Process names only for YOUR processes."""
    inode_owner = {}
    for fd in glob.glob("/proc/[0-9]*/fd/*"):
        try:
            target = os.readlink(fd)
        except OSError:
            continue
        if target.startswith("socket:["):
            inode_owner[target[8:-1]] = read(f"/proc/{fd.split('/')[2]}/comm", "?")
    seen, out = set(), []
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        for line in read(path).splitlines()[1:]:
            f = line.split()
            if len(f) < 10 or f[3] != "0A":
                continue
            addr, port = f[1].rsplit(":", 1)
            port = int(port, 16)
            scope = "this machine only" if addr in ("0100007F", "00000000000000000000000001000000") else "NETWORK-VISIBLE"
            if (port, scope) not in seen:
                seen.add((port, scope))
                out.append((port, scope, inode_owner.get(f[9], "other user / system")))
    return sorted(out)


def autostart_entries():
    """Programs that start by themselves when you log in (a common place for persistence)."""
    out = []
    for folder, who in ((Path.home() / ".config/autostart", "you"), (Path("/etc/xdg/autostart"), "system")):
        for f in sorted(folder.glob("*.desktop")) if folder.is_dir() else []:
            text = read(f)
            name = re.search(r"^Name=(.+)$", text, re.M)
            cmd = re.search(r"^Exec=(.+)$", text, re.M)
            hidden = re.search(r"^Hidden=true", text, re.M) is not None
            if not hidden:
                out.append((who, name.group(1) if name else f.stem, cmd.group(1) if cmd else "?"))
    return out
