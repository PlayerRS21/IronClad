#!/usr/bin/env python3
"""Fault-isolated background telemetry for IRONCLAD.

The sampler runs outside Tk's event loop. A failed read is recorded and never
propagates into the GUI thread. No third-party graphing or monitoring package
is required; the UI consumes plain dictionaries.
"""
from __future__ import annotations

import logging
import threading
import time
from typing import Any, Dict, Optional

import ironclad_sys as sysmod

LOG = logging.getLogger("ironclad.telemetry")


class TelemetryService:
    def __init__(self, interval: float = 1.0, sampler=None):
        self.interval = max(0.5, float(interval))
        self._sampler = sampler or sysmod.Sampler()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._resume = threading.Event()      # set = running, clear = paused
        self._resume.set()
        self._thread: Optional[threading.Thread] = None
        self._latest: Dict[str, Any] = {}
        self._error: Optional[str] = None
        self._samples = 0

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="ironclad-telemetry", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 0.0) -> None:
        """Request shutdown without blocking the GUI/event-loop thread.

        The worker is daemonised and every sampler call is bounded by its own
        subprocess timeouts. A page switch must never wait synchronously for
        hardware or vendor tooling to return.
        """
        self._stop.set()
        self._resume.set()                    # wake a paused worker so it can exit
        thread = self._thread
        if thread and not thread.is_alive():
            self._thread = None

    def pause(self) -> None:
        """Stop sampling (window minimised/hidden). The worker sleeps; nothing is read until resume()."""
        self._resume.clear()

    def resume(self) -> None:
        self._resume.set()

    @property
    def paused(self) -> bool:
        return not self._resume.is_set()

    def set_interval(self, seconds: float) -> None:
        """Change the sampling period of the running worker (no restart).

        The worker reads ``self.interval`` on every loop, so the new value takes
        effect after the current sleep. Used when the UI switches Modern/Minimal.
        """
        self.interval = max(0.5, float(seconds))

    def latest(self) -> Dict[str, Any]:
        with self._lock:
            result = dict(self._latest)
            result["telemetry_error"] = self._error
            result["telemetry_samples"] = self._samples
            return result

    def _run(self) -> None:
        # The first CPU/network deltas are intentionally zero: rates need two readings.
        while not self._stop.is_set():
            if not self._resume.wait(0.5):    # paused: no reads, no CPU; re-check shutdown twice a second
                continue
            started = time.monotonic()
            try:
                sample = self._sampler.snapshot()
                if not isinstance(sample, dict):
                    raise TypeError("Sampler.snapshot() did not return a dictionary")
                self._validate(sample)
                with self._lock:
                    self._latest = sample
                    self._error = None
                    self._samples += 1
            except Exception as exc:  # telemetry must never kill the app or its worker
                message = f"{type(exc).__name__}: {exc}"
                LOG.exception("Telemetry sample failed")
                with self._lock:
                    self._error = message
            elapsed = time.monotonic() - started
            self._stop.wait(max(0.05, self.interval - elapsed))

    @staticmethod
    def _number(value, field: str, minimum: float = 0.0, maximum: Optional[float] = None) -> None:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise TypeError(f"invalid telemetry field {field}")
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError(f"non-finite telemetry field {field}")
        if value < minimum or (maximum is not None and value > maximum):
            raise ValueError(f"out-of-range telemetry field {field}")

    @classmethod
    def _validate(cls, sample: Dict[str, Any]) -> None:
        for key in ("cpu", "mem_used_pct", "swap_used_pct"):
            cls._number(sample.get(key, 0.0), key, maximum=100.0)
        for key in ("net_down_kbs", "net_up_kbs"):
            cls._number(sample.get(key, 0.0), key)
        for key in ("disk_read_kbs", "disk_write_kbs"):      # optional: absent when /proc/diskstats is unreadable
            if key in sample:
                cls._number(sample[key], key)

        interfaces = sample.get("net_interfaces", {})
        if not isinstance(interfaces, dict):
            raise TypeError("invalid telemetry field net_interfaces")
        for name, stats in interfaces.items():
            if not isinstance(name, str) or not isinstance(stats, dict):
                raise TypeError("invalid network interface telemetry entry")
            for key in ("down_kbs", "up_kbs"):
                cls._number(stats.get(key, 0.0), f"net_interfaces.{name}.{key}")

        disks = sample.get("disks", [])
        if not isinstance(disks, list):
            raise TypeError("invalid telemetry field disks")
        for index, disk in enumerate(disks):
            if not isinstance(disk, (tuple, list)) or len(disk) != 3:
                raise TypeError(f"invalid disk telemetry entry {index}")
            if not isinstance(disk[0], str):
                raise TypeError(f"invalid disk mountpoint {index}")
            cls._number(disk[1], f"disks[{index}].total_gb")
            cls._number(disk[2], f"disks[{index}].used_pct", maximum=100.0)

        temps = sample.get("temps", [])
        if not isinstance(temps, list):
            raise TypeError("invalid telemetry field temps")
        for index, item in enumerate(temps):
            if not isinstance(item, (list, tuple)) or len(item) != 2 or not isinstance(item[0], str):
                raise TypeError(f"invalid temperature telemetry entry {index}")
            cls._number(item[1], f"temps[{index}].celsius", minimum=-100.0, maximum=250.0)

        gpus = sample.get("gpus", [])
        if not isinstance(gpus, list):
            raise TypeError("invalid telemetry field gpus")
        for index, gpu in enumerate(gpus):
            if not isinstance(gpu, dict):
                raise TypeError(f"invalid GPU telemetry entry {index}")
            for name_key in ("name", "vendor", "device"):
                if name_key in gpu and not isinstance(gpu[name_key], str):
                    raise TypeError(f"invalid gpus[{index}].{name_key}")
            if "utilization_pct" in gpu:
                cls._number(gpu["utilization_pct"], f"gpus[{index}].utilization_pct", maximum=100.0)
            for key in ("memory_used_bytes", "memory_total_bytes", "memory_used_mb", "memory_total_mb"):
                if key in gpu:
                    cls._number(gpu[key], f"gpus[{index}].{key}")
            if "temperature_c" in gpu:
                cls._number(gpu["temperature_c"], f"gpus[{index}].temperature_c", minimum=-100.0, maximum=250.0)
            for used_key, total_key in (("memory_used_bytes", "memory_total_bytes"), ("memory_used_mb", "memory_total_mb")):
                if used_key in gpu and total_key in gpu and gpu[used_key] > gpu[total_key]:
                    raise ValueError(f"invalid GPU memory relationship in entry {index}")
