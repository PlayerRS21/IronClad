#!/usr/bin/env python3
"""Detector-to-UI capability map for the GTK application (new in v12.15, extended in v12.18). No GTK here.

One table says, for every detector the GTK UI shows: what it reads, whether it
needs privileges or external tools, whether it is one-shot or continuous, and
whether the GTK UI can CONTROL the thing. The pages and DETECTOR_UI_MAP.md are both
built from this table, so documentation and behaviour cannot drift apart.

Capability states (spec section 1)
    SUPPORTED    detected (the detector returned PRESENT)
    UNSUPPORTED  hardware genuinely absent (detector enumerated its surface and found none: ABSENT)
    UNKNOWN      detection failed, was denied, timed out, or the surface is not exposed

A failed probe is UNKNOWN. It is never converted to UNSUPPORTED.

"Detected" and "controllable" are separate facts. ``control`` names a control that is
really wired in this interface; every control runs through ironclad_core's validated,
undoable plan system as root, after confirmation and authentication, and ONLY when the
user clicks. Nothing here is switched on by the application itself. Rows with
``control is None`` are read-only and say so.
"""
from __future__ import annotations

import dataclasses
from typing import Dict, List, Optional, Tuple

SUPPORTED, UNSUPPORTED, UNKNOWN = "SUPPORTED", "UNSUPPORTED", "UNKNOWN"
CAPABILITY_STATES = (SUPPORTED, UNSUPPORTED, UNKNOWN)

# detector vocabulary (ironclad_hardware & friends) -> capability vocabulary
_FROM_PRESENCE = {"PRESENT": SUPPORTED, "ABSENT": UNSUPPORTED, "UNKNOWN": UNKNOWN}


def capability_state(presence: Optional[str]) -> str:
    """Map a detector state to a capability state. Anything unrecognised is UNKNOWN (never UNSUPPORTED)."""
    return _FROM_PRESENCE.get(presence if isinstance(presence, str) else "", UNKNOWN)


READ_ONLY = ("Read-only here. This page shows the state but offers no control for it; hardware changes the "
             "interface can drive are listed in the DETECTOR_UI_MAP table, and each one requires confirmation "
             "and authentication.")

# Every control id that may appear in the table. A test proves each one is reachable from a page.
CONTROLS = {
    "scan": "manual scans (authentication required)",
    "alert-actions": "quarantine / restore / dismiss an alert",
    "quarantine-actions": "restore / delete a quarantined file",
    "usb-trust": "allow once / trust / block a USB device; charge-only switch",
    "fingerprint-lock": "deauthorize / reauthorize the fingerprint sensor; rename it",
    "keyboard-light": "keyboard backlight brightness and colour (kernel LEDs, polkit confirmation)",
    "keyboard-rgb": "external keyboard modes, colours and per-key RGB through OpenRGB (runs as your account)",
    "bio-fingerprint": "enrol / delete / test fingerprints; use a fingerprint for sudo and login",
    "bio-face": "add / remove faces, choose the camera; use a face for sudo and login",
    "battery-limit": "set the battery charge limit (kernel thresholds or firmware conservation mode); never below 50 %",
    "audio-output": "volume, mute, default output and one combined output on several devices (runs as your account)",
    "service-recover": "see why a failed service failed; restart it or clear the failed mark (administrator authentication)",
    "display-settings": "screen brightness, resolution, refresh rate, scale and rotation (runs as your account; mode changes revert after 15 s unless confirmed)",
    "clipboard-guard": "popup when a dangerous command is copied: Authorize (timed) or Remove; runs as your account",
    "fan-control": "set fan speed (ThinkPad levels, hwmon PWM) or the firmware thermal profile; never below 40 %",
}


@dataclasses.dataclass(frozen=True)
class Detector:
    page: str                  # GTK page id
    section: str               # card title on that page
    source: str                # function that produces the data
    reads: str                 # kernel/user-space interface actually read
    mode: str                  # "one-shot" | "continuous (telemetry)" | "event-driven (watcher)"
    privilege: str             # what it needs; "none" for everything here
    external: str              # external utilities (if any); failure is reported as UNKNOWN
    reliability: str           # how far to trust a result
    control: Optional[str] = None      # id of a control wired in the GTK UI, else None
    control_note: str = READ_ONLY


DETECTORS: Tuple[Detector, ...] = (
    Detector("overview", "CPU / memory / swap / load / uptime", "ironclad_sys.Sampler.snapshot", "/proc/stat, /proc/meminfo, /proc/loadavg, /proc/uptime",
             "continuous (telemetry)", "none", "none", "Reliable. First CPU/network rate is 0 (needs two readings)."),
    Detector("overview", "Network rates", "ironclad_sys.Sampler.snapshot", "/proc/net/dev (deltas)", "continuous (telemetry)", "none", "none",
             "Reliable; virtual interfaces are included as the kernel reports them."),
    Detector("overview", "Graphics load", "ironclad_sys.Sampler._gpu_telemetry", "sysfs gpu_busy_percent / mem_info_vram_* / hwmon", "continuous (telemetry)",
             "none", "nvidia-smi (optional, 2 s timeout, probed every 2 s)",
             "Partial: only drivers that export counters. Intel often exports none, which shows as 'metrics unavailable', not 0 %."),
    Detector("overview", "Peak temperature / fans / battery", "ironclad_sys.read_temps, ironclad_sys.read_fans, ironclad_sys.battery_info", "sysfs hwmon, power_supply", "continuous (telemetry)",
             "none", "none", "Partial: laptops differ widely. No sensor -> 'no sensor exposed'."),
    Detector("overview", "System summary (distro, kernel, host)", "ironclad_settings.system_info", "/etc/os-release, uname, /proc, DMI", "one-shot (cached)",
             "none", "lspci (optional, 4 s timeout)", "Reliable for OS/kernel; GPU name needs lspci, otherwise driver/vendor id is shown."),
    Detector("security", "Real-time monitoring", "ironclad_secview.collect", "~/.cache/ironclad/status.json + /proc/<pid>/cmdline", "event-driven (watcher)",
             "none (watcher runs as the user)", "none",
             "The watcher is a separate process that outlives the UI. If its status file is missing/unreadable the page says UNKNOWN, never 'protected'.",
             control="scan", control_note="Manual scans, quarantine, restore and dismiss are wired (authentication required for changes)."),
    Detector("security", "Alerts / event timeline", "ironclad_secview.build_events", "~/.cache/ironclad/alerts.json", "event-driven (watcher)", "none", "none",
             "Exactly what the watcher recorded (last 200). Nothing is synthesised.", control="alert-actions",
             control_note="Quarantine / restore / dismiss through ironclad_guard + ironclad_engine, after fingerprint/polkit/password confirmation."),
    Detector("security", "Quarantine", "ironclad_secview.load_quarantine", "~/.local/share/ironclad/quarantine/index.json", "one-shot", "none", "none",
             "Index is validated; invalid entries are ignored.", control="quarantine-actions",
             control_note="Restore / delete through ironclad_guard (user-owned files only), after confirmation."),
    Detector("security", "Manual scan", "ironclad_guard.Scanner", "persistence points, risky folders, home folder; engine layers", "one-shot (cancellable)",
             "none", "none", "Heuristic plus hash list (+ ClamAV when clamd runs). Not an antivirus guarantee.", control="scan"),
    Detector("hardware", "Processor / memory / system / graphics / storage / displays / batteries / sensors / fans",
             "ironclad_hardware.inventory", "procfs and sysfs only", "one-shot (cached, re-scan on demand)", "none", "none",
             "ABSENT only when the sysfs surface was enumerated and empty; otherwise UNKNOWN."),
    Detector("hardware", "Keyboard backlight", "ironclad_hardware.inventory (capabilities)", "sysfs leds", "one-shot (cached)", "none", "none",
             "ABSENT only when /sys/class/leds was enumerated and held no keyboard LED."),
    Detector("fingerprint", "Fingerprint reader / reader software",
             "ironclad_bio.fingerprint_inventory", "sys/bus/usb ids, libfprint's udev supported-ID list, fprintd",
             "one-shot (cached, re-scan on demand)", "none (reads), pkexec for the sensor lock",
             "fprintd-list (optional, 4 s timeout), pkexec / sudo for changes",
             "Detects libusb readers that have no evdev node (the v12.17 probe missed these). "
             "ABSENT needs USB + libfprint's list + a readable input table; else UNKNOWN.",
             control="fingerprint-lock",
             control_note="Deauthorize / reauthorize the USB sensor through ironclad_core's validated plan, after "
                          "confirmation and authentication. Renaming is a local preference only."),
    Detector("cooling", "Fans / thermal profile", "ironclad_cooling.discover",
             "sysfs hwmon fan*_input + pwm*, /proc/acpi/ibm/fan, thinkpad_acpi fan_control, platform_profile",
             "one-shot (re-scan on demand)", "pkexec (every change; the tune scope is remembered by polkit for a few minutes)",
             "none (modprobe only when you enable ThinkPad fan control)",
             "Only controls the kernel really exposes are offered. A missing control is explained, never faked. "
             "Fan speed is clamped to 40 % / ThinkPad level 2 or above by this code and again by the root helper.",
             control="fan-control",
             control_note="Fan presets and custom speed, ThinkPad fan-control enable, firmware thermal profile; Auto is always "
                          "available and manual speeds are not saved across reboots."),
    Detector("keyboard", "Built-in backlight", "ironclad_kbd.discover_leds", "sysfs class/leds (*kbd*, *keyboard*), max_brightness, multi_intensity",
             "one-shot (re-scan on demand)", "pkexec (every change; the tune scope is remembered by polkit for a few minutes)", "none",
             "ABSENT only when /sys/class/leds was enumerated and held no keyboard LED. Colour only where the kernel exposes a multicolour LED.",
             control="keyboard-light",
             control_note="Brightness levels, preset and custom colour, optional 'keep after reboot', through ironclad_core's validated plan "
                          "(values are re-checked against the LED's own max_brightness)."),
    Detector("keyboard", "External keyboards (per-key RGB)", "ironclad_kbd.list_openrgb", "`openrgb --list-devices` output",
             "one-shot (re-scan on demand)", "none (runs as your account; needs OpenRGB's udev rules)", "openrgb (25 s timeout)",
             "Follows OpenRGB's documented command line; not run against real OpenRGB hardware in the build environment. "
             "A mismatch is shown as OpenRGB's own error text, never as success.",
             control="keyboard-rgb",
             control_note="Mode, whole-keyboard colour, brightness and a per-key colour grid sent in one command; nothing is applied until you press a button."),
    Detector("biometrics", "Fingerprint (fprintd)", "ironclad_biomgr.fingerprint_status", "fprintd-list, /etc/pam.d/* (read-only), ironclad_bio reader detection",
             "one-shot (re-scan on demand)", "none (enrol, delete and test run as you); pkexec for the sudo / login settings",
             "fprintd (fprintd-list/-enroll/-delete/-verify); pam-auth-update or authselect when the distribution has them",
             "PAM state is read from the real /etc/pam.d files, following includes. Works with any reader fprintd supports; "
             "not run against real readers in the build environment.",
             control="bio-fingerprint",
             control_note="Enrol, delete and test as your own account; sudo/login settings through ironclad_core's validated PAM operation "
                          "after confirmation and authentication. The password always remains a fallback."),
    Detector("biometrics", "Face unlock (Howdy)", "ironclad_biomgr.face_status", "/sys/class/video4linux, /etc/howdy/config.ini, /etc/pam.d/*",
             "one-shot (re-scan on demand)", "pkexec (every change, including listing enrolled faces)", "howdy; v4l2-ctl (optional, tells IR from colour cameras)",
             "Camera type is a format check (grey/depth formats = infrared); without v4l2-ctl it is a name guess or UNKNOWN. "
             "Howdy itself is not in most repositories, so the page shows where to get it.",
             control="bio-face",
             control_note="Add / remove faces, default camera, sudo and login through ironclad_core's validated Howdy and PAM operations."),
    Detector("audio", "Sound cards / input devices", "ironclad_peripherals.audio_and_inputs", "/proc/asound/cards, /proc/bus/input/devices", "one-shot", "none", "none",
             "Touchpads are recognised by name only and labelled as such."),
    Detector("display", "Display modes and brightness", "ironclad_display.list_outputs", "hyprctl / wlr-randr / kscreen-doctor / GNOME Mutter D-Bus / xrandr, sys/class/backlight, ddcutil",
             "one-shot (re-scan on demand)", "none (runs as your account; brightness falls back to pkexec only if logind refuses)",
             "hyprctl, wlr-randr, kscreen-doctor, PyGObject (GNOME) or xrandr (whichever matches the session); ddcutil for external monitors",
             "GNOME uses Mutter's D-Bus API and only offers the scales the monitor reports as valid. External monitor brightness uses DDC/CI "
             "and only appears for monitors that answer. Not run against real displays in the build environment; the tool's own error is shown if it refuses a mode.",
             control="display-settings",
             control_note="Brightness, resolution, refresh rate, scale and rotation. A 15-second confirmation reverts a bad mode automatically."),
    Detector("security", "Clipboard guard", "ironclad_clipguard.load_conf", "wl-paste --watch (Wayland) or xclip / xsel polling (X11)",
             "event driven (Wayland) / 1 s check (X11)", "none (runs as your account)", "wl-clipboard or xclip",
             "Not run against a real desktop in the build environment. GNOME on Wayland does not let background programs read the "
             "clipboard, so the guard cannot run there. PRIMARY selection and images are not checked.",
             control="clipboard-guard",
             control_note="High-risk commands are swapped out of the clipboard at once; Authorize trusts that text for a few minutes, Remove keeps your last safe entry."),
    Detector("audio", "Audio outputs (volume, default, combined)", "ironclad_audio.list_outputs", "pactl (PipeWire / PulseAudio)",
             "one-shot (re-scan on demand)", "none (runs as your account)", "pactl (pulseaudio-utils / libpulse)",
             "Uses only the pactl interface, so it needs no root and no particular distribution. Not run against real sound "
             "hardware in the build environment; Bluetooth devices keep their own latency.",
             control="audio-output",
             control_note="Volume, mute, default output and one combined output; nothing changes until you act."),
    Detector("battery", "Battery charge limit", "ironclad_power.discover", "sysfs power_supply charge thresholds, ideapad_acpi, samsung-laptop",
             "one-shot (re-scan on demand)", "pkexec (every change)", "none",
             "Offered only where the kernel exposes a writable limit; Dell and HP usually need the BIOS and the page says so. "
             "Not run on real batteries in the build environment.",
             control="battery-limit",
             control_note="Thresholds 50-100 % (start = limit - 5) or the firmware conservation mode, through ironclad_core's tune scope."),
    Detector("radios", "Wi-Fi / Bluetooth / rfkill", "ironclad_peripherals.radios", "sysfs net, bluetooth, rfkill", "one-shot", "none", "none",
             "Addresses are deliberately not read. Unreadable block state is 'unknown', never 'on'."),
    Detector("network", "Network links", "ironclad_connectivity.network_links", "sysfs class/net", "one-shot", "none", "none", "Reliable."),
    Detector("usb", "USB devices", "ironclad_connectivity.usb_devices", "sysfs bus/usb", "one-shot", "none", "none",
             "Listing only; trust state comes from ironclad_core's hash-chained registry."),
    Detector("usb", "Charge-only lockdown", "ironclad_core.UsbLockdownFeature",
             "sys/bus/usb/devices/usb*/authorized_default, device authorized, udev rules", "one-shot + boot service",
             "pkexec (every change)", "udevadm",
             "Locked means the hosts report authorized_default=0; persisted means the udev rule is on disk. "
             "Both are shown separately so a half-applied state is visible.",
             control="usb-trust",
             control_note="Allow once / trust forever / block a device and switch charge-only mode, through "
                          "ironclad_core's validated, undoable plan after confirmation and authentication. "
                          "The application never enables lockdown itself; once you enable it, the boot service "
                          "re-applies it at every start."),
    Detector("health", "Failed services", "ironclad_health.failed_units", "systemctl --failed (system units)", "one-shot (cached)", "none for listing and explaining; pkexec for restart / clear", "systemctl, journalctl (6 s timeout)",
             "UNKNOWN when systemd is absent, times out or errors - never 'no failures'.",
             control="service-recover",
             control_note="'Why?' explains a failed unit from systemd's own data and log; Restart / Clear go through ironclad_core's "
                          "plan system after authentication and only for a unit that is currently failed."),
)


def for_page(page_id: str) -> List[Detector]:
    return [d for d in DETECTORS if d.page == page_id]


def control_summary(page_id: str) -> str:
    """One line shown at the foot of a page: what, if anything, can be changed here."""
    rows = for_page(page_id)
    wired = sorted({d.control for d in rows if d.control})
    if wired:
        return "Actions available here: " + ", ".join(wired) + "."
    return READ_ONLY


def markdown_table() -> str:
    """Render the table for DETECTOR_UI_MAP.md (kept in sync by a test)."""
    head = ("| GTK page | Section | Detector | Reads | Mode | Privilege | External tool | Reliability | Control in GTK |\n"
            "|---|---|---|---|---|---|---|---|---|\n")
    rows = []
    for d in DETECTORS:
        cells = [d.page, d.section, f"`{d.source}`", d.reads, d.mode, d.privilege, d.external, d.reliability,
                 d.control or "none (read-only)"]
        rows.append("| " + " | ".join(c.replace("|", "/") for c in cells) + " |")
    return head + "\n".join(rows) + "\n"
