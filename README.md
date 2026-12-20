# IRONCLAD

### Complete Control. Intelligent Protection. Built for Linux.

IRONCLAD is an all-in-one Linux control centre intended to bring system management, hardware visibility, security, privacy, monitoring, diagnostics, and maintenance into one unified desktop application.

Its goal is to reduce the fragmentation of Linux system administration: instead of relying on disconnected utilities, configuration files, and terminal commands for everyday tasks, users should have one clear place to understand and manage their computer.

> **Powerful when you need it. Lightweight when you want it.**

---

## Project vision

IRONCLAD is designed around four principles:

- **Visibility** — understand the state of your hardware, operating system, services, and resources.
- **Control** — manage supported system settings and devices through a consistent interface.
- **Protection** — monitor security-relevant activity and provide useful, actionable alerts.
- **Efficiency** — keep the application responsive and resource-conscious, including on older computers.

IRONCLAD is a Linux control centre, not merely a system monitor or an antivirus application. Security is a major part of the product, alongside system management and hardware awareness.

## Planned capabilities

The following describes the product direction. Availability depends on the implementation, Linux distribution, desktop environment, hardware, drivers, permissions, and installed dependencies. A feature must not be considered functional merely because it appears in the interface.

### System overview and monitoring

- CPU, memory, swap, GPU, storage, temperature, and network metrics where available.
- System identity, distribution, kernel, uptime, and session information.
- Resource history and visual monitoring.
- System health and diagnostic information.

### Hardware awareness and controls

Potential hardware categories include:

- Processor and graphics devices.
- Memory and storage.
- Battery and charging thresholds.
- Temperature sensors and cooling fans.
- Displays and brightness.
- Audio devices.
- Keyboard backlight and touchpad.
- Wi-Fi, Bluetooth, and Ethernet.
- USB, Thunderbolt, fingerprint readers, and other peripherals.

Detection and control are separate capabilities. Hardware may be present even when Linux does not expose a safe control interface for it.

### Security and privacy

The security direction includes:

- File monitoring and scanning.
- Threat intelligence updates and scan history.
- Quarantine management.
- USB device monitoring and access decisions.
- Clipboard protection where supported.
- Application permission and isolation management.
- Screen-sharing awareness through supported desktop interfaces.
- Service and startup monitoring.
- Severity-ranked security events and notifications.

Security status must reflect real backend evidence. Detection, scanning, and execution prevention are different capabilities; IRONCLAD must not claim prevention unless an effective enforcement mechanism is implemented and verified.

### System management

Planned management areas include:

- Package search, installation, updates, and removal through distribution-native package managers.
- Dependency and package-origin inspection.
- Cleanup previews and maintenance tools.
- System and user service management.
- Startup application management.
- Desktop-specific keyboard shortcut management.
- Boot diagnostics and slow-service analysis.

Destructive operations should show their impact and require appropriate confirmation.

## Two interface modes

IRONCLAD is intended to provide two experiences over the same backend.

### Modern Mode

A polished desktop interface with rich dashboards, readable charts, refined cards, subtle transitions, and dark/light themes.

Animations should be restrained and non-blocking. They must not delay input or continuously consume resources when a page is hidden.

### Minimal Mode

A genuinely lightweight interface for users who prefer a compact layout or need lower rendering overhead.

It should reduce decorative effects, graph rendering, refresh frequency, and page caching while preserving the same functionality and security monitoring.

Changing UI mode must not change hardware settings, permissions, or security configuration.

## Performance and reliability

Performance is a core requirement, not a cosmetic feature.

The engineering goals include:

- Keep blocking hardware probes and subprocess work off the UI thread.
- Load page structure immediately and populate data progressively.
- Use bounded timeouts, queues, and graph history.
- Avoid duplicate polling and redundant detector requests.
- Cache valid results where appropriate.
- Cancel obsolete work and clean up workers when pages or the application close.
- Isolate detector failures so one unavailable device does not break an entire page.
- Reduce unnecessary rendering and pause hidden-page animations.
- Keep security monitoring independent of UI refresh rates.
- Log failures with useful context rather than silently swallowing exceptions.

IRONCLAD should aim to remain usable on modest systems, including older machines with integrated graphics and limited memory. Actual compatibility and performance must be measured on real hardware; they should not be assumed from design goals alone.

## Linux compatibility

The project aims to support multiple Linux distributions and desktop environments through modular integrations.

Potential distribution targets:

- Arch Linux and Arch-based distributions.
- Debian and Ubuntu-based distributions.
- Fedora.
- openSUSE.
- Other compatible Linux distributions.

Potential desktop targets:

- GNOME.
- KDE Plasma.
- XFCE.
- Hyprland.
- Sway.
- Other Wayland compositors and X11 environments.

Package management, desktop settings, notifications, device control, and screen-sharing interfaces differ across platforms. Support must be implemented through appropriate adapters and capability checks. Unsupported integrations should degrade gracefully and be reported accurately.

## Technology direction

The existing implementation is the source of truth. Preserve working architecture and dependencies rather than replacing them without a technical reason.

The intended technology direction includes:

- Python for application and system integration logic.
- GTK4 and Libadwaita for a native desktop interface, where supported.
- PyGObject for Python/GTK integration.
- Cairo or GTK drawing primitives for efficient charts.
- SQLite or appropriate desktop settings storage.
- Linux interfaces such as sysfs, procfs, udev, D-Bus, and systemd.
- Polkit or a narrow privileged helper for operations that require elevated permissions.

The full GUI should never need to run as root. Privileged operations should be narrowly scoped and authorized.

## Capability and status reporting

IRONCLAD should distinguish these states:

| State | Meaning |
|---|---|
| Supported | The capability was detected and validated. |
| Unsupported | The platform or hardware does not provide the capability. |
| Unknown | Detection failed or there is insufficient evidence. |
| Detected, unavailable | The device exists, but its driver, permissions, or interface prevents use. |
| Controllable | A supported operation is available and has been validated. |

A failed probe, timeout, or permission error must never be interpreted as proof that hardware is absent.

## Development principles

Contributions and implementation work should follow these rules:

1. Inspect existing modules and detector behaviour before changing the UI.
2. Preserve working functionality and user configuration.
3. Do not invent hardware values, scan results, alerts, or performance figures.
4. Do not expose controls that the backend cannot safely perform.
5. Keep the UI, detectors, business logic, security engine, and privileged operations appropriately separated.
6. Use timeouts, cancellation, bounded retries, and clear error reporting.
7. Prefer native system interfaces and avoid unnecessary heavyweight dependencies.
8. Document platform-specific limitations.
9. Test both Modern and Minimal modes.
10. Report passed, failed, and untested cases honestly.

## Testing expectations

Testing should cover more than whether the application launches.

Where applicable, verify:

- Existing automated tests and regression behaviour.
- Both UI modes and both themes.
- Small window sizes and low-resolution layouts.
- Repeated navigation and application shutdown.
- Missing hardware and unsupported capabilities.
- Permission-denied and missing-dependency cases.
- Detector timeouts and malformed output.
- D-Bus, Polkit, subprocess, and database failures.
- Worker cancellation and cleanup.
- Memory growth during repeated navigation.
- Startup time, idle CPU, memory use, and graph rendering cost.

Headless tests can help validate application logic, but do not prove compatibility with every real desktop session or hardware device.

## Installation and usage

Installation and launch commands depend on the current release and its packaging. Follow the instructions included with the specific release rather than assuming a universal command.

Before using system-management or security features:

- Review the permissions requested.
- Understand which operations require elevated privileges.
- Confirm that the relevant detector and integration support your system.
- Keep backups before performing destructive maintenance or configuration changes.

## Project status

This README describes the intended product vision and engineering requirements. It is not a claim that every listed capability is already implemented, supported on every distribution, or production-ready.

Consult the current release notes, test report, and known limitations for verified implementation status.

## Roadmap direction

The long-term development direction is:

1. Audit and harden the existing architecture, detectors, permissions, and error handling.
2. Improve the core dashboard, hardware inventory, telemetry, and system health views.
3. Build and validate the independent security engine and its integrations.
4. Expand package, maintenance, service, startup, and diagnostics management.
5. Refine Modern and Minimal experiences and optimize rendering.
6. Expand distribution and desktop compatibility through tested adapters.
7. Strengthen regression testing, long-duration stability, and release packaging.

## Project identity

**IRONCLAD — Complete Control. Intelligent Protection. Built for Linux.**

One system. One control centre. Complete command.
