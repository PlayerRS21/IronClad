#!/usr/bin/env python3
"""ironclad_pages_sys.py - SYSTEM and SETTINGS pages. Each page only shows what this hardware supports."""
import os
import shutil
import tkinter as tk
from collections import deque

import ironclad_telemetry as telemetry

import ironclad_core as core
import ironclad_settings as settings
import ironclad_sys as sysmod
import ironclad_ui as ui
import ironclad_waybar as waybar
from ironclad_pages import Page, feature_row, watcher_status
from ironclad_ui import Badge, Bar, Button, C, Card, Picker, Segmented, Slider, Toggle, code_box, font, note, px, row

INSTALL_HINT = ("Install it with your package manager: apt install {0} | dnf install {0} | pacman -S {0} | "
                "zypper install {0} | apk add {0} | xbps-install {0}")


def unavailable(card, why):
    note(card.body, why, "warn")


# ==========================================================================
class ResourceGraph(tk.Frame):
    """Small dependency-free Canvas graph; drawing stays on Tk's main thread."""
    def __init__(self, parent, title, unit="%", series=1):
        super().__init__(parent, bg=C["card"], highlightthickness=1, highlightbackground=C["line"], padx=px(12), pady=px(10))
        self.title = title
        self.unit = unit
        self.series = [deque(maxlen=60) for _ in range(series)]
        tk.Label(self, text=title.upper(), font=font(8, True), bg=C["card"], fg=C["dim"]).pack(anchor="w")
        self.value = tk.Label(self, text="Waiting for telemetry…", font=font(13, True), bg=C["card"], fg=C["text"])
        self.value.pack(anchor="w", pady=(px(3), px(5)))
        self.canvas = tk.Canvas(self, height=px(86), bg=C["card"], highlightthickness=0)
        self.canvas.pack(fill="x", expand=True)
        self.canvas.bind("<Configure>", lambda _e: self.draw())

    def push(self, *values):
        for history, value in zip(self.series, values):
            history.append(max(0.0, float(value)))
        self.draw()

    def draw(self):
        c = self.canvas
        c.delete("all")
        w, h = max(20, c.winfo_width()), max(20, c.winfo_height())
        pad = px(5)
        for frac in (0.25, 0.5, 0.75, 1.0):
            y = h - pad - (h - 2 * pad) * frac
            c.create_line(pad, y, w - pad, y, fill=C["line"], dash=(2, 4))
        colors = (C["accent"], C["good"])
        observed = max((max(x, default=0) for x in self.series), default=0)
        target = max(1.0, observed * 1.15)
        if self.unit == "%":
            max_value = 100.0
        else:
            previous = getattr(self, "_scale_max", 1.0)
            # Expand immediately for spikes; contract gradually to avoid a
            # constantly jumping vertical scale during ordinary traffic.
            self._scale_max = max(target, previous * 0.96)
            max_value = self._scale_max
        for idx, history in enumerate(self.series):
            values = list(history)
            if len(values) < 2:
                continue
            points = []
            for i, value in enumerate(values):
                x = pad + i * (w - 2 * pad) / max(1, len(values) - 1)
                y = h - pad - min(1.0, value / max_value) * (h - 2 * pad)
                points.extend((x, y))
            c.create_line(*points, fill=colors[idx % len(colors)], width=2, smooth=True)


class SystemPage(Page):
    title = "System & Health"
    subtitle = "Live resource usage, network throughput, temperatures, fans and device health"

    def metric(self, grid, i, key, bar):
        tk.Label(grid, text=key, font=font(9, True), bg=C["card"], fg=C["sub"], width=11, anchor="w").grid(row=i, column=0, sticky="w", pady=px(4))
        b = None
        if bar:
            b = Bar(grid, width=240)
            b.grid(row=i, column=1, padx=(0, px(12)))
        v = tk.Label(grid, text="…", font=font(9), bg=C["card"], fg=C["text"], anchor="w")
        v.grid(row=i, column=2, sticky="w")
        self.vals[key] = (b, v)

    def build(self):
        self.sampler = telemetry.TelemetryService(interval=1.0)
        self.sampler.start()
        self.fan, self.vals = sysmod.FanController(), {}
        self._last_sample = 0

        graphs = tk.Frame(self.parent, bg=C["bg"])
        graphs.pack(fill="x", pady=(0, px(10)))
        graphs.columnconfigure(0, weight=1, uniform="graphs")
        graphs.columnconfigure(1, weight=1, uniform="graphs")
        self.cpu_graph = ResourceGraph(graphs, "CPU usage")
        self.cpu_graph.grid(row=0, column=0, sticky="nsew", padx=(0, px(5)), pady=(0, px(8)))
        self.mem_graph = ResourceGraph(graphs, "Memory usage")
        self.mem_graph.grid(row=0, column=1, sticky="nsew", padx=(px(5), 0), pady=(0, px(8)))
        self.net_graph = ResourceGraph(graphs, "Network throughput · all interfaces", "KB/s", series=2)
        self.net_graph.grid(row=1, column=0, columnspan=2, sticky="nsew", pady=(0, px(8)))
        self.interface_graph = ResourceGraph(graphs, "Selected interface · download / upload", "KB/s", series=2)
        self.interface_graph.grid(row=2, column=0, columnspan=2, sticky="nsew", pady=(0, px(8)))
        self.gpu_graph = ResourceGraph(graphs, "GPU utilisation · first detected GPU")
        self.gpu_graph.grid(row=3, column=0, columnspan=2, sticky="nsew")

        card = Card(self.parent, "Live metrics", "Collected in a background worker; graph rendering never blocks on /proc or /sys reads.")
        grid = tk.Frame(card.body, bg=C["card"])
        grid.pack(fill="x")
        for i, (k, bar) in enumerate((("CPU", 1), ("Memory", 1), ("Swap", 1), ("Disk", 1), ("Temperature", 0), ("Load", 0),
                                      ("Uptime", 0), ("Network", 0), ("Battery", 0))):
            self.metric(grid, i, k, bar)
        self.telemetry_status = tk.Label(card.body, text="", font=font(8), bg=C["card"], fg=C["dim"], anchor="w")
        self.telemetry_status.pack(anchor="w", pady=(px(6), 0))

        card = Card(self.parent, "Network interfaces", "Select an interface to graph its own throughput. Loopback is excluded; rates start at zero until two samples are available.")
        self.net_interface_var = tk.StringVar(value="All interfaces")
        self.net_interface_menu = tk.OptionMenu(card.body, self.net_interface_var, "All interfaces")
        self.net_interface_menu.configure(bg=C["card_hi"], fg=C["text"], activebackground=C["accent_bg"],
                                           activeforeground=C["text"], relief="flat", highlightthickness=0,
                                           font=font(9), bd=0)
        self.net_interface_menu["menu"].configure(bg=C["card"], fg=C["text"], activebackground=C["accent_bg"],
                                                   activeforeground=C["text"], font=font(9), bd=0)
        self.net_interface_menu.pack(anchor="w", pady=(0, px(8)))
        self.net_interfaces_lbl = tk.Label(card.body, text="Waiting for interface counters…", font=font(9, mono=True),
                                            bg=C["card"], fg=C["text"], justify="left", anchor="w")
        self.net_interfaces_lbl.pack(anchor="w")
        self._known_interfaces = []
        self._interface_menu_update = 0

        card = Card(self.parent, "Graphics processors", "GPU metrics are shown only when a kernel driver or vendor telemetry tool exposes them.")
        self.gpus_lbl = tk.Label(card.body, text="Waiting for GPU detection…", font=font(9, mono=True),
                                 bg=C["card"], fg=C["text"], justify="left", anchor="w")
        self.gpus_lbl.pack(anchor="w")

        card = Card(self.parent, "Top processes")
        self.procs = tk.Label(card.body, text="…", font=font(9, mono=True), bg=C["card"], fg=C["text"], justify="left", anchor="w")
        self.procs.pack(anchor="w")

        card = Card(self.parent, "Fans", "Only available when the kernel and firmware expose readable or controllable fan interfaces.")
        self.fans_lbl = tk.Label(card.body, text="", font=font(9, mono=True), bg=C["card"], fg=C["text"], justify="left", anchor="w")
        self.fans_lbl.pack(anchor="w")
        if self.fan.controllable():
            r = row(card.body, "Fan speed", "Auto hands control back to firmware. Manual speeds never go below 40% and reset on reboot.")
            Segmented(r, [(p, p.capitalize()) for p in self.fan.PRESETS], "", self.set_fan).pack(side="right")
        else:
            unavailable(card, self.fan.reason())

        card = Card(self.parent, "Device health", "Battery wear, disk health and warnings.")
        self.health = tk.Label(card.body, text="", font=font(10), bg=C["card"], fg=C["text"], justify="left", anchor="w")
        self.health.pack(anchor="w")
        if shutil.which("smartctl"):
            r = row(card.body, "Disk health (SMART)", "Reads each internal disk's own failure indicators.")
            Button(r, "Run check", self.run_smart, "secondary").pack(side="right")
        else:
            note(card.body, "Disk health needs smartmontools. " + INSTALL_HINT.format("smartmontools"), "warn")
        self.smart = tk.Label(card.body, text="", font=font(9, mono=True), bg=C["card"], fg=C["text"], justify="left", anchor="w")
        self.smart.pack(anchor="w", pady=(px(6), 0))
        self.every(500, self.tick)

    def set_fan(self, preset):
        self.app.run_plan(self.fan.plan(preset), scope="tune", on_ok=lambda: self.app.log(f"Fan preset: {preset}"), refresh=False)

    def run_smart(self):
        plan = sysmod.smart_plan()
        if not plan:
            self.smart.config(text="No internal disks found.")
            return
        self.app.run_plan(plan, scope="tune", refresh=False, on_result=self.show_smart)

    def show_smart(self, res):
        if self.alive and self.smart.winfo_exists():
            lines = [f"{'OK  ' if ok else 'WARN'} {dev}: {status}" + (f"  ({extra})" if extra else "") for dev, ok, status, extra in sysmod.summarize_smart(res.get("outputs", []))]
            self.smart.config(text="\n".join(lines) or "No SMART data returned.")

    def tick(self):
        d = self.sampler.latest()
        if not d:
            self.telemetry_status.config(text="Waiting for the first system sample…")
            return
        sample_id = d.get("telemetry_samples", 0)
        if sample_id != self._last_sample:
            self._last_sample = sample_id
            self.cpu_graph.push(d.get("cpu", 0))
            self.mem_graph.push(d.get("mem_used_pct", 0))
            self.net_graph.push(d.get("net_down_kbs", 0), d.get("net_up_kbs", 0))
            interfaces_now = d.get("net_interfaces", {})
            interface_names = sorted(interfaces_now)
            if interface_names != self._known_interfaces:
                self._known_interfaces = interface_names
                menu = self.net_interface_menu["menu"]
                menu.delete(0, "end")
                menu.add_command(label="All interfaces", command=lambda: self.net_interface_var.set("All interfaces"))
                for interface_name in interface_names:
                    menu.add_command(label=interface_name, command=lambda name=interface_name: self.net_interface_var.set(name))
                if self.net_interface_var.get() not in (["All interfaces"] + interface_names):
                    self.net_interface_var.set("All interfaces")
            selected = self.net_interface_var.get()
            if selected == "All interfaces":
                selected_down, selected_up = d.get("net_down_kbs", 0), d.get("net_up_kbs", 0)
                selected_label = "All interfaces"
            else:
                selected_stats = interfaces_now.get(selected, {})
                selected_down, selected_up = selected_stats.get("down_kbs", 0), selected_stats.get("up_kbs", 0)
                selected_label = selected if selected in interfaces_now else f"{selected} (disconnected)"
            self.interface_graph.push(selected_down, selected_up)
            self.interface_graph.value.config(text=f"{selected_label} · ↓ {selected_down:.1f} KB/s  ↑ {selected_up:.1f} KB/s")
            self.cpu_graph.value.config(text=f"{d.get('cpu', 0):.1f}%")
            self.mem_graph.value.config(text=f"{d.get('mem_used_pct', 0):.1f}%")
            self.net_graph.value.config(text=f"↓ {d.get('net_down_kbs', 0):.1f} KB/s    ↑ {d.get('net_up_kbs', 0):.1f} KB/s")
            gpus = d.get("gpus", [])
            if gpus and "utilization_pct" in gpus[0]:
                self.gpu_graph.push(gpus[0]["utilization_pct"])
                self.gpu_graph.value.config(text=f"{gpus[0]['name']} · {gpus[0]['utilization_pct']:.1f}%")
            else:
                self.gpu_graph.value.config(text="GPU utilisation not exposed by this driver")
        v = self.vals
        v["CPU"][0].set(d.get("cpu", 0)), v["CPU"][1].config(text=f"{d.get('cpu', 0):.0f}%")
        v["Memory"][0].set(d.get("mem_used_pct", 0)), v["Memory"][1].config(text=f"{d.get('mem_used_pct', 0):.0f}% of {d.get('mem_total_mb', 0)} MB")
        v["Swap"][0].set(d.get("swap_used_pct", 0)), v["Swap"][1].config(text=f"{d.get('swap_used_pct', 0):.0f}%")
        disks = d.get("disks", [])
        if disks:
            m, total, used = max(disks, key=lambda x: x[2])
            v["Disk"][0].set(used), v["Disk"][1].config(text=f"{used:.0f}% of {total:.0f} GB  ({m})")
        t = d.get("temp_max")
        v["Temperature"][1].config(text=f"{t:.0f} °C" if t else "no sensors exposed", fg=C["bad"] if t and t > 85 else (C["warn"] if t and t > 75 else C["text"]))
        v["Load"][1].config(text=" ".join(d.get("load", [])) + f"   ({os.cpu_count()} cores)")
        v["Uptime"][1].config(text=sysmod.fmt_uptime(d.get("uptime_s", 0)))
        v["Network"][1].config(text=f"↓ {d.get('net_down_kbs', 0):.0f} KB/s   ↑ {d.get('net_up_kbs', 0):.0f} KB/s")
        interfaces = d.get("net_interfaces", {})
        self.net_interfaces_lbl.config(text="\n".join(
            f"{name:12} ↓ {stats.get('down_kbs', 0):8.1f} KB/s   ↑ {stats.get('up_kbs', 0):8.1f} KB/s"
            for name, stats in sorted(interfaces.items())) or "No active non-loopback network interfaces detected.")
        gpus = d.get("gpus", [])
        self.gpus_lbl.config(text="\n".join(
            f"{gpu.get('name', gpu.get('id', 'GPU'))}: " +
            (f"{gpu['utilization_pct']:.0f}% utilisation" if "utilization_pct" in gpu else "utilisation unavailable") +
            (f" · {gpu['memory_used_mb']:.0f}/{gpu['memory_total_mb']:.0f} MB VRAM" if "memory_used_mb" in gpu and "memory_total_mb" in gpu else
             (f" · {gpu['memory_used_bytes'] / 2**20:.0f}/{gpu['memory_total_bytes'] / 2**20:.0f} MB VRAM" if "memory_used_bytes" in gpu and "memory_total_bytes" in gpu else "")) +
            (f" · {gpu['temperature_c']:.0f} °C" if "temperature_c" in gpu else "")
            for gpu in gpus) or "No GPU telemetry interface detected; hardware may still be present.")
        b = d.get("battery") or {}
        v["Battery"][1].config(text=f"{b.get('percent', '?')}%  {b.get('status', '')}" if b else "no battery")
        self.procs.config(text="\n".join(f"{p:5.1f}% CPU {m:7.0f} MB  {n}" for p, m, _, n in d.get("procs", [])) or "…")
        self.fans_lbl.config(text="\n".join(f"{n}: {rpm} RPM" for n, rpm in d.get("fans", [])) or "No fan speed sensors exposed.")
        warn = []
        if b and "health" in b:
            warn.append(f"Battery holds {b['health']}% of its original capacity ({b.get('cycles', 'n/a')} cycles)" + ("  → consider replacing it" if b['health'] < 60 else ""))
        warn += [f"Disk {mount} is {used_pct:.0f}% full" for mount, _, used_pct in disks if used_pct > 90]
        if t and t > 85:
            warn.append(f"Running hot: {t:.0f} °C")
        if d.get("mem_used_pct", 0) > 90 and d.get("swap_used_pct", 0) > 50:
            warn.append("Memory pressure: the system is swapping heavily")
        self.health.config(text="\n".join(warn) if warn else "No problems detected.", fg=C["warn"] if warn else C["good"])
        err = d.get("telemetry_error")
        self.telemetry_status.config(text=f"Telemetry warning: {err}" if err else f"Live · {sample_id} samples · 1 second interval")

    def stop(self):
        super().stop()
        if hasattr(self, "sampler"):
            self.sampler.stop()


# ==========================================================================
class PowerPage(Page):
    title = "Power & Performance"
    subtitle = "Speed, heat and battery life"

    def build(self):
        a = self.app
        perf = sysmod.PerformanceController()
        card = Card(self.parent, "Performance mode", f"Detected controls: {perf.backends()}. Not saved across reboots, so a bad choice can never trap you.")
        if perf.available():
            r = row(card.body, "Mode", "Power saver runs cooler and lasts longer; Performance is fastest.")
            labels = {"power-saver": "Power saver", "balanced": "Balanced", "performance": "Performance"}
            Segmented(r, [(m, labels[m]) for m in perf.MODES], perf.current(),
                      lambda m: a.run_plan(a.with_memory("performance", perf.plan(m)), scope="tune", on_ok=lambda: a.log(f"Performance mode: {m} (remembered)"))).pack(side="right")
            if perf.conflicts():
                note(card.body, f"Also installed: {perf.conflicts()}. Those tools may switch the mode back on their own.", "warn")
        else:
            unavailable(card, "This kernel exposes no CPU power controls here (common inside virtual machines).")

        card = Card(self.parent, "Battery")
        b = sysmod.battery_info()
        if not b:
            note(card.body, "No battery found. This looks like a desktop computer.")
        else:
            r = row(card.body, f"{b['percent']}%  ·  {b['status']}", f"Holds {b.get('health', '?')}% of its original capacity  ·  {b['cycles']} charge cycles")
            Badge(r, "Healthy" if b.get("health", 100) >= 70 else "Worn", "ok" if b.get("health", 100) >= 70 else "warn").pack(side="right")
        lim = settings.charge_limit()
        if lim:
            r = row(card.body, "Charge limit", "Stopping at 80% greatly extends battery lifespan if you are often plugged in. Some laptops forget this after a reboot.")
            Slider(r, 50, 100, lim["value"], lambda v: a.run_plan(a.with_memory("charge_limit", settings.charge_plan(lim, int(v))), scope="tune", refresh=False,
                                                                 on_ok=lambda: a.log(f"Charge limit set to {int(v)}% (remembered)"))).pack(side="right")
        elif b:
            note(card.body, "This laptop's firmware does not expose a charge limit to Linux.", "warn")

        card = Card(self.parent, "Processor")
        mode = settings.smt()
        if mode:
            r = row(card.body, "Hyper-threading (SMT)", "Turning it off lowers heat and removes a class of side-channel attacks, at the cost of multi-thread speed.")
            Toggle(r, mode == "on", lambda: a.run_plan(a.with_memory("smt", settings.smt_plan(mode != "on")), scope="tune", on_ok=lambda: a.log("SMT changed (remembered)"))).pack(side="right")
        else:
            note(card.body, "SMT is not controllable on this processor.", "warn")


# ==========================================================================
class DisplaySoundPage(Page):
    title = "Display & Sound"
    subtitle = "Screen brightness, speaker and microphone volume"

    def build(self):
        a = self.app
        card = Card(self.parent, "Brightness")
        bl = settings.backlight()
        if bl:
            r = row(card.body, "Screen brightness", "Never goes fully black, so you can always find your way back.")
            Slider(r, 2, 100, bl["pct"], lambda v: a.run_plan(settings.brightness_plan(bl, int(v)), scope="tune", refresh=False)).pack(side="right")
        else:
            unavailable(card, "No controllable backlight found (an external monitor or a desktop). Use the monitor's own buttons.")
        for kind, title, mute_label in (("sink", "Speakers", "Mute"), ("source", "Microphone", "Mute microphone")):
            card = Card(self.parent, title)
            au = settings.Audio(kind)
            cur = au.get()
            if not cur:
                unavailable(card, "No sound server found. Install PipeWire (wpctl) or PulseAudio (pactl).")
                continue
            pct, muted = cur
            r = row(card.body, "Volume")
            Slider(r, 0, 100, min(pct, 100), lambda v, au=au: au.set_volume(v)).pack(side="right")
            r = row(card.body, mute_label, "Software mute (any program running as you can undo it)." if kind == "source" else "")
            Toggle(r, muted, lambda au=au, m=muted: (au.set_mute(not m), a.refresh())).pack(side="right")


# ==========================================================================
class NetworkPage(Page):
    title = "Network"
    subtitle = "Connection, name and privacy of this computer on the network"

    def build(self):
        a = self.app
        info = settings.network_info()
        card = Card(self.parent, "Connection")
        if not info["interfaces"]:
            note(card.body, "Not connected to any network.", "warn")
        for i in info["interfaces"]:
            kind = "Wi-Fi" + (f" · {info['ssid']}" if info["ssid"] and i["wifi"] else "") if i["wifi"] else "Ethernet"
            r = row(card.body, f"{kind}  ·  {i['name']}", f"{i['ip']}   MAC {i['mac']}")
            if i["name"] == info["gateway_if"]:
                Badge(r, "Internet", "ok").pack(side="right")
        if info["dns"]:
            note(card.body, "DNS servers: " + ", ".join(info["dns"]))
        card = Card(self.parent, "Computer name")
        r = row(card.body, "Hostname", "Lowercase letters, numbers and dashes. Visible to other devices on the same network.")
        entry = tk.Entry(r, width=24, font=font(10), bg=C["bg"], fg=C["text"], insertbackground=C["text"], relief="flat",
                         highlightthickness=1, highlightbackground=C["line"], highlightcolor=C["accent"])
        entry.insert(0, info["hostname"])

        def apply():
            name = entry.get().strip()
            if not settings.valid_hostname(name):
                a.message("Not a valid name", "Use lowercase letters, numbers and dashes, starting and ending with a letter or number.", "bad")
            elif name != info["hostname"]:
                a.run_plan(settings.hostname_plan(name), on_ok=lambda: a.log(f"Hostname changed to {name}"))
        Button(r, "Apply", apply, "primary").pack(side="right", padx=(px(8), 0))
        entry.pack(side="right", ipady=px(4))
        feats = [f for f in a.features if f.id in ("wifi", "wwan", "bluetooth", "ethernet", "mac_random", "ipv6_privacy")]
        if feats:
            card = Card(self.parent, "Radios & network privacy")
            for f in feats:
                feature_row(a, card.body, f, f.state())


# ==========================================================================
class TimePage(Page):
    title = "Time & Language"
    subtitle = "Clock, time zone and keyboard layout"

    def build(self):
        a = self.app
        if not shutil.which("timedatectl"):
            card = Card(self.parent, "Time")
            unavailable(card, "Changing the time zone, clock sync and console keymap needs systemd's timedatectl/localectl, which this system does not have.")
        else:
            card = Card(self.parent, "Date & time")
            r = row(card.body, "Time zone", f"Currently {settings.timezone_now()}. Type to search, click a match to apply.")
            Picker(r, settings.timezones(), settings.timezone_now(), lambda z: a.run_plan(settings.setting_plan("timezone", z), on_ok=lambda: a.log(f"Time zone: {z}"))).pack(side="right")
            ntp = settings.ntp_enabled()
            if ntp is not None:
                r = row(card.body, "Set the clock automatically", "Keeps the time exact using internet time servers.")
                Toggle(r, ntp, lambda: a.run_plan(settings.setting_plan("ntp", "false" if ntp else "true"), on_ok=lambda: a.log("Clock sync changed"))).pack(side="right")
            card = Card(self.parent, "Keyboard")
            km = settings.keymaps()
            r = row(card.body, "Console keyboard layout", f"Currently {settings.keymap_now() or 'unknown'}. This is the layout for the text console. "
                    "Graphical layouts are set in your desktop or compositor (e.g. Hyprland's input:kb_layout).")
            if km:
                Picker(r, km, settings.keymap_now(), lambda k: a.run_plan(settings.setting_plan("keymap", k), on_ok=lambda: a.log(f"Keymap: {k}"))).pack(side="right")
        card = Card(self.parent, "Language")
        note(card.body, f"Current language: {os.environ.get('LANG', 'unknown')}. Changing the system language differs between distros "
                        "(Arch: /etc/locale.gen + locale-gen, Debian: dpkg-reconfigure locales), so IRONCLAD only shows it.")


# ==========================================================================
class StoragePage(Page):
    title = "Memory & Storage"
    subtitle = "How the system uses RAM and disks"

    def build(self):
        a = self.app
        card = Card(self.parent, "Memory behaviour", "Helpful on older computers with little RAM. Your choice is remembered after reboot.")
        for key, title, sub, lo, hi in (("vm.swappiness", "Swappiness", "How eagerly the system moves memory to disk. Lower (10) keeps apps in RAM longer; typical default is 60.", 0, 100),
                                        ("vm.vfs_cache_pressure", "File cache pressure", "Lower keeps file listings cached longer, which speeds up old hard disks. Default is 100.", 10, 200)):
            cur = settings.vm_value(key)
            if cur is None:
                continue

            def apply(v, key=key):
                plan = a.with_memory("vm_" + key.split(".", 1)[1], [core.a_sysctl(key, int(v))])
                a.run_plan(plan, scope="tune", refresh=False, on_ok=lambda: a.log(f"{key} = {int(v)} (remembered)"))
            r = row(card.body, title, sub)
            Slider(r, lo, hi, min(cur, hi), apply, unit="").pack(side="right")

        scheds = settings.io_schedulers()
        card = Card(self.parent, "Disk scheduling & maintenance")
        for s in scheds:
            kind = "spinning disk" if s["rotational"] else "SSD / flash"
            r = row(card.body, f"{s['dev']}  ·  {kind}", "Spinning disks do well with mq-deadline or bfq; fast SSDs usually want none.")
            Segmented(r, [(o, o) for o in s["options"]], s["current"], lambda o, s=s: a.run_plan(a.with_memory("iosched_" + s["dev"], settings.scheduler_plan(s, o)), scope="tune",
                                                                                                  on_ok=lambda: a.log(f"{s['dev']} scheduler: {o} (remembered)"))).pack(side="right")
        if not scheds:
            note(card.body, "No tunable disks found.")
        if shutil.which("fstrim"):
            r = row(card.body, "Trim SSDs now", "Tells SSDs which blocks are free, keeping them fast. " + ("A weekly timer is already enabled." if settings.trim_timer_enabled() else "No weekly timer found."))
            Button(r, "Run trim", lambda: a.run_plan(settings.trim_plan(), on_ok=lambda: a.log("Trim finished")), "secondary").pack(side="right")

        card = Card(self.parent, "Disk space")
        for mount, total, used in sysmod.disk_usage():
            r = row(card.body, mount, f"{total:.0f} GB total")
            b = Bar(r, width=200)
            b.pack(side="right")
            b.set(used)
            tk.Label(r, text=f"{used:.0f}%", font=font(9, True), bg=C["card"], fg=C["text"]).pack(side="right", padx=(0, px(8)))


# ==========================================================================
class StartupPage(Page):
    title = "Startup & Services"
    subtitle = "What starts by itself when you log in"

    def build(self):
        a = self.app
        entries = settings.autostart_entries()
        card = Card(self.parent, f"Programs that start at login ({len(entries)})", "Switching one off only affects YOUR user and never touches system files.")
        for e in entries:
            r = row(card.body, e["name"], e["exec"] or e["file"])
            Toggle(r, e["enabled"], lambda e=e: (settings.autostart_set(e["file"], not e["enabled"]), a.log(f"{e['name']} {'disabled' if e['enabled'] else 'enabled'} at login"), a.refresh())).pack(side="right")
            Badge(r, "System" if e["source"] == "system" else "You", "neutral").pack(side="right", padx=(0, px(8)))
        if not entries:
            note(card.body, "Nothing starts automatically.")
        card = Card(self.parent, "Failed services")
        failed = settings.failed_services()
        if not settings.has_systemd():
            note(card.body, "This system does not use systemd, so service status is not shown here.")
        elif not failed:
            note(card.body, "No failed services.", "ok")
        for name in failed:
            r = row(card.body, name, "Failed to start. Inspect it with: systemctl status " + name.replace("user: ", "--user "))
            Badge(r, "Failed", "bad").pack(side="right")


# ==========================================================================
class AppearancePage(Page):
    title = "Appearance & Setup"
    subtitle = "Theme, sharpness and integrations"

    def build(self):
        a = self.app

        def pick_theme(v):
            a.prefs["theme"] = v
            settings.save_ui(a.prefs)
            a.rebuild()

        def pick_scale(v):
            a.prefs["scale"] = v
            settings.save_ui(a.prefs)
            a.rebuild()
        card = Card(self.parent, "Look")
        r = row(card.body, "Theme")
        Segmented(r, [("dark", "Dark"), ("light", "Light")], a.prefs.get("theme", "dark"), pick_theme).pack(side="right")
        r = row(card.body, "Interface size", f"Auto currently resolves to {ui.detect_scale():.2f}×. Pick a larger size if text looks small.")
        Segmented(r, [(0, "Auto"), (1.0, "100%"), (1.25, "125%"), (1.5, "150%"), (1.75, "175%"), (2.0, "200%")], a.prefs.get("scale", 0), pick_scale).pack(side="right")

        card = Card(self.parent, "Remembered settings & authorized devices",
                    "IRONCLAD re-applies your choices at every start-up and after sleep, and keeps a backup of your authorized devices, so nothing is forgotten.")
        r = row(card.body, "Remember my choices", "Performance mode, charge limit, hyper-threading, disk scheduler, memory tuning, Wi-Fi/cellular switches.")
        Toggle(r, a.prefs.get("remember", True), lambda: (a.prefs.__setitem__("remember", not a.prefs.get("remember", True)), settings.save_ui(a.prefs), a.refresh())).pack(side="right")
        svc = settings.restore_service_state()
        r = row(card.body, "Start-up restore", {"systemd": "Runs at every boot and after sleep (systemd service).", "cron": "Runs at every boot (cron @reboot fallback).",
                                               "none": "Not installed. Run 'sudo sh install.sh' again so remembered settings are re-applied at boot."}[svc])
        Badge(r, "Active" if svc != "none" else "Not installed", "ok" if svc != "none" else "warn").pack(side="right")
        reg = core.registry_active(core.registry_load())
        mirror = (core.MIRROR_DIR / "devices.json").exists()
        r = row(card.body, f"Authorized devices: {len(reg)}", "Stored in /var/lib/ironclad with a second copy in /etc/ironclad. If one copy is lost or damaged the other repairs it.")
        Badge(r, "Backed up" if mirror or not reg else "No backup yet", "ok" if mirror or not reg else "warn").pack(side="right")
        for key, item in sorted(core.load_settings().items()):
            r = row(card.body, key.replace("_", " "), f"Remembered on {__import__('time').strftime('%Y-%m-%d', __import__('time').localtime(item.get('time', 0)))}")
            Button(r, "Forget", lambda k=key: a.run_plan([core.a_forget(k)], scope="tune", on_ok=lambda: a.log(f"Forgot {k}")), "ghost").pack(side="right")

        card = Card(self.parent, "Text looks blurry?", "IRONCLAD is an X11 app. On a scaled Wayland desktop the compositor stretches it, which blurs it. "
                    "The fix is to let IRONCLAD scale itself. On Hyprland, add this and run 'hyprctl reload':")
        code_box(card.body, "# ~/.config/hypr/hyprland.conf\nxwayland {\n    force_zero_scaling = true\n}")
        note(card.body, "Then choose “Auto” or a size above (Auto follows your monitor scale). Other compositors: set the output to an integer "
                        "scale (1 or 2), or pick an interface size here. The app's window class is “Ironclad” for window rules.")

        card = Card(self.parent, "Integrations")
        alive, st = watcher_status()
        r = row(card.body, "Background protection", "Real-time file guard as a user service (systemd) or autostart entry.")
        if alive:
            Button(r, "Remove", lambda: self.run_async_setup(False, "protection"), "danger").pack(side="right")
            Badge(r, "Running", "ok").pack(side="right", padx=(0, px(8)))
        else:
            Button(r, "Switch on", lambda: self.run_async_setup(True, "protection"), "primary").pack(side="right")
        cfg = waybar.find_config()
        installed = bool(cfg) and "IRONCLAD-BEGIN" in open(cfg).read()
        r = row(card.body, "Waybar alert module", "A shield in your bar that turns red and blinks the moment a threat is found; click it to open Threat Guard."
                + ("" if cfg else "\nNo Waybar config found in ~/.config/waybar."))
        if installed:
            Button(r, "Remove", lambda: self.run_async_setup(False, "waybar"), "danger").pack(side="right")
            Badge(r, "Installed", "ok").pack(side="right", padx=(0, px(8)))
        elif cfg:
            Button(r, "Add to Waybar", lambda: self.run_async_setup(True, "waybar"), "primary").pack(side="right")

        card = Card(self.parent, "Command line")
        code_box(card.body, "ironclad --doctor        # checks this computer and tells you how to fix anything missing\n"
                            "ironclad --tab threat    # open straight on a page\n"
                            "ironclad --setup-user    # enable background protection + Waybar module")

    def run_async_setup(self, install, what):
        import ironclad_watch
        a = self.app

        def work():
            if what == "waybar":
                return {"msgs": (waybar.install() if install else waybar.uninstall())[1]}
            return {"msgs": ironclad_watch.setup_user(with_waybar=False) if install else ironclad_watch.remove_user()}
        a.log(f"{'Setting up' if install else 'Removing'} {what}...")
        a.run_async(work, lambda r: (a.message("Done", "\n".join(r.get("msgs", [r.get("error", "")])).strip() or "Done"), a.refresh()))


# ==========================================================================
class AboutPage(Page):
    title = "About this computer"
    subtitle = "What you are running"

    def build(self):
        a = self.app
        card = Card(self.parent, "This computer")
        for k, v in settings.system_info():
            r = row(card.body, k)
            tk.Label(r, text=v, font=font(10), bg=C["card"], fg=C["text"], wraplength=px(420), justify="right").pack(side="right")
        card = Card(self.parent, f"IRONCLAD {core.VERSION}")
        broker = core.PrivilegeBroker()
        r = row(card.body, "Installation", "Root-owned helper in /opt/ironclad (production)" if broker.installed() else "Development mode: run 'sudo sh install.sh' for the secure layout")
        Badge(r, "Secure" if broker.installed() else "Dev mode", "ok" if broker.installed() else "warn").pack(side="right")
        r = row(card.body, "Report", "Save a text report of protections and system information.")
        Button(r, "Export…", a.export_report, "secondary").pack(side="right")
        note(card.body, "Your data stays on this computer. IRONCLAD makes network requests only to refresh malware-hash feeds you configured.")
