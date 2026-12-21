#!/usr/bin/env python3
"""GTK pages for fan control and keyboard lighting (new in v12.19).

ironclad_gtk_pages builds the pages with make_cooling_page(Page) and make_keyboard_page(Page). This module never imports the pages module,
so there is no import cycle. Rules the page follows:
  * build() draws the frame at once; discovery runs in a worker (app.run_bg); a result for an older request,
    or for a released page, is dropped;
  * nothing changes the system by itself: every button builds a plan (ironclad_cooling -> ironclad_core) and
    runs it only when clicked; the window is never root (plans go through App.run_plan);
  * fan presets use the 'tune' scope: polkit's own prompt (org.ironclad.tune, remembered for a
    few minutes) authenticates, so a preset button does not ask for a fingerprint on every click. Without polkit
    the app's normal identity check runs first.
"""
from __future__ import annotations

import html
import logging
import math
from typing import Any, Optional

import ironclad_audio as audio
import ironclad_biomgr as bio
import ironclad_cooling as cooling
import ironclad_display as display
import ironclad_kbd as kbd
import ironclad_power as power
import ironclad_services as services

LOG = logging.getLogger("ironclad.ui.hw")
DLOG = logging.getLogger("ironclad.ui.gtk")        # the logger the app log view shows (same as "notice:" lines)


def _num(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    value = float(value)
    return value if math.isfinite(value) and value >= 0 else None


def _temps(sample):
    out = []
    s = sample if isinstance(sample, dict) else {}
    for t in s.get("temps") if isinstance(s.get("temps"), list) else []:
        if isinstance(t, (list, tuple)) and len(t) == 2 and isinstance(t[0], str):
            v = _num(t[1])
            if v is not None and v <= 200:
                out.append((v, t[0]))
    return sorted(out, reverse=True)


def live_text(sample) -> str:
    """Fan RPM and the hottest sensors from one telemetry sample. Bad entries are skipped, never shown as 0."""
    s = sample if isinstance(sample, dict) else {}
    lines = []
    for f in s.get("fans") if isinstance(s.get("fans"), list) else []:
        if isinstance(f, (list, tuple)) and len(f) == 2 and isinstance(f[0], str):
            rpm = _num(f[1])
            if rpm is not None:
                lines.append(f"{f[0][:36]:<36} {rpm:6.0f} RPM")
    if not lines:
        lines.append("No fan speed is exposed by this computer.")
    for v, name in _temps(s)[:6]:
        lines.append(f"{name[:36]:<36} {v:6.1f} °C")
    return "\n".join(lines)


def heat_warning(sample, manual: bool) -> str:
    """A sentence when software holds the fan AND a sensor is hot; '' otherwise. IRONCLAD only warns: it never
    changes a fan by itself."""
    if not manual:
        return ""
    hot = [(v, n) for v, n in _temps(sample) if v >= cooling.HOT_C]
    if not hot:
        return ""
    v, name = hot[0]
    return (f"{name[:30]} is at {v:.0f} °C while the fan is under manual control. "
            "Press Auto to hand the fan back to the firmware.")


class _HwMixin:
    """Helpers shared by the hardware pages (plain class: works with any Page base)."""
    LOGNAME = "hardware"

    # ---- small helpers -----------------------------------------------------------------
    def _row(self, spacing=8):
        Gtk = self.app.Gtk
        return Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=spacing)

    def _col(self, spacing=6):
        Gtk = self.app.Gtk
        return Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=spacing)

    def _btn(self, text, callback, css=None, tip=None):
        button = self.app.Gtk.Button(label=text)
        if css:
            button.add_css_class(css)
        if tip:
            button.set_tooltip_text(tip)
        button.connect("clicked", lambda *_: callback())
        return button

    def _bg(self, work, render):
        self._gen += 1
        gen = self._gen

        def done(result, error):
            if self._dead or self.widget is None or gen != self._gen:
                return                          # page released, or a newer scan exists
            try:
                render(result, error)
            except Exception:
                LOG.exception("%s page could not render a scan", self.id)
        self.app.run_bg(work, done)

    def _tune(self, plan, reason, then):
        self._priv(plan, "tune", reason, then)

    def _priv(self, plan, scope, reason, then, confirm=None):
        """Run a plan as root through ironclad_core. With pkexec/root, polkit's own prompt is the authentication
        (tune: remembered for a few minutes; apply: every time); without polkit the app's identity check runs first.
        `then(result)` gets the helper's result dict and is called only on success."""
        import ironclad_core as core
        app = self.app
        if confirm:
            app.confirm(confirm[0], confirm[1], confirm[2], lambda: self._priv(plan, scope, reason, then),
                        destructive=bool(confirm[3]) if len(confirm) > 3 else False)
            return
        if getattr(app, "_plan_busy", False):
            app.toast("Another change is still running.")
            return

        def run():
            app._plan_busy = True

            def work():
                return core.PrivilegeBroker().apply(plan, scope)

            def done(result, error):
                app._plan_busy = False
                res = result if isinstance(result, dict) else {}
                ok = not error and bool(res.get("ok"))
                if ok:
                    warn = (res.get("warnings") or [""])[0]
                    app.toast("Done." + (f" Note: {warn}" if warn else ""))
                    if then and not self._dead:
                        then(res)
                else:
                    app.toast(f"Change failed: {error or res.get('error') or 'unknown error'}")
            app.run_bg(work, done)

        def decide():
            try:
                return core.PrivilegeBroker().method()
            except Exception:
                return None

        def chosen(method, error=None):
            if method in ("pkexec", "root"):
                run()
            else:
                app.require_auth(reason, run)
        app.run_bg(decide, lambda r, e: chosen(r, e))


def make_cooling_page(Page):
    """Build CoolingPage on top of the pages module's Page base class."""

    class CoolingPage(_HwMixin, Page):
        id, title, group = "cooling", "Cooling & Fans", "SYSTEM"
        icon = "weather-windy-symbolic"
        subtitle = ("Live fan speeds and the fan controls this computer really allows. A fan is never set below 40 % "
                    "(ThinkPad level 2) and Auto is always one click away.")

        # ---- build -----------------------------------------------------------------------------
        def build(self):
            app = self.app
            self._dead = False
            self._gen = 0
            self._manual = False
            self._sample = None
            root = self.page_box()
            self.header(root)
            bar = self._row()
            bar.append(self._btn("Scan again", self._scan))
            self.status = app.label("", "ic-muted")
            bar.append(self.status)
            root.append(bar)
            live = self.card("Fans and temperatures (live)")
            self.live = app.label("Waiting for telemetry…", "ic-mono", wrap=True, selectable=True)
            live.append(self.live)
            self.hot = app.label("", "ic-warn", wrap=True)
            self.hot.set_visible(False)
            live.append(self.hot)
            root.append(live)
            self.ctl_card = self.card("Fan control")
            self.ctl_body = self._col(8)
            self.ctl_body.append(app.skeleton(3))
            self.ctl_card.append(self.ctl_body)
            root.append(self.ctl_card)
            self.blk_body = self._col(8)
            root.append(self.blk_body)
            root.append(app.label("Fan and profile changes ask polkit to confirm (remembered for a few minutes). Manual "
                                  "speeds are not saved: after a reboot the fan is back under automatic control.",
                                  "ic-caption", wrap=True))
            self.widget = root
            self._scan()
            return root

        def update(self, sample):
            if self.widget is None:
                return
            self._sample = sample
            self.app.set_text(self.live, live_text(sample))
            warning = heat_warning(sample, self._manual)
            self.app.set_text(self.hot, warning)
            self.hot.set_visible(bool(warning))

        # ---- discovery ------------------------------------------------------------------------
        def _scan(self):
            self.app.set_text(self.status, "Scanning…")
            self._bg(cooling.discover, self._render)

        def _render(self, data, error):
            app = self.app
            if error or not isinstance(data, dict):
                app.set_text(self.status, f"Fan scan failed: {error}")
                return
            self.clear(self.ctl_body)
            self.clear(self.blk_body)
            controllers = data.get("controllers") or []
            self._manual = any(cooling.is_manual(c) for c in controllers)
            if not controllers:
                self.ctl_body.append(app.label(
                    "No fan or thermal control is exposed by this computer, so IRONCLAD offers no switch. "
                    "The reason is listed below.", "ic-muted", wrap=True))
            self._fans = data.get("fans") or []
            pwms = [c["entry"] for c in controllers if c["kind"] == "pwm"]
            if len(pwms) >= 2:
                self.ctl_body.append(self._all_row(pwms))
            for c in controllers:
                self.ctl_body.append(self._controller_row(c))
            for f in self._fans:
                if not f.get("control"):
                    self.ctl_body.append(app.label(
                        f"{f['label']} ({f['chip']}): {f['rpm']} RPM, read-only. The kernel exposes no control for this fan.",
                        "ic-muted", wrap=True))
            for b in data.get("blockers") or []:
                self.blk_body.append(self._blocker_card(b))
            app.set_text(self.status, f"{len(data.get('fans') or [])} fan speed(s) readable · "
                                      f"{len(controllers)} control(s) available")
            if self._sample is not None:
                self.update(self._sample)

        # ---- controls --------------------------------------------------------------------------
        @staticmethod
        def _state_chip(c):
            kind = c["kind"]
            if kind == "pwm":
                e = c["entry"]
                if e.get("enable") == "1":
                    return (f"MANUAL {e['percent']}%" if e.get("percent") is not None else "MANUAL"), "warn"
                return "AUTO", "good"
            if kind == "thinkpad":
                level = str(c.get("level") or "unknown")
                if level.lower() == "auto":
                    return "AUTO", "good"
                return f"LEVEL {level.upper()}"[:20], "warn"
            return str(c.get("current") or "unknown").upper()[:20], "info"

        def _slider(self, lo, hi, value, commit, fmt):
            """A slider that applies only after the thumb rests for 0.7 s, so dragging never spams the helper."""
            app = self.app
            Gtk = app.Gtk
            sc = Gtk.Scale.new_with_range(Gtk.Orientation.HORIZONTAL, lo, hi, 1)
            sc.set_hexpand(True)
            sc.set_digits(0)
            sc.set_draw_value(True)
            try:
                sc.set_format_value_func(lambda _s, v: fmt(int(round(v))))
            except Exception:
                pass
            if value is not None:
                sc.set_value(max(lo, min(hi, value)))
            st = {"t": None}

            def changed(w):
                if st["t"]:
                    try:
                        app.GLib.source_remove(st["t"])
                    except Exception:
                        pass
                v = int(round(w.get_value()))

                def fire():
                    st["t"] = None
                    commit(v)
                    return False
                st["t"] = app.GLib.timeout_add(700, fire)
            sc.connect("value-changed", changed)
            return sc

        def _all_row(self, entries):
            app = self.app
            box = self._col(6)
            box.add_css_class("ic-event")
            box.add_css_class("ic-sev-info")
            box.append(app.label(f"All {len(entries)} controllable fans together", "ic-section"))
            box.append(self._slider(cooling.MIN_PERCENT, 100, None, lambda v: self._apply(
                lambda: cooling.all_pwm_plan(entries, v), f"{v}% (all fans)"), lambda v: f"{v} %"))
            buttons = self._row()
            if any(e.get("enable_path") for e in entries):
                buttons.append(self._btn("Auto (all)", lambda: self._apply(lambda: cooling.all_auto_plan(entries), "Auto")))
            for _key, label, pct in cooling.PWM_PRESETS:
                buttons.append(self._btn(f"{label} {pct}%", lambda p=pct: self._apply(
                    lambda: cooling.all_pwm_plan(entries, p), f"{p}% (all fans)")))
            box.append(buttons)
            return box

        def _controller_row(self, c):
            app = self.app
            box = self._col(6)
            box.add_css_class("ic-event")
            box.add_css_class("ic-sev-info")
            head = self._row(10)
            title = app.label(c["label"], "ic-section", wrap=True)
            title.set_hexpand(True)
            head.append(title)
            text, kind = self._state_chip(c)
            head.append(self.chip(text, kind))
            box.append(head)
            buttons = self._row()
            if c["kind"] == "pwm":
                entry = c["entry"]
                fan = entry.get("fan")
                box.append(app.label("Currently " + (f"{fan['rpm']} RPM, " if fan else "") +
                                     (f"duty {entry['percent']}%" if entry.get("percent") is not None else "duty unknown"),
                                     "ic-caption"))
                if entry.get("shared"):
                    box.append(app.label("This chip has several fans but one speed switch: it moves all of them together.",
                                         "ic-caption", wrap=True))
                box.append(self._slider(cooling.MIN_PERCENT, 100, entry.get("percent"), lambda v, e=entry: self._apply(
                    lambda: cooling.pwm_plan(e, v), f"{v}%"), lambda v: f"{v} %"))
                if entry.get("enable_path"):
                    buttons.append(self._btn("Auto", lambda e=entry: self._apply(lambda: cooling.pwm_auto_plan(e), "Auto"),
                                             tip="Hand the fan back to the driver/firmware."))
                else:
                    box.append(app.label("This driver has no Auto switch for this fan; the firmware takes over again after a reboot.",
                                         "ic-caption", wrap=True))
                for _key, label, pct in cooling.PWM_PRESETS:
                    buttons.append(self._btn(f"{label} {pct}%", lambda e=entry, p=pct: self._apply(
                        lambda: cooling.pwm_plan(e, p), f"{p}%")))
                buttons.append(self._btn("Custom…", lambda e=entry: self._custom(e)))
            elif c["kind"] == "thinkpad":
                box.append(app.label("Levels 2 to 7; Auto lets the embedded controller decide. Level 2 is the quietest "
                                     "IRONCLAD will set.", "ic-caption", wrap=True))
                lvl = str(c.get("level") or "")
                n_tp = len([f for f in getattr(self, "_fans", []) if f.get("control") == "thinkpad"])
                if n_tp > 1:
                    box.append(app.label(f"ThinkPad firmware has one level for all {n_tp} fans; it cannot set them separately.",
                                         "ic-caption", wrap=True))
                box.append(self._slider(2, 7, int(lvl) if lvl.isdigit() else None, lambda v: self._apply(
                    lambda: cooling.thinkpad_plan(str(v)), f"level {v}"), lambda v: f"level {v}"))
                for key, label, _cmd in cooling.THINKPAD_PRESETS:
                    buttons.append(self._btn(label, lambda k=key, l=label: self._apply(
                        lambda: cooling.thinkpad_plan(k), "Auto" if k == "auto" else f"level {k}"),
                        css="ic-primary" if str(c.get("level")) == key else None))
            else:
                box.append(app.label("A firmware profile changes how aggressively the machine cools and boosts. "
                                     "It is not a fan speed.", "ic-caption", wrap=True))
                for choice in c["choices"]:
                    buttons.append(self._btn(choice.replace("-", " ").replace("_", " ").capitalize(),
                                             lambda ch=choice, all_=c["choices"]: self._apply(
                                                 lambda: cooling.profile_plan(ch, all_), ch),
                                             css="ic-primary" if choice == c.get("current") else None))
            box.append(buttons)
            return box

        def _apply(self, build, label):
            try:
                plan = build()
            except Exception as exc:
                LOG.exception("fan plan could not be built")
                self.app.toast(f"Cannot build that change: {exc}")
                return
            self._tune(plan, f"set the fan to {label}", lambda *_: self._after())

        def _after(self):
            if not self._dead and self.widget is not None:
                self._scan()

        def _custom(self, entry):
            def submit(text):
                pct = cooling.custom_percent(text)
                if pct is None:
                    self.app.toast(f"Enter a whole number from {cooling.MIN_PERCENT} to 100.")
                    return
                self._apply(lambda: cooling.pwm_plan(entry, pct), f"{pct}%")
            self.app.dialog("Custom fan speed", f"Enter a percentage from {cooling.MIN_PERCENT} to 100. "
                            "Anything lower is refused to protect the hardware.",
                            [("Cancel", None, None), ("Set", "ic-primary", submit)], entry="text", initial="60")

        # ---- missing controls --------------------------------------------------------------------
        def _blocker_card(self, b):
            app = self.app
            box = self._col(6)
            box.add_css_class("ic-event")
            box.add_css_class("ic-sev-warning")
            box.append(app.label(b["title"], "ic-section", wrap=True))
            box.append(app.label(b["detail"], "ic-muted", wrap=True))
            if b.get("fix") == "thinkpad":
                row = self._row()
                if b.get("conf_present"):
                    row.append(self._btn("Reload the driver now", lambda: self._enable_thinkpad(True)))
                    row.append(self._btn("Remove the setting", self._disable_thinkpad, css="ic-danger"))
                else:
                    row.append(self._btn("Enable fan control…", lambda: self._enable_thinkpad(True), css="ic-primary"))
                box.append(row)
            elif b.get("fix") == "dell":
                row = self._row()
                row.append(self._btn("Reload the driver now" if b.get("conf_present") else "Unlock Dell fan control…",
                                     self._enable_dell, css=None if b.get("conf_present") else "ic-primary"))
                if b.get("conf_present"):
                    row.append(self._btn("Remove the setting", self._disable_dell, css="ic-danger"))
                box.append(row)
            return box

        def _enable_thinkpad(self, reload_now):
            body = ("This writes 'options thinkpad_acpi fan_control=1' to /etc/modprobe.d so software may set the fan "
                    "speed. IRONCLAD never goes below level 2 and Auto stays available. "
                    + ("The driver is reloaded now: hotkeys and the keyboard backlight may pause for a moment."
                       if reload_now else "It takes effect at the next boot."))
            self.app.run_plan(cooling.enable_thinkpad_plan(reload_now), then=lambda _r=None: self._after(), scope="apply",
                              confirm=("Enable ThinkPad fan control", body, "Enable", False),
                              reason="enable ThinkPad fan control")

        def _enable_dell(self):
            self.app.run_plan(cooling.enable_dell_plan(True), then=lambda _r=None: self._after(), scope="apply",
                              confirm=("Unlock Dell fan control",
                                       "This writes 'options dell-smm-hwmon restricted=0' to /etc/modprobe.d and reloads the "
                                       "dell_smm_hwmon driver. IRONCLAD never sets a fan below 40 % and Auto stays available.",
                                       "Unlock", False),
                              reason="unlock Dell fan control")

        def _disable_dell(self):
            self.app.run_plan(cooling.disable_dell_plan(), then=lambda _r=None: self._after(), scope="apply",
                              confirm=("Remove the Dell fan setting", "The option file is removed; the driver is read-only "
                                       "again after the next boot.", "Remove", True),
                              reason="remove the Dell fan-control setting")

        def _disable_thinkpad(self):
            self.app.run_plan(cooling.disable_thinkpad_plan(), then=lambda _r=None: self._after(), scope="apply",
                              confirm=("Remove the fan-control setting",
                                       "The option file is removed. The driver goes back to firmware control after the "
                                       "next boot.", "Remove", True),
                              reason="remove the ThinkPad fan-control setting")

        def destroy(self):
            self._dead = True
            self.widget = None

    return CoolingPage


def make_keyboard_page(Page):
    """Keyboard & Input: backlight and colour of every keyboard the system can drive.

    Built-in backlights: kernel LEDs, changed as root through a tune-scope plan (ironclad_core re-checks every value).
    External keyboards: OpenRGB, run as YOU (no root). Per-key colours are painted in an on-screen key grid and sent
    in one command. Nothing is applied until a button is pressed.
    """

    class KeyboardPage(_HwMixin, Page):
        id, title, group = "keyboard", "Keyboard & Input", "SYSTEM"
        icon = "input-keyboard-symbolic"
        subtitle = ("Backlight brightness and colour for every keyboard: the laptop's own backlight, and per-key RGB on "
                    "external keyboards through OpenRGB.")

        # ---- build ---------------------------------------------------------------------------
        def build(self):
            app = self.app
            self._dead = False
            self._gen = 0
            self._data = None
            self._rgb_busy = False
            self._keys = {}                       # OpenRGB device index -> {"colors": [...], "sel": set(), "btns": []}
            root = self.page_box()
            self.header(root)
            bar = self._row()
            bar.append(self._btn("Scan again", self._scan))
            self.status = app.label("", "ic-muted")
            bar.append(self.status)
            root.append(bar)
            self.ov_card = self.card("Detected keyboards")
            self.ov_body = self._col(4)
            self.ov_card.append(self.ov_body)
            root.append(self.ov_card)
            self.led_card = self.card("Built-in backlight")
            self.led_body = self._col(10)
            self.led_body.append(app.skeleton(2))
            self.led_card.append(self.led_body)
            keep = self._row()
            self.keep = app.Gtk.CheckButton(label="Keep the backlight setting after a reboot")
            keep.append(self.keep)
            self.led_card.append(keep)
            root.append(self.led_card)
            self.rgb_card = self.card("External keyboards (OpenRGB)")
            self.rgb_body = self._col(10)
            self.rgb_card.append(self.rgb_body)
            root.append(self.rgb_card)
            root.append(app.label(
                "Backlight changes ask polkit to confirm (remembered for a few minutes). OpenRGB changes run as your "
                "own account and need OpenRGB's udev rules. Colours are sent only when you press a button.",
                "ic-caption", wrap=True))
            self.widget = root
            self._scan()
            return root

        # ---- data ------------------------------------------------------------------------------
        @staticmethod
        def _probe():
            out = {"leds": kbd.discover_leds(), "rgb": kbd.list_openrgb(), "inputs": None, "remembered": {}}
            try:
                import ironclad_peripherals
                out["inputs"] = (ironclad_peripherals.audio_and_inputs() or {}).get("inputs")
            except Exception:
                LOG.warning("input device list unavailable", exc_info=True)
            try:
                out["remembered"] = {d["id"]: kbd.is_remembered(d) for d in out["leds"]["devices"]}
            except Exception:
                LOG.warning("remembered settings unavailable", exc_info=True)
            return out

        def _scan(self):
            self.app.set_text(self.status, "Scanning…")
            self._bg(self._probe, self._render)

        def _render(self, data, error):
            app = self.app
            if error or not isinstance(data, dict):
                app.set_text(self.status, f"Keyboard scan failed: {error}")
                return
            self._data = data
            self.clear(self.ov_body)
            rows = kbd.keyboards_overview(data.get("inputs"), data.get("leds"), data.get("rgb"))
            if not rows:
                self.ov_body.append(app.label("No keyboard was reported by the kernel's input list.", "ic-muted", wrap=True))
            for name, how in rows:
                self.ov_body.append(app.label(f"{name}: {how}", "", wrap=True))
            self._render_leds(data)
            self._render_rgb(data)
            leds, rgb = (data.get("leds") or {}), (data.get("rgb") or {})
            app.set_text(self.status, f"{len(leds.get('devices') or [])} backlight(s) · "
                                      f"{len(rgb.get('keyboards') or [])} OpenRGB keyboard(s)")

        # ---- built-in backlight --------------------------------------------------------------
        def _render_leds(self, data):
            app = self.app
            self.clear(self.led_body)
            leds = data.get("leds") or {}
            devs = leds.get("devices") or []
            if not devs:
                self.led_body.append(app.label(leds.get("reason") or "No keyboard backlight was found.", "ic-muted", wrap=True))
            for dev in devs:
                self.led_body.append(self._led_row(dev, (data.get("remembered") or {}).get(dev["id"], False)))

        def _led_row(self, dev, remembered):
            app = self.app
            box = self._col(6)
            box.add_css_class("ic-event")
            box.add_css_class("ic-sev-info")
            head = self._row(10)
            title = app.label(dev["label"], "ic-section", wrap=True)
            title.set_hexpand(True)
            head.append(title)
            head.append(self.chip(kbd.current_label(dev).upper()[:20], "info"))
            if remembered:
                head.append(self.chip("SAVED FOR BOOT", "good"))
            box.append(head)
            row = self._row()
            for label, level in kbd.levels(dev):
                row.append(self._btn(label, lambda d=dev, l=level: self._set_led(d, level=l)))
            box.append(row)
            if dev.get("rgb"):
                cur = kbd.channel_rgb(dev)
                if cur:
                    box.append(app.label("Colour now: #" + kbd.hex_of(cur), "ic-caption"))
                crow = self._row(4)
                for name, rgb in kbd.PRESET_COLORS:
                    crow.append(self._swatch(name, rgb, lambda d=dev, c=rgb: self._set_led(d, rgb=c)))
                crow.append(self._btn("Custom…", lambda d=dev: self._custom_led(d)))
                box.append(crow)
            else:
                box.append(app.label("This backlight is a single colour: brightness only.", "ic-caption"))
            if remembered:
                box.append(self._btn("Forget the saved setting", lambda d=dev: self._forget_led(d)))
            return box

        def _swatch(self, name, rgb, callback):
            Gtk = self.app.Gtk
            button = Gtk.Button()
            label = Gtk.Label()
            label.set_markup('<span background="#%s" foreground="%s"> %s </span>'
                             % (kbd.hex_of(rgb), kbd.readable_fg(rgb), html.escape(name)))
            button.set_child(label)
            button.set_tooltip_text(f"{name} #{kbd.hex_of(rgb)}")
            button.connect("clicked", lambda *_: callback())
            return button

        def _set_led(self, dev, level=None, rgb=None):
            try:
                plan = kbd.apply_plan(dev, level=level, rgb=rgb, remember=bool(self.keep.get_active()))
            except Exception as exc:
                self.app.toast(f"Cannot build that change: {exc}")
                return
            if plan:
                self._tune(plan, f"change the {dev['label']}", lambda *_: self._rescan())

        def _forget_led(self, dev):
            self._tune(kbd.forget_plan(dev), "forget the saved backlight setting", lambda *_: self._rescan())

        def _rescan(self):
            if not self._dead and self.widget is not None:
                self._scan()

        def _custom_led(self, dev):
            def submit(text):
                rgb = kbd.parse_hex(text)
                if rgb is None:
                    self.app.toast("Enter a colour like #FF8800.")
                    return
                self._set_led(dev, rgb=rgb)
            self.app.dialog("Custom colour", "Enter a hex colour, for example #FF8800.",
                            [("Cancel", None, None), ("Set", "ic-primary", submit)], entry="text", initial="#FFFFFF")

        # ---- OpenRGB keyboards --------------------------------------------------------------------
        def _render_rgb(self, data):
            app = self.app
            self.clear(self.rgb_body)
            rgb = data.get("rgb") or {}
            if not rgb.get("installed") or not rgb.get("keyboards"):
                self.rgb_body.append(app.label(rgb.get("detail") or "No RGB keyboard found.", "ic-muted", wrap=True))
                for line in rgb.get("setup") or []:
                    self.rgb_body.append(app.label(line, "ic-mono", wrap=True, selectable=True))
            if rgb.get("hidden"):
                self.rgb_body.append(app.label(f"{rgb['hidden']} other RGB device(s) (mouse, RAM, ...) are not shown here.",
                                               "ic-caption", wrap=True))
            for dev in rgb.get("keyboards") or []:
                self.rgb_body.append(self._rgb_row(rgb["binary"], dev))

        def _rgb_row(self, binary, dev):
            app = self.app
            box = self._col(6)
            box.add_css_class("ic-event")
            box.add_css_class("ic-sev-info")
            box.append(app.label(f"{dev['name']} · {dev['led_count']} LEDs"
                                 + (f" · {dev['location']}" if dev.get("location") else ""), "ic-section", wrap=True))
            if dev.get("modes"):
                row = self._row(4)
                for mode in dev["modes"][:14]:
                    row.append(self._btn(mode, lambda d=dev, m=mode: self._rgb_run(
                        kbd.argv_mode(binary, d, m), f"mode {m}")))
                box.append(row)
            crow = self._row(4)
            for name, rgb in kbd.PRESET_COLORS:
                crow.append(self._swatch(name, rgb, lambda d=dev, c=rgb: self._rgb_run(
                    kbd.argv_whole(binary, d, c), f"{name}")))
            crow.append(self._btn("Custom…", lambda d=dev: self._custom_rgb(binary, d)))
            box.append(crow)
            brow = self._row(4)
            brow.append(self.app.label("Brightness", "ic-muted"))
            for pct in (25, 50, 75, 100):
                brow.append(self._btn(f"{pct}%", lambda d=dev, p=pct: self._rgb_run(
                    kbd.argv_brightness(binary, d, p), f"brightness {p}%")))
            box.append(brow)
            if kbd.supports_per_key(dev):
                box.append(self._key_editor(binary, dev))
            else:
                box.append(app.label("This keyboard has no Direct/Custom mode in OpenRGB, so single keys cannot be painted.",
                                     "ic-caption", wrap=True))
            return box

        def _rgb_run(self, argv, what):
            if self._rgb_busy:
                self.app.toast("OpenRGB is still working on the last change.")
                return
            self._rgb_busy = True

            def done(result, error):
                self._rgb_busy = False
                ok, text = (result if isinstance(result, tuple) and len(result) == 2 else (False, str(error)))
                self.app.toast(f"{what}: done." if ok else f"{what} failed: {text}")
            self.app.run_bg(lambda: kbd.run_openrgb(argv), done)

        def _custom_rgb(self, binary, dev):
            def submit(text):
                rgb = kbd.parse_hex(text)
                if rgb is None:
                    self.app.toast("Enter a colour like #FF8800.")
                    return
                self._rgb_run(kbd.argv_whole(binary, dev, rgb), f"#{kbd.hex_of(rgb)}")
            self.app.dialog("Custom colour", "Enter a hex colour, for example #FF8800.",
                            [("Cancel", None, None), ("Set", "ic-primary", submit)], entry="text", initial="#FFFFFF")

        # ---- per-key editor -------------------------------------------------------------------------
        def _key_editor(self, binary, dev):
            Gtk = self.app.Gtk
            state = self._keys.setdefault(dev["index"], {})
            state["colors"] = list(state.get("colors") or [(255, 255, 255)] * dev["led_count"])[:dev["led_count"]]
            state["colors"] += [(255, 255, 255)] * (dev["led_count"] - len(state["colors"]))
            state["sel"] = set()
            state["btns"] = []
            expander = Gtk.Expander(label="Per-key colours")
            body = self._col(6)
            body.append(self.app.label("Click keys to select them (none selected = all keys), pick a colour to paint them, "
                                       "then press 'Send to keyboard'.", "ic-caption", wrap=True))
            flow = Gtk.FlowBox(selection_mode=Gtk.SelectionMode.NONE, homogeneous=False, min_children_per_line=4,
                               max_children_per_line=20, column_spacing=3, row_spacing=3)
            for i, name in enumerate(dev["leds"]):
                btn = Gtk.Button()
                btn.connect("clicked", lambda *_a, d=dev, n=i: self._toggle_key(d, n))
                state["btns"].append(btn)
                self._paint_key(state, i, dev["leds"][i])
                flow.append(btn)
            body.append(flow)
            paint = self._row(4)
            for name, rgb in kbd.PRESET_COLORS:
                paint.append(self._swatch(name, rgb, lambda d=dev, c=rgb: self._paint_selected(d, c)))
            paint.append(self._btn("Custom…", lambda d=dev: self._custom_key(d)))
            body.append(paint)
            acts = self._row()
            acts.append(self._btn("Select all", lambda d=dev: self._select(d, True)))
            acts.append(self._btn("Select none", lambda d=dev: self._select(d, False)))
            acts.append(self._btn("Send to keyboard", lambda d=dev: self._send_keys(binary, d), css="ic-primary"))
            body.append(acts)
            expander.set_child(body)
            return expander

        def _paint_key(self, state, i, name):
            btn = state["btns"][i]
            rgb = state["colors"][i]
            label = self.app.Gtk.Label()
            label.set_markup('<span background="#%s" foreground="%s"> %s </span>'
                             % (kbd.hex_of(rgb), kbd.readable_fg(rgb), html.escape(kbd.key_label(name))))
            btn.set_child(label)
            (btn.add_css_class if i in state["sel"] else btn.remove_css_class)("suggested-action")

        def _toggle_key(self, dev, i):
            state = self._keys.get(dev["index"])
            if not state:
                return
            (state["sel"].discard if i in state["sel"] else state["sel"].add)(i)
            self._paint_key(state, i, dev["leds"][i])

        def _select(self, dev, everything):
            state = self._keys.get(dev["index"])
            if not state:
                return
            state["sel"] = set(range(dev["led_count"])) if everything else set()
            for i, name in enumerate(dev["leds"]):
                self._paint_key(state, i, name)

        def _paint_selected(self, dev, rgb):
            state = self._keys.get(dev["index"])
            if not state:
                return
            targets = state["sel"] or set(range(dev["led_count"]))
            for i in targets:
                state["colors"][i] = rgb
                self._paint_key(state, i, dev["leds"][i])

        def _custom_key(self, dev):
            def submit(text):
                rgb = kbd.parse_hex(text)
                if rgb is None:
                    self.app.toast("Enter a colour like #FF8800.")
                    return
                self._paint_selected(dev, rgb)
            self.app.dialog("Custom colour", "Enter a hex colour, for example #FF8800.",
                            [("Cancel", None, None), ("Paint", "ic-primary", submit)], entry="text", initial="#FFFFFF")

        def _send_keys(self, binary, dev):
            state = self._keys.get(dev["index"])
            if not state:
                return
            try:
                argv = kbd.argv_keys(binary, dev, state["colors"])
            except ValueError as exc:
                self.app.toast(str(exc))
                return
            self._rgb_run(argv, "Per-key colours")

        def update(self, sample):
            return None

        def destroy(self):
            self._dead = True
            self._keys = {}
            self.widget = None

    return KeyboardPage


def make_biometrics_page(Page):
    """Biometrics: fingerprint (fprintd, as you) and face (Howdy, as root through a validated plan), each usable for sudo
    and for the login / lock screen. Nothing changes until a button is pressed; the password always keeps working."""

    class BiometricsPage(_HwMixin, Page):
        id, title, group = "biometrics", "Biometrics", "SECURITY"
        icon = "auth-fingerprint-symbolic"
        subtitle = ("Fingerprint and face unlock for sudo and login. Works with any fingerprint reader fprintd supports and "
                    "any camera Howdy supports; your password always stays as the fallback.")

        # ---- build ---------------------------------------------------------------------------
        def build(self):
            app = self.app
            self._dead = False
            self._gen = 0
            self._fp = None
            self._face = None
            self._models = None                       # list of {"id","date","label"} once 'Show enrolled faces' ran
            self._busy = False
            root = self.page_box()
            self.header(root)
            bar = self._row()
            bar.append(self._btn("Scan again", self._scan))
            self.status = app.label("", "ic-muted")
            bar.append(self.status)
            root.append(bar)
            self.fp_card = self.card("Fingerprint")
            self.fp_body = self._col(8)
            self.fp_body.append(app.skeleton(3))
            self.fp_card.append(self.fp_body)
            root.append(self.fp_card)
            self.face_card = self.card("Face unlock")
            self.face_body = self._col(8)
            self.face_card.append(self.face_body)
            root.append(self.face_card)
            root.append(app.label(
                "How it works: 'sudo' and 'login' lines are added to your PAM configuration as 'sufficient', so a failed scan "
                "falls back to your password. Where your distribution has its own tool (pam-auth-update, authselect) that tool "
                "is used. The first original of every file IRONCLAD edits is kept in /var/lib/ironclad/pam-backup. "
                "Changes ask for administrator authentication every time.", "ic-caption", wrap=True))
            self.widget = root
            self._scan()
            return root

        def update(self, sample):
            return None

        # ---- data ------------------------------------------------------------------------------
        @staticmethod
        def _probe():
            return {"fp": bio.fingerprint_status(), "face": bio.face_status()}

        def _scan(self):
            self.app.set_text(self.status, "Scanning…")
            self._bg(self._probe, self._render)

        def _render(self, data, error):
            app = self.app
            if error or not isinstance(data, dict):
                app.set_text(self.status, f"Scan failed: {error}")
                return
            self._fp, self._face = data["fp"], data["face"]
            self._render_fp()
            self._render_face()
            app.set_text(self.status, "Scan complete")

        # ---- shared widgets -------------------------------------------------------------------
        def _auth_row(self, module, state, label):
            """'Use for sudo / login' rows: a chip with the real state and one button."""
            app = self.app
            box = self._col(4)
            for target, what in (("sudo", "sudo"), ("login", "login and lock screen")):
                on = bool(state.get(target))
                row = self._row(10)
                text = app.label(f"Use {label} for {what}", "")
                text.set_hexpand(True)
                row.append(text)
                row.append(self.chip("ON" if on else "OFF", "good" if on else "none"))
                row.append(self._btn("Turn off" if on else "Turn on",
                                     lambda t=target, e=not on: self._set_auth(module, t, e), css=None if on else "ic-primary"))
                box.append(row)
                if target == "sudo" and on and not state.get("sudo_ours"):
                    box.append(app.label("sudo uses it through the system-wide setting; turn off 'login' to remove that.",
                                         "ic-caption", wrap=True))
            if state.get("login_services"):
                box.append(app.label("Active in: " + ", ".join(state["login_services"][:8]), "ic-caption", wrap=True))
            return box

        def _set_auth(self, module, target, enable):
            if enable:
                if module == "fprintd" and not (self._fp or {}).get("fingers"):
                    self.app.toast("Enrol a fingerprint first, then turn this on.")
                    return
                if module == "howdy" and not self._models:
                    self.app.toast("Add your face first and press 'Show enrolled faces', then turn this on.")
                    return
            data = self._fp if module == "fprintd" else self._face
            status = {module: (data or {}).get("pam") or {}}
            try:
                plan = bio.plan_pam(module, target, enable, status, (data or {}).get("tool"))
            except ValueError as exc:
                self.app.toast(str(exc))
                return
            if not plan:
                self.app.toast("Already active through the system-wide setting.")
                return
            how = (data or {}).get("tool") or "a line in the PAM service files"
            what = "sudo" if target == "sudo" else "the login screen and lock screen"
            self._priv(plan, "apply", f"{'enable' if enable else 'disable'} {module} for {target}", lambda *_: self._rescan(),
                       confirm=(f"{'Turn on' if enable else 'Turn off'} {'fingerprint' if module == 'fprintd' else 'face'} for {target}",
                                f"This {'adds' if enable else 'removes'} it for {what} using {how}. Your password keeps working. "
                                "Keep a root terminal open the first time you turn this on.",
                                "Turn on" if enable else "Turn off", not enable))

        def _rescan(self):
            if not self._dead and self.widget is not None:
                self._scan()

        # ---- fingerprint -----------------------------------------------------------------------
        def _render_fp(self):
            app, fp = self.app, self._fp
            self.clear(self.fp_body)
            head = self._row(10)
            head.append(self.chip({"PRESENT": "READER FOUND", "ABSENT": "NO READER"}.get(fp["reader"], "READER UNKNOWN"),
                                  {"PRESENT": "good", "ABSENT": "none"}.get(fp["reader"], "warn")))
            if fp["reader_detail"]:
                note = app.label(fp["reader_detail"], "ic-caption", wrap=True)
                note.set_hexpand(True)
                head.append(note)
            self.fp_body.append(head)
            if not fp["available"]:
                self.fp_body.append(app.label("fprintd is not installed, so fingerprints cannot be managed. Install it:", "ic-muted", wrap=True))
                for line in fp["setup"]:
                    self.fp_body.append(app.label(line, "ic-mono", wrap=True, selectable=True))
                return
            if fp["list_error"]:
                self.fp_body.append(app.label(f"Could not list fingerprints: {fp['list_error']}", "ic-warn", wrap=True))
            self.fp_body.append(app.label("Enrolled fingers" if fp["fingers"] else "No fingerprint is enrolled for "
                                          + fp["user"] + ".", "ic-section"))
            for finger in fp["fingers"]:
                row = self._row(8)
                name = app.label(finger.replace("-", " "), "")
                name.set_hexpand(True)
                row.append(name)
                row.append(self._btn("Delete", lambda f=finger: self._fp_delete(f), css="ic-danger"))
                self.fp_body.append(row)
            add = self._row(8)
            self.finger_pick = app.Gtk.DropDown.new_from_strings([f.replace("-", " ") for f in bio.FINGERS])
            add.append(self.finger_pick)
            add.append(self._btn("Enrol", self._fp_enroll, css="ic-primary",
                                 tip="You will be asked to touch the reader several times."))
            if fp["fingers"]:
                add.append(self._btn("Test", self._fp_verify))
                add.append(self._btn("Delete all", lambda: self._fp_delete(None), css="ic-danger"))
            self.fp_body.append(add)
            self.fp_msg = app.label("", "ic-muted", wrap=True)
            self.fp_body.append(self.fp_msg)
            self.fp_body.append(self._auth_row("fprintd", fp["pam"], "fingerprint"))
            if not fp["pam"].get("installed"):
                self.fp_body.append(app.label("The fprintd PAM module (pam_fprintd.so) was not found: install the PAM package "
                                              "before turning these on.", "ic-warn", wrap=True))

        def _picked_finger(self):
            try:
                return bio.FINGERS[int(self.finger_pick.get_selected())]
            except (ValueError, IndexError, TypeError, AttributeError):
                return bio.FINGERS[0]

        def _say(self, text):
            if not self._dead and self.widget is not None and getattr(self, "fp_msg", None) is not None:
                self.app.set_text(self.fp_msg, text)
            return False

        def _fp_enroll(self):
            if self._busy:
                return
            self._busy = True
            user, finger = self._fp["user"], self._picked_finger()
            self._say(f"Touch the reader with your {finger.replace('-', ' ')}…")
            app = self.app

            def work():
                import subprocess
                import threading
                try:
                    proc = subprocess.Popen(bio.fp_enroll_argv(user, finger), stdout=subprocess.PIPE,
                                            stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True)
                except OSError as exc:
                    return ("enroll-failed", str(exc))
                timer = threading.Timer(150, proc.kill)
                timer.start()
                last = ("enroll-failed", "No result from the reader.")
                try:
                    for line in proc.stdout:
                        prog = bio.enroll_progress(line)
                        if prog:
                            last = (prog[0], prog[1])
                            app.GLib.idle_add(self._say, prog[1])
                finally:
                    timer.cancel()
                    proc.wait()
                return last

            def done(result, error):
                self._busy = False
                code, msg = result if isinstance(result, tuple) else ("enroll-failed", str(error))
                self._say(msg)
                app.toast("Fingerprint enrolled." if code == "enroll-completed" else f"Enrolment: {msg}")
                self._rescan()
            app.run_bg(work, done)

        def _fp_delete(self, finger):
            def go():
                user = self._fp["user"]
                self.app.run_bg(lambda: bio.run(bio.fp_delete_argv(user, finger), 20), self._fp_deleted)
            self.app.confirm("Delete fingerprint" + ("s" if finger is None else ""),
                             ("All enrolled fingerprints" if finger is None else finger.replace("-", " ")) + " will be deleted.",
                             "Delete", go, destructive=True)

        def _fp_deleted(self, result, error):
            rc, _out, err = result if isinstance(result, tuple) else (1, "", str(error))
            self.app.toast("Deleted." if rc == 0 else f"Could not delete: {(err or '').strip()[:120]}")
            self._rescan()

        def _fp_verify(self):
            if self._busy:
                return
            self._busy = True
            self._say("Touch the reader…")
            user = self._fp["user"]

            def done(result, error):
                self._busy = False
                rc, out, err = result if isinstance(result, tuple) else (1, "", str(error))
                self._say(bio.parse_verify(out)[1] if rc == 0 or out else (err.strip() or "The test failed.")[:160])
            self.app.run_bg(lambda: bio.run(bio.fp_verify_argv(user), 30), done)

        # ---- face -------------------------------------------------------------------------------
        def _render_face(self):
            app, face = self.app, self._face
            self.clear(self.face_body)
            if not face["installed"]:
                self.face_body.append(app.label("Howdy (face unlock) is not installed. It is not in the main repositories of most "
                                                "distributions:", "ic-muted", wrap=True))
                for line in face["setup"]:
                    self.face_body.append(app.label(line, "ic-mono", wrap=True, selectable=True))
                self._render_cameras(face, readonly=True)
                return
            self._render_cameras(face)
            self.face_body.append(app.label("Enrolled faces", "ic-section"))
            if self._models is None:
                self.face_body.append(app.label("Press 'Show enrolled faces' (asks for administrator authentication).", "ic-muted", wrap=True))
            elif not self._models:
                self.face_body.append(app.label("No face is enrolled yet.", "ic-muted"))
            for m in self._models or []:
                row = self._row(8)
                name = app.label(f"#{m['id']}  {m['label']}  ({m['date']})", "")
                name.set_hexpand(True)
                row.append(name)
                row.append(self._btn("Remove", lambda i=m["id"]: self._face_remove(i), css="ic-danger"))
                self.face_body.append(row)
            acts = self._row(8)
            acts.append(self._btn("Add my face", self._face_add, css="ic-primary"))
            acts.append(self._btn("Show enrolled faces", self._face_list))
            if self._models:
                acts.append(self._btn("Remove all", self._face_clear, css="ic-danger"))
            self.face_body.append(acts)
            self.face_body.append(self._auth_row("howdy", face["pam"], "face"))
            if not face["pam"].get("installed"):
                self.face_body.append(app.label("The Howdy PAM module (pam_howdy.so) was not found.", "ic-warn", wrap=True))

        def _render_cameras(self, face, readonly=False):
            app = self.app
            self.face_body.append(app.label("Camera", "ic-section"))
            if not face["cameras"]:
                self.face_body.append(app.label("No camera was found (/sys/class/video4linux is empty).", "ic-muted", wrap=True))
                return
            current = face.get("device_path")
            for cam in face["cameras"]:
                row = self._row(8)
                name = app.label(f"{cam['name']}  ({cam['dev']})", "")
                name.set_hexpand(True)
                row.append(name)
                row.append(self.chip({True: "INFRARED", False: "COLOUR"}.get(cam["ir"], "TYPE UNKNOWN"),
                                     {True: "good", False: "warn"}.get(cam["ir"], "none")))
                if bio.same_device(cam["dev"], current):
                    row.append(self.chip("DEFAULT", "info"))
                elif not readonly:
                    row.append(self._btn("Use this camera", lambda d=cam.get("stable") or cam["dev"]: self._face_camera(d)))
                self.face_body.append(row)
            if any(c["ir"] and bio.same_device(c["dev"], current) for c in face["cameras"]):
                self.face_body.append(app.label(bio.ir_emitter_hint(), "ic-caption", wrap=True, selectable=True))
                argv = bio.emitter_setup_argv()
                if argv:
                    self.face_body.append(self._btn("Set up IR emitter", lambda a=argv: self._emitter_setup(a)))
            if not readonly and not face["has_ir"]:
                self.face_body.append(app.label("No infrared camera was identified. A colour camera works but can be fooled "
                                                "by a photo: keep your password as the main login.", "ic-warn", wrap=True))

        def _emitter_setup(self, argv):
            import subprocess
            try:
                subprocess.Popen(argv, stdin=subprocess.DEVNULL, start_new_session=True)
                self.app.toast("Follow the steps in the terminal window, then try Add face again.")
            except OSError as exc:
                self.app.toast(f"Could not open a terminal: {exc}")

        def _face_apply(self, plan, reason, confirm=None):
            self._priv(plan, "apply", reason, self._face_done, confirm=confirm)

        def _face_done(self, result):
            text = bio.outputs_text(result, "list")
            if text or isinstance(result, dict) and any(isinstance(o, dict) and o.get("howdy") == "list"
                                                        for o in result.get("outputs", [])):
                self._models = bio.parse_models(text)
            if not self._dead and self.widget is not None:
                self._rescan()

        def _face_list(self):
            self._face_apply([bio.howdy_action("list", self._face["user"])], "list enrolled faces")

        def _face_add(self):
            self._face_apply(bio.plan_face_add(self._face["user"]), "add your face",
                             confirm=("Add your face", "Look straight at the camera when you press Add. The scan runs for a few "
                                      "seconds. It uses the default camera chosen above.", "Add", False))

        def _face_remove(self, model_id):
            self._face_apply(bio.plan_face_remove(self._face["user"], model_id), "remove a face model",
                             confirm=("Remove this face", f"Face model #{model_id} will be deleted.", "Remove", True))

        def _face_clear(self):
            self._face_apply(bio.plan_face_clear(self._face["user"]), "remove all face models",
                             confirm=("Remove all faces", "Every enrolled face will be deleted. Face login stops working "
                                      "until you add one again.", "Remove all", True))

        def _face_camera(self, device):
            self._face_apply(bio.plan_face_camera(self._face["user"], device), "choose the face camera")

        def destroy(self):
            self._dead = True
            self.widget = None

    return BiometricsPage


def make_battery_page(Page):
    """Battery: status, health and charge limit (kernel thresholds or firmware conservation modes)."""

    class BatteryPage(_HwMixin, Page):
        id, title, group = "battery", "Battery & Power", "SYSTEM"
        icon = "battery-symbolic"
        subtitle = ("Battery state, wear and charge limit. Limits are offered only where this computer's kernel exposes them; "
                    "your own battery is never discharged or stressed by this page.")

        def build(self):
            app = self.app
            self._dead = False
            self._gen = 0
            self._data = None
            self._keep = True
            root = self.page_box()
            self.header(root)
            bar = self._row()
            bar.append(self._btn("Scan again", self._scan))
            self.status = app.label("", "ic-muted")
            bar.append(self.status)
            root.append(bar)
            self.body = self._col(10)
            self.body.append(app.skeleton(3))
            root.append(self.body)
            self.widget = root
            self._scan()
            return root

        def update(self, sample):
            return None

        def _scan(self):
            self.app.set_text(self.status, "Scanning…")
            self._bg(power.discover, self._render)

        def _render(self, data, error):
            app = self.app
            self.clear(self.body)
            if error or not isinstance(data, dict):
                app.set_text(self.status, f"Scan failed: {error}")
                return
            self._data = data
            if data.get("state") != power.PRESENT:
                self.body.append(app.label("No battery was found (a desktop, or the kernel does not report one).", "ic-muted", wrap=True))
                app.set_text(self.status, "No battery")
                return
            for b in data["batteries"]:
                self.body.append(self._battery_card(b))
            if data["toggles"]:
                self.body.append(self._toggle_card(data["toggles"]))
            for blk in data["blockers"]:
                card = self.card(blk["title"])
                card.append(app.label(blk["detail"], "ic-caption", wrap=True))
                self.body.append(card)
            app.set_text(self.status, "Scan complete")

        def _battery_card(self, b):
            app = self.app
            card = self.card(f"Battery {b['name']}" + (f" - {b['model']}" if b.get("model") else ""))
            rows = [("State", b["status"]),
                    ("Charge", f"{b['capacity']} %" if b.get("capacity") is not None else "unknown"),
                    ("Health", f"{b['health']} % of design capacity" if b.get("health") is not None else "unknown"),
                    ("Charge cycles", str(b["cycles"]) if b.get("cycles") is not None else "unknown")]
            if b.get("end") is not None:
                rows.append(("Charge limit now", f"{b['end']} %"))
            card.append(self.kv_grid(rows)[0])
            if not b.get("end_path"):
                return card
            row = self._row()
            for label, pct in power.PRESETS:
                row.append(self._btn(f"{label} ({pct} %)", lambda p=pct, bb=b: self._set(bb, p)))
            card.append(row)
            custom = self._row()
            entry = app.Gtk.Entry()
            entry.set_placeholder_text("50-100")
            entry.set_max_length(3)
            custom.append(entry)
            custom.append(self._btn("Set custom limit", lambda bb=b, e=entry: self._custom(bb, e.get_text())))
            card.append(custom)
            keep = app.Gtk.CheckButton(label="Keep this limit after reboot")
            keep.set_active(self._keep)
            keep.connect("toggled", lambda w: setattr(self, "_keep", bool(w.get_active())))
            card.append(keep)
            card.append(self._btn("Forget the saved limit", lambda bb=b: self._tune(
                power.forget_plan(bb["name"]), "Forget the saved battery limit", lambda r: None)))
            card.append(app.label("Between 50 % and 100 %. A lower limit makes the battery last more years but gives less time "
                                  "away from the charger. Some firmware resets the limit after a BIOS update.", "ic-caption", wrap=True))
            return card

        def _toggle_card(self, toggles):
            app = self.app
            card = self.card("Firmware charge limit")
            for t in toggles:
                row = self._row(10)
                txt = app.label(f"{t['label']} (holds charge at {t['approx']})", "")
                txt.set_hexpand(True)
                row.append(txt)
                row.append(app.chip("on" if t["on"] else "off", "ok" if t["on"] else "none") if hasattr(app, "chip") else app.label("on" if t["on"] else "off", ""))
                row.append(self._btn("Turn off" if t["on"] else "Turn on", lambda tt=t: self._toggle(tt)))
                card.append(row)
            return card

        def _custom(self, b, text):
            n = power.parse_limit(text)
            if n is None:
                self.app.toast("Enter a number from 50 to 100.")
                return
            self._set(b, n)

        def _set(self, b, pct):
            self._tune(power.threshold_plan(b, pct, self._keep), f"Set the battery charge limit to {pct} %",
                       lambda r: self._scan())

        def _toggle(self, t):
            self._tune(power.toggle_plan(t, not t["on"], self._keep), f"Turn {t['label']} {'off' if t['on'] else 'on'}",
                       lambda r: self._scan())

    return BatteryPage


def make_audio_page(Page):
    """Audio: output list, volume, mute, default output and one combined output playing on several devices."""

    class AudioPage(_HwMixin, Page):
        id, title, group = "audio", "Audio & Peripherals", "SYSTEM"
        icon = "audio-card-symbolic"
        subtitle = ("Volume, output device and playing on several outputs at once. Works with PipeWire and PulseAudio and "
                    "runs as your own account.")

        def build(self):
            app = self.app
            self._dead = False
            self._gen = 0
            self._data = None
            self._picked = set()
            self._timers = {}
            root = self.page_box()
            self.header(root)
            bar = self._row()
            bar.append(self._btn("Scan again", self._scan))
            self.status = app.label("", "ic-muted")
            bar.append(self.status)
            root.append(bar)
            self.body = self._col(10)
            self.body.append(app.skeleton(3))
            root.append(self.body)
            self.hw = self.card("Sound cards and input devices")
            self.hw_body = self._col(4)
            self.hw.append(self.hw_body)
            root.append(self.hw)
            self.widget = root
            self._scan()
            return root

        def update(self, sample):
            return None

        @staticmethod
        def _probe():
            import ironclad_peripherals
            out = {"audio": audio.list_outputs(), "hw": None}
            try:
                out["hw"] = ironclad_peripherals.audio_and_inputs()
            except Exception:
                out["hw"] = None
            return out

        def _scan(self):
            self.app.set_text(self.status, "Scanning…")
            self._bg(self._probe, self._render)

        def _render(self, data, error):
            app = self.app
            self.clear(self.body)
            self.clear(self.hw_body)
            if error or not isinstance(data, dict):
                app.set_text(self.status, f"Scan failed: {error}")
                return
            a = data["audio"]
            self._data = a
            if not a["available"] or not a["sinks"]:
                card = self.card("Outputs")
                card.append(app.label(a.get("detail") or "No output found.", "ic-muted", wrap=True))
                for line in a.get("setup") or []:
                    card.append(app.label(line, "ic-caption", wrap=True, selectable=True))
                self.body.append(card)
            else:
                self.body.append(self._outputs_card(a))
                self.body.append(self._combine_card(a))
            hw = data.get("hw")
            try:
                import ironclad_gtk_pages as pages
                for sec in pages.describe_audio_inputs(hw) if hw else []:
                    self.hw_body.append(app.label(str(sec.get("title", "")), "ic-caption"))
                    for line in sec.get("rows", []) if isinstance(sec, dict) else []:
                        self.hw_body.append(app.label(str(line), "ic-muted", wrap=True))
            except Exception:
                LOG.exception("audio hardware section failed")
            app.set_text(self.status, "Scan complete")

        def _outputs_card(self, a):
            app = self.app
            Gtk = app.Gtk
            card = self.card("Outputs")
            for s in a["sinks"]:
                if s["name"] == audio.COMBINED:
                    continue
                box = self._col(4)
                head = self._row(8)
                name = app.label(s["description"] + (" (default)" if s.get("default") else ""), "")
                name.set_hexpand(True)
                head.append(name)
                head.append(app.label(s.get("kind", ""), "ic-caption"))
                box.append(head)
                row = self._row(8)
                scale = Gtk.Scale.new_with_range(Gtk.Orientation.HORIZONTAL, 0, audio.MAX_VOLUME, 1)
                scale.set_hexpand(True)
                scale.set_value(s["volume"] if s.get("volume") is not None else 0)
                scale.connect("value-changed", lambda w, n=s["name"]: self._volume(n, w.get_value()))
                row.append(scale)
                row.append(self._btn("Unmute" if s.get("mute") else "Mute", lambda n=s["name"]: self._mute(n)))
                row.append(self._btn("Use this output", lambda n=s["name"]: self._default(n)))
                box.append(row)
                card.append(box)
            return card

        def _combine_card(self, a):
            app = self.app
            card = self.card("Play on several outputs at once")
            real = [s for s in a["sinks"] if s["name"] != audio.COMBINED]
            if len(real) < 2:
                card.append(app.label("Connect a second output (speakers, headphones, HDMI, Bluetooth) to combine them.", "ic-muted", wrap=True))
                return card
            for s in real:
                cb = app.Gtk.CheckButton(label=s["description"])
                cb.set_active(s["name"] in self._picked)
                cb.connect("toggled", lambda w, n=s["name"]: self._pick(n, w.get_active()))
                card.append(cb)
            row = self._row()
            row.append(self._btn("Play on selected outputs", self._combine, "suggested-action"))
            if a.get("combined"):
                row.append(self._btn("Stop combining", self._uncombine))
            card.append(row)
            card.append(app.label("The sound server keeps the devices in step by resampling. Bluetooth devices add their own delay "
                                  "that no software can remove, so they may lag slightly behind wired ones. The combined output lasts "
                                  "until you stop it or the sound server restarts.", "ic-caption", wrap=True))
            return card

        # ---- actions (all run as the user, in the background) -----------------------------------------------
        def _pick(self, name, on):
            (self._picked.add if on else self._picked.discard)(name)

        def _volume(self, name, value):
            app = self.app
            old = self._timers.pop(name, None)
            if old:
                try:
                    app.GLib.source_remove(old)
                except Exception:
                    pass

            def fire():
                self._timers.pop(name, None)
                self._cmd(lambda: audio.run(audio.volume_argv(name, value))[0] == 0, None)
                return False
            self._timers[name] = app.GLib.timeout_add(150, fire)

        def _cmd(self, work, ok_text):
            def done(res, err):
                if err or not res:
                    self.app.toast(f"Audio change failed: {err or 'the sound server refused it'}")
                elif ok_text:
                    self.app.toast(ok_text)
                if ok_text and not self._dead:
                    self._scan()
            self.app.run_bg(work, done)

        def _mute(self, name):
            self._cmd(lambda: audio.run(audio.mute_argv(name))[0] == 0, "Mute toggled.")

        def _default(self, name):
            self._cmd(lambda: audio.set_default(name)[0], "Default output changed.")

        def _combine(self):
            names = sorted(self._picked)
            if len(names) < 2:
                self.app.toast("Tick at least two outputs.")
                return
            self._cmd(lambda: audio.start_combined(names)[0], "Playing on the selected outputs.")

        def _uncombine(self):
            self._cmd(lambda: audio.stop_combined() or True, "Stopped combining.")

    return AudioPage


def make_health_page(Base):
    """System Health: the failed-service list gets per-unit 'Why?', 'Restart' and 'Clear' buttons."""

    class HealthPage(_HwMixin, Base):
        def _render(self, data, err):
            super()._render(data, err)
            units = data.get("units") if isinstance(data, dict) else None
            if not units:
                return
            app = self.app
            card = self.card("Failed service details")
            for u in units[:15]:
                name = str(u.get("name", ""))
                if not services.UNIT_RE.match(name):
                    continue
                row = self._row(8)
                lab = app.label(name, "")
                lab.set_hexpand(True)
                row.append(lab)
                row.append(self._btn("Why?", lambda n=name: self._why(n)))
                if u.get("load", "loaded") == "loaded":
                    row.append(self._btn("Restart", lambda n=name: self._act(n, True)))
                else:                                   # unit file is gone: only the stale failed mark can be cleared
                    row.append(app.label("(unit file removed)", "ic-caption"))
                row.append(self._btn("Clear", lambda n=name: self._act(n, False),
                                     tip="Forget the failure without restarting it"))
                card.append(row)
            card.append(app.label("'Why?' shows what the service does, how it failed and its recent log. Restart and Clear need "
                                  "administrator authentication and only work on a unit that is currently failed.", "ic-caption", wrap=True))
            self.body.append(card)

        def _why(self, name):
            app = self.app

            def done(info, error):
                if self._dead:
                    return
                body = f"Could not read details: {error}" if error or not info else services.text_report(info)
                app.dialog(name, body, [("Close", None, lambda *_: None)])
            app.run_bg(lambda: services.explain(name), done)

        def _act(self, name, restart):
            plan = services.restart_plan(name) if restart else services.clear_plan(name)
            verb = "Restart" if restart else "Clear the failed state of"
            self._priv(plan, "apply", f"{verb} {name}", lambda r: self._scan(),
                       confirm=(f"{verb} {name}?",
                                "Restart runs the service again now." if restart else
                                "This only removes the 'failed' mark; the service stays stopped.", verb))

    return HealthPage


def make_display_page(Base):
    """Display & Graphics: keeps the hardware inventory and adds brightness, resolution, refresh rate, scale and rotation."""

    class DisplayPage(_HwMixin, Base):
        subtitle = ("Graphics devices and displays, plus brightness, resolution, refresh rate, scale and rotation for the "
                    "screens your desktop lets IRONCLAD control.")

        def _render(self, data, err):
            super()._render(data, err)
            if data is None:
                return
            self._ctl_gen = getattr(self, "_ctl_gen", 0) + 1
            gen = self._ctl_gen
            self._ctl = self.card("Display controls")
            self._ctl_body = self._col(8)
            self._ctl_body.append(self.app.skeleton(2))
            self._ctl.append(self._ctl_body)
            self.body.prepend(self._ctl) if hasattr(self.body, "prepend") else self.body.append(self._ctl)

            def done(info, error):
                if self._dead or gen != self._ctl_gen:
                    return
                self.clear(self._ctl_body)
                if error or not isinstance(info, dict):
                    self._ctl_body.append(self.app.label(f"Could not read display settings: {error}", "ic-muted", wrap=True))
                    return
                self._fill(info)
            self.app.run_bg(display.list_outputs, done)

        # ---- controls ----------------------------------------------------------------------------
        def _fill(self, info):
            app = self.app
            box = self._ctl_body
            for b in info["backlights"]:
                box.append(self._bright_row(b))
            if not info["backlights"]:
                box.append(app.label("No built-in screen brightness control (a desktop monitor, or the kernel exposes none).",
                                     "ic-muted", wrap=True))
            if not info["outputs"]:
                box.append(app.label(info.get("detail") or "No display settings available.", "ic-muted", wrap=True))
                for line in info.get("setup") or []:
                    box.append(app.label(line, "ic-caption", wrap=True, selectable=True))
                return
            for o in info["outputs"]:
                box.append(self._output_row(info["backend"], o))
            box.append(self._ddc_card())
            box.append(app.label("After a resolution, scale or rotation change you have 15 seconds to confirm; otherwise the "
                                 "previous setting comes back by itself, so a bad mode can never leave you with a black screen.",
                                 "ic-caption", wrap=True))

        def _ddc_card(self):
            app = self.app
            col = self._col(6)
            self._ddc_body = self._col(6)
            col.append(self._btn("Detect external monitors (brightness)", self._ddc_scan,
                                 tip="Asks each monitor over DDC/CI; takes a few seconds"))
            col.append(self._ddc_body)
            return col

        def _ddc_scan(self):
            app = self.app
            self.clear(self._ddc_body)
            self._ddc_body.append(app.label("Asking monitors…", "ic-muted"))

            def done(res, error):
                if self._dead:
                    return
                self.clear(self._ddc_body)
                if error or not isinstance(res, dict):
                    self._ddc_body.append(app.label(f"Detection failed: {error}", "ic-muted", wrap=True))
                    return
                for m in res["monitors"]:
                    row = self._row(8)
                    row.append(app.label(f"Brightness ({m['label']})", ""))
                    sc = app.Gtk.Scale.new_with_range(app.Gtk.Orientation.HORIZONTAL, 0, 100, 1)
                    sc.set_hexpand(True)
                    sc.set_value(round(100 * m["cur"] / m["max"]))
                    state = {"t": None, "busy": False, "next": None}

                    def send(mm, val, st):
                        """ddcutil is slow and two calls on one bus collide ('display busy'): one at a time, newest value wins."""
                        if st["busy"]:
                            st["next"] = val
                            return
                        st["busy"] = True
                        DLOG.info("display: external monitor %s brightness -> %d%%", mm.get("label", "?"), round(val))

                        def fin(r, e):
                            st["busy"] = False
                            if e or not r or r[0] != 0:
                                msg = str(e or ((r[2].strip().splitlines() or ["no answer"])[0] if r else "no answer"))[:140]
                                DLOG.warning("display: monitor brightness failed: %s", msg)
                                app.toast(f"Monitor brightness failed: {msg}")
                            nxt, st["next"] = st["next"], None
                            if nxt is not None:
                                send(mm, nxt, st)
                        app.run_bg(lambda: display.run(display.ddc_set_argv(mm, val), 15), fin)

                    def changed(w, mm=m, st=state):
                        if st["t"]:
                            try:
                                app.GLib.source_remove(st["t"])
                            except Exception:
                                pass
                        val = w.get_value()

                        def fire():
                            st["t"] = None
                            send(mm, val, st)
                            return False
                        st["t"] = app.GLib.timeout_add(300, fire)
                    sc.connect("value-changed", changed)
                    row.append(sc)
                    self._ddc_body.append(row)
                if not res["monitors"]:
                    self._ddc_body.append(app.label(res.get("detail") or "No external monitor answered.", "ic-muted", wrap=True))
                for line in res.get("setup") or []:
                    self._ddc_body.append(app.label(line, "ic-caption", wrap=True, selectable=True))
            app.run_bg(display.ddc_detect, done)

        def _bright_row(self, b):
            app = self.app
            row = self._row(8)
            row.append(app.label(f"Brightness ({b['name']})", ""))
            scale = app.Gtk.Scale.new_with_range(app.Gtk.Orientation.HORIZONTAL, 1, 100, 1)
            scale.set_hexpand(True)
            scale.set_value(max(1, b["pct"]))
            self._bt = None

            def changed(w):
                if self._bt:
                    try:
                        app.GLib.source_remove(self._bt)
                    except Exception:
                        pass
                val = w.get_value()

                def fire():
                    self._bt = None
                    self._set_bright(b, val)
                    return False
                self._bt = app.GLib.timeout_add(150, fire)
            scale.connect("value-changed", changed)
            row.append(scale)
            return row

        def _set_bright(self, b, pct):
            app = self.app
            DLOG.info("display: brightness %s -> %s%%", b["name"], round(pct))

            def done(res, error):
                if error or not res:
                    DLOG.warning("display: brightness failed: %s", error or "unknown error")
                    app.toast(f"Brightness change failed: {error or 'unknown error'}")
                elif res[1] == "privilege":
                    DLOG.info("display: brightness needs the helper (no logind/brightnessctl route)")
                    self._tune(display.brightness_plan(b, pct), "Change screen brightness", None)
                else:
                    DLOG.info("display: brightness set via %s", res[1])
            app.run_bg(lambda: display.set_brightness(b, pct), done)

        def _output_row(self, backend, o):
            app = self.app
            Gtk = app.Gtk
            card = self._col(4)
            card.append(app.label(f"{o['name']}  {o['label'] if o['label'] != o['name'] else ''}".strip(), "ic-section"))
            sizes = display.resolutions(o)
            cur = o["cur"] or {"w": sizes[0][0], "h": sizes[0][1], "rate": 60.0}
            res_dd = Gtk.DropDown.new_from_strings([f"{w}x{h}" for w, h in sizes])
            res_dd.set_selected(sizes.index((cur["w"], cur["h"])) if (cur["w"], cur["h"]) in sizes else 0)
            rate_dd = Gtk.DropDown.new_from_strings(["60"])
            scale_opts = list(o.get("scales") or sorted(set(display.SCALES) | {o["scale"]}))
            if o["scale"] not in scale_opts:
                scale_opts = sorted(scale_opts + [o["scale"]])
            scale_dd = Gtk.DropDown.new_from_strings([f"{int(s * 100)} %" for s in scale_opts])
            scale_dd.set_selected(scale_opts.index(o["scale"]))
            rot_dd = Gtk.DropDown.new_from_strings(list(display.ROTATIONS))
            rot_dd.set_selected(display.ROTATIONS.index(o["rotation"]) if o["rotation"] in display.ROTATIONS else 0)
            state = {"rates": []}

            def refill(*_):
                size = sizes[res_dd.get_selected()]
                state["rates"] = display.rates(o, size)
                rate_dd.set_model(Gtk.StringList.new([f"{r:g} Hz" for r in state["rates"]]))
                if size == (cur["w"], cur["h"]) and cur["rate"] in state["rates"]:
                    rate_dd.set_selected(state["rates"].index(cur["rate"]))
            res_dd.connect("notify::selected", refill)
            refill()
            row = self._row(8)
            for caption, dd in (("Resolution", res_dd), ("Refresh", rate_dd), ("Scale", scale_dd), ("Rotation", rot_dd)):
                row.append(app.label(caption, "ic-muted"))
                row.append(dd)

            def apply():
                size = sizes[res_dd.get_selected()]
                rs = state["rates"]
                rate = rs[rate_dd.get_selected()] if rs else cur["rate"]
                self._apply(backend, o, size, rate, scale_opts[scale_dd.get_selected()],
                            display.ROTATIONS[rot_dd.get_selected()])
            row.append(self._btn("Apply", apply, "suggested-action"))
            card.append(row)
            return card

        def _apply(self, backend, o, size, rate, scale, rotation):
            import time
            app = self.app
            if getattr(self, "_changing", False):
                app.toast("A display change is still in progress.")
                return
            try:
                argv = display.apply_argv(backend, o, size[0], size[1], rate, scale, rotation)
                back = display.current_argv(backend, o)
            except (ValueError, KeyError) as exc:
                DLOG.warning("display: cannot apply to %s: %s", o.get("name"), exc)
                app.toast(f"Cannot apply: {exc}")
                return
            self._changing = True
            DLOG.info("display: %s -> %dx%d@%g scale %g %s (%s)", o["name"], size[0], size[1], rate, scale, rotation, backend)

            def work():
                rc, out, err = display.run(argv, 15)
                ok, msg = display.command_ok(backend, rc, out, err)
                if not ok:
                    return False, msg, None
                time.sleep(0.7)                                    # let the compositor finish before asking what it did
                return True, "", display.verify(display.list_outputs(), o["name"], size[0], size[1])

            def done(res, error):
                self._changing = False
                if error or not res:
                    DLOG.warning("display: change crashed: %s", error)
                    app.toast(f"The display change failed: {error}")
                    return
                ok, msg, seen = res
                if not ok:
                    DLOG.warning("display: %s refused the change: %s", backend, msg)
                    app.toast("The display tool refused that setting: " + (msg or "unknown error"))
                    return
                if seen is False:
                    DLOG.warning("display: %s accepted the change but %s did not switch to %dx%d", backend, o["name"], *size)
                    app.toast(f"The tool accepted the setting but {o['name']} did not change (that mode may not be usable). "
                              "Nothing was kept.")
                    self._render_refresh()
                    return
                DLOG.info("display: %s changed%s", o["name"], "" if seen else " (could not re-check the mode)")
                self._confirm(back, o["name"])
            app.run_bg(work, done)

        def _confirm(self, back, name):
            app = self.app
            st = {"done": False, "timer": None}

            def revert(*_):
                if st["done"]:
                    return False
                st["done"] = True
                DLOG.info("display: %s reverted to the previous setting", name)
                app.run_bg(lambda: display.run(back, 15), lambda r, e: (app.toast(f"{name}: previous setting restored."),
                                                                         self._render_refresh()))
                return False

            def keep(*_):
                st["done"] = True
                DLOG.info("display: %s setting kept", name)
                if st["timer"]:
                    try:
                        app.GLib.source_remove(st["timer"])
                    except Exception:
                        pass
                self._render_refresh()
            st["timer"] = app.GLib.timeout_add_seconds(15, revert)
            app.dialog("Keep these display settings?", f"{name} changed. If you do nothing, the previous setting returns in 15 seconds.",
                       [("Revert", None, revert), ("Keep", "suggested-action", keep)])

        def _render_refresh(self):
            if not self._dead and self._cache.data is not None:
                self._render(self._cache.data, self._cache.error)

    return DisplayPage
