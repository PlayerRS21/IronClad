#!/usr/bin/env python3
"""Optional GTK4 application for IRONCLAD (v12.16: reference design, one-click Authorize all; v12.15: Security Centre, animation toggle).

This frontend is deliberately isolated from the legacy Tk application. It consumes
ironclad_telemetry.TelemetryService and never performs privileged operations.

Run:
    python3 ironclad_gui.py --gtk [--mode modern|minimal] [--page ID]
    python3 ironclad_gtk.py --recommend      (TTY: suggest a mode, no GTK needed)
    python3 ironclad_gtk.py --smoke          (headless check: visit every page, report JSON)

Layout of the GTK code:
    ironclad_gtk.py        this file: pure helpers, graph widget, application shell
    ironclad_gtk_pages.py  the pages and the page registry
    ironclad_widgets.py    gauges and the static security shield (Cairo)
    ironclad_secview.py    Security Centre data layer: reads backend state files (no GTK)
    ironclad_capmap.py     detector-to-UI capability map (no GTK)
    ironclad_uicore.py     preferences, mode policy, animation policy, recommendation, logging (no GTK)
    ironclad_theme.py      CSS for each mode (no GTK)
"""
from __future__ import annotations

import argparse
import collections
import json
import logging
import os
import sys
import time

LOG = logging.getLogger("ironclad.ui.gtk")


class GtkUnavailable(RuntimeError):
    pass


def _finite_number(value):
    """Return a finite non-negative number, or None for malformed telemetry."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    value = float(value)
    if value != value or value in (float("inf"), float("-inf")) or value < 0:
        return None
    return value


def _format_gpu(gpus):
    if not isinstance(gpus, list):
        return "GPU telemetry unavailable", None
    lines, loads = [], []
    for gpu in gpus:
        if not isinstance(gpu, dict):
            continue
        raw_name = gpu.get("name") or gpu.get("vendor") or "GPU"
        name = str(raw_name).replace("\n", " ").replace("\r", " ")[:80]
        parts = []
        load = _finite_number(gpu.get("utilization_pct"))
        if load is not None and load <= 100:
            parts.append(f"{load:.0f}% load")
            loads.append(load)
        used = _finite_number(gpu.get("memory_used_mb"))
        total = _finite_number(gpu.get("memory_total_mb"))
        if used is not None and total is not None and total > 0 and used <= total:
            parts.append(f"{used:.0f}/{total:.0f} MB VRAM")
        temp = _finite_number(gpu.get("temperature_c"))
        if temp is not None and temp <= 200:
            parts.append(f"{temp:.0f} °C")
        lines.append(name + (" · " + " · ".join(parts) if parts else " · detected, metrics unavailable"))
    if not lines:
        return "No GPU telemetry interface detected; GPU hardware may still be present.", None
    return "\n".join(lines), max(loads) if loads else None


def _format_interfaces(interfaces):
    if not isinstance(interfaces, dict):
        return "Per-interface telemetry unavailable"
    rows = []
    valid = ((name, stats) for name, stats in interfaces.items()
             if isinstance(name, str) and isinstance(stats, dict))
    for name, stats in sorted(valid, key=lambda item: item[0]):
        down, up = _finite_number(stats.get("down_kbs")), _finite_number(stats.get("up_kbs"))
        if down is None or up is None:
            continue
        rows.append(f"{name[:32]}  ↓ {down:.1f}  ↑ {up:.1f} KB/s")
    return "\n".join(rows[:8]) if rows else "No active network interfaces reported"


def _load_gtk():
    try:
        import gi
        gi.require_version("Gtk", "4.0")
        gi.require_version("Gdk", "4.0")
        from gi.repository import Gdk, GLib, Gtk
        return Gdk, GLib, Gtk
    except (ImportError, ValueError) as exc:
        raise GtkUnavailable(
            "The optional GTK4 frontend needs PyGObject and GTK 4. "
            "Install your distribution's GTK4 Python bindings, or launch the existing UI without --gtk."
        ) from exc


_PYCAIRO = None


def _pycairo_available():
    global _PYCAIRO
    if _PYCAIRO is None:
        try:
            import cairo  # noqa: F401
            _PYCAIRO = True
        except ImportError:
            _PYCAIRO = False
            LOG.warning("pycairo is not installed: graphs are disabled "
                        "(Arch: python-cairo, Debian/Ubuntu: python3-gi-cairo, Fedora: python3-cairo)")
    return _PYCAIRO


class HistoryGraph:
    """Small Cairo graph drawn by GTK; no Matplotlib or web runtime.

    v12.13: can be *bound* to shared history deques (so a page that is released
    and rebuilt keeps its history), supports a compact flat style for Minimal
    mode, and never lets a drawing failure escape into the GTK main loop.
    """
    def __init__(self, Gtk, title, suffix="", limit=60, series=1, height=156, compact=False, is_dark=None,
                 colors=None, spark=False):
        self.title = title
        self.colors = colors            # optional ((r,g,b), ...) 0..1; defaults to the blue/green pair
        self.spark = bool(spark)        # tiny trend line: no axes, no labels, no grid
        self.suffix = suffix
        self.compact = compact
        self.is_dark = is_dark or (lambda: True)
        self.values = [collections.deque(maxlen=limit) for _ in range(series)]
        self._draw_failed = False
        # PyGObject cannot hand a cairo context to Python without pycairo. The failure
        # happens inside the marshaller (before _draw runs) and would repeat on every
        # redraw, so detect it once here instead.
        self.available = _pycairo_available()
        self.area = Gtk.DrawingArea()
        self.area.set_content_height(height if self.available else 0)
        self.area.set_hexpand(True)
        if self.available:
            self.area.set_draw_func(self._draw)
        try:   # screen readers get the title; failure here is purely cosmetic
            self.area.update_property([Gtk.AccessibleProperty.LABEL], [f"{title} history graph"])
        except Exception:
            pass

    def bind(self, deques):
        """Draw from externally owned deques (the shell's shared history)."""
        self.values = list(deques)

    def redraw(self):
        """Queue a draw only if the graph is on screen (hidden pages and minimised windows cost nothing)."""
        mapped = getattr(self.area, "get_mapped", None)
        if mapped is None or mapped():
            self.area.queue_draw()

    def push(self, *values):
        for history, value in zip(self.values, values):
            try:
                v = float(value)
                if v == v and abs(v) != float("inf"):
                    history.append(max(0.0, v))
            except (TypeError, ValueError):
                history.append(0.0)
        self.area.queue_draw()

    def _draw(self, _area, cr, width, height):
        try:
            self._draw_impl(cr, width, height)
        except Exception as exc:
            # A graph is decoration. Log once, never raise into the GTK main loop.
            if not self._draw_failed:
                self._draw_failed = True
                LOG.error("graph %r cannot be drawn: %s: %s", self.title, type(exc).__name__, exc)

    def _draw_impl(self, cr, width, height):
        dark = bool(self.is_dark())
        if self.compact:
            try:
                cr.set_antialias(1)        # cairo ANTIALIAS_NONE: cheaper on old hardware
            except Exception:
                pass
        if self.spark:
            left, right, top, bottom = 0.0, 0.0, 3.0, 2.0
        else:
            left, right, top, bottom = 34.0, 12.0, 12.0, 24.0
        plot_w, plot_h = max(1.0, width-left-right), max(1.0, height-top-bottom)
        cr.set_line_width(1.0)
        grid = (0.58, 0.64, 0.72, 0.22) if dark else (0.25, 0.30, 0.38, 0.22)
        cr.set_source_rgba(*grid)
        for i in range(0 if self.spark else 5):
            y = top + plot_h * i / 4
            cr.move_to(left, y); cr.line_to(width-right, y); cr.stroke()
        palette = self.colors or (((0.30, 0.62, 1.0), (0.22, 0.82, 0.62)) if dark else ((0.10, 0.37, 0.77), (0.08, 0.55, 0.40)))
        for idx, history in enumerate(self.values):
            points = list(history)
            if len(points) < 2:
                continue
            peak = 100.0 if self.suffix == "%" else max(1.0, max(points) * 1.15)
            cr.set_source_rgb(*palette[idx % len(palette)])
            cr.set_line_width(1.4 if (self.compact or self.spark) else 2.2)
            for n, value in enumerate(points):
                x = left + plot_w * n / max(1, len(points)-1)
                y = top + plot_h * (1.0 - min(peak, value) / peak)
                if n == 0: cr.move_to(x, y)
                else: cr.line_to(x, y)
            if self.compact:
                cr.stroke()
            else:
                # stroke the line, then a soft gradient area under it (Modern only)
                cr.stroke_preserve()
                import cairo
                last_x = left + plot_w
                cr.line_to(last_x, top + plot_h)
                cr.line_to(left, top + plot_h)
                cr.close_path()
                grad = cairo.LinearGradient(0, top, 0, top + plot_h)
                rgb = palette[idx % len(palette)]
                grad.add_color_stop_rgba(0, rgb[0], rgb[1], rgb[2], 0.28)
                grad.add_color_stop_rgba(1, rgb[0], rgb[1], rgb[2], 0.0)
                cr.set_source(grad)
                cr.fill()
        if self.spark:
            return
        cr.set_source_rgba(0.72, 0.77, 0.84, 0.8) if dark else cr.set_source_rgba(0.30, 0.35, 0.43, 0.9)
        cr.select_font_face("Sans")
        cr.set_font_size(10)
        cr.move_to(2, top+4); cr.show_text("100%" if self.suffix == "%" else "max")
        if self.suffix == "%":
            cr.move_to(8, top + plot_h / 2 + 3); cr.show_text("50%")
        cr.move_to(14, top + plot_h + 3); cr.show_text("0%" if self.suffix == "%" else "0")


class App:
    """The application shell: sidebar, lazy page stack, shared telemetry, mode switching.

    Pages receive this object as ``app`` and use its small public surface
    (Gtk, GLib, label(), make_graph(), prefs, policy, mode, history, inventory,
    set_pref(), set_mode(), recommendation, telemetry, log_file, adw_version).
    """

    def __init__(self, Gdk, GLib, Gtk, prefs, persist=True, page_override=None, registry=None, size=None):
        import ironclad_gtk_pages as pages
        import ironclad_telemetry
        import ironclad_uicore as uicore
        import ironclad_theme
        self.Gdk, self.GLib, self.Gtk = Gdk, GLib, Gtk
        self._uicore, self._theme, self._pages_mod = uicore, ironclad_theme, pages
        self.registry = list(registry if registry is not None else pages.PAGES)
        self.prefs = dict(prefs)
        self.persist = persist
        self.page_override = page_override
        self.size = size                      # (w, h) override from --size, or None
        self.recommendation = uicore.recommend_mode()      # refined once a display exists
        self.log_file = None
        self.adw = None
        self.adw_version = None
        self.window = None
        self.exit_code = 0
        self.inventory = pages.InventoryCache()
        import ironclad_health
        import ironclad_secview
        import ironclad_sys
        self._secview = ironclad_secview
        self.health = pages.InventoryCache(ironclad_health.failed_units)   # one shared services check
        # Security state is read in a worker (file reads + /proc), shared by Overview and the Security page.
        self.security = pages.InventoryCache(ironclad_secview.collect)
        self.sysinfo = pages.InventoryCache(pages.system_summary)         # distro/kernel/CPU rows, read once
        # The manual-scan job belongs to the application, not to a page: leaving the page or switching
        # mode must never cancel a scan (Minimal mode releases pages).
        self.scan_job = ironclad_secview.ScanJob()
        # The GTK UI never shows processes, so skip the per-process /proc walk (the costliest part of a sample).
        self.telemetry = ironclad_telemetry.TelemetryService(
            interval=self.policy.refresh_seconds, sampler=ironclad_sys.Sampler(procs=False))
        self.history = self._new_history(None)
        self._last_sample_count = -1
        self._pages = {}            # id -> (page, scrolled window)
        self._lru = []              # page ids, least recently shown first
        self._rows = {}             # id -> ListBoxRow
        self.current_id = None
        self._tick_source = None
        self._closed = False
        self._dark = True
        self._provider = None
        self._update_errors = {}
        self.banner = None
        self._suspended = False       # window minimised / occluded: no sampling, no ticks
        self._anim_switch = None
        self._anim_handler = None
        self._icons_checked = {}
        self._toast_until = 0.0
        self._toast = ""
        self._last_security_poll = 0.0
        self._plan_busy = False       # one hardware/USB-trust plan at a time (see run_plan)

    # ------------------------------------------------------------------ #
    # state helpers used by pages
    # ------------------------------------------------------------------ #
    @property
    def mode(self):
        return self.prefs["ui_mode"]

    @property
    def policy(self):
        return self._uicore.policy_for(self.prefs["ui_mode"])

    def is_dark(self):
        return self._dark

    def system_animations_enabled(self):
        """The desktop's own 'reduce motion' setting (gtk-enable-animations)."""
        try:
            settings = self.Gtk.Settings.get_default()
            return bool(settings.get_property("gtk-enable-animations")) if settings else True
        except Exception:
            return True

    def animations_on(self):
        """True only if the user switch, the mode and the desktop all allow motion."""
        return self._uicore.animations_effective(self.prefs, self.mode, self.system_animations_enabled())[0]

    def tween_ms(self):
        return self.policy.tween_ms if self.animations_on() else 0

    @staticmethod
    def set_text(label, text):
        """Update a label only when the text really changed (avoids relayout and redraw every tick)."""
        if getattr(label, "_ic_text", None) != text:
            # Gtk.Label has set_text(); Gtk.Button only has set_label(). Support both.
            (label.set_text if hasattr(label, "set_text") else label.set_label)(text)
            label._ic_text = text

    # ------------------------------------------------------------------ #
    # background work, messages, dialogs, authentication
    # ------------------------------------------------------------------ #
    def run_bg(self, work, done):
        """Run work() in a daemon thread; call done(result, error) on the GTK thread. Never blocks the UI.
        If the application closed meanwhile the result is dropped."""
        def runner():
            try:
                result, error = work(), None
            except Exception as exc:
                LOG.exception("background task failed")
                result, error = None, f"{type(exc).__name__}: {exc}"
            if not self._closed:
                self.GLib.idle_add(lambda: (done(result, error), False)[1])
        import threading
        threading.Thread(target=runner, name="ironclad-task", daemon=True).start()

    def toast(self, text, seconds=7.0):
        """Show a message in the status bar that the telemetry tick will not overwrite for a few seconds."""
        self._toast, self._toast_until = text, time.monotonic() + seconds
        if getattr(self, "status", None) is not None:
            self.set_text(self.status, text)
        LOG.info("notice: %s", text)

    def dialog(self, title, body, buttons, entry=None, initial=None):
        """A small modal window (GTK-version independent: no AlertDialog, which needs 4.10).
        buttons: [(label, css_or_None, callback)]; callback gets the entry text (or None). Returns the window.
        entry: None, "password", or "text" (a plain Gtk.Entry, for names)."""
        Gtk = self.Gtk
        win = Gtk.Window(title=title, modal=True, resizable=False)
        win.set_transient_for(self.window)
        win.add_css_class("ic-window")
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        for side in ("top", "bottom", "start", "end"):
            getattr(box, f"set_margin_{side}")(18)
        box.append(self.label(title, "ic-section"))
        body_label = self.label(body, "ic-muted", wrap=True)
        body_label.set_max_width_chars(52)
        box.append(body_label)
        field = None
        if entry == "password":
            field = Gtk.PasswordEntry()
            field.set_show_peek_icon(True)
            box.append(field)
        elif entry == "text":
            field = Gtk.Entry()
            if initial:
                field.set_text(str(initial))
            box.append(field)
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        row.set_halign(Gtk.Align.END)
        for label, css, callback in buttons:
            button = Gtk.Button(label=label)
            if css:
                button.add_css_class(css)

            def clicked(_b, cb=callback):
                text = field.get_text() if field is not None else None
                win.close()
                if cb is not None:
                    cb(text)
            button.connect("clicked", clicked)
            row.append(button)
        box.append(row)
        win.set_child(box)
        if field is not None:
            field.connect("activate", lambda *_: [b for b in [row.get_last_child()] if b][0].emit("clicked"))
        win.present()
        return win

    def confirm(self, title, body, action_label, then, destructive=False):
        """Confirmation for anything that changes or removes data."""
        self.dialog(title, body, [("Cancel", None, None),
                                  (action_label, "ic-danger" if destructive else "ic-primary", lambda _t: then())])

    # ------------------------------------------------------------------ #
    # authenticated changes (hardware + USB trust)
    #
    # Every change goes through ironclad_core's audited plan system: the plan is validated
    # as a whole before anything runs, each step is undoable, and the privileged work happens
    # in ironclad-helper. This window never runs as root.
    # ------------------------------------------------------------------ #
    def run_plan(self, plan, then=None, scope="apply", confirm=None, reason="change this protection"):
        """Confirm (optionally), authenticate, then run *plan* in a worker.

        confirm: None, or (title, body, action_label, destructive) shown BEFORE authentication.
        then:    called with the result dict after the plan ran (ok True/False).
        Never blocks the UI; one plan runs at a time.
        """
        if not plan:
            self.toast("Nothing to change.")
            return
        if self._plan_busy:
            self.toast("Another change is still running. Wait for it to finish.")
            return

        def go():
            self._plan_busy = True
            self.toast("Waiting for system authorization…", 30.0)

            def work():
                import ironclad_core as core
                return core.PrivilegeBroker().apply(plan, scope)

            def done(result, error):
                self._plan_busy = False
                if error or not isinstance(result, dict):
                    self.toast(f"The change could not run: {error}")
                    LOG.error("plan failed: %s", error)
                    return
                if result.get("cancelled"):
                    self.toast("Authorization cancelled. Nothing was changed.")
                elif result.get("auth_failed"):
                    self.toast("Not confirmed: incorrect password. Nothing was changed.")
                elif result.get("ok"):
                    warnings = result.get("warnings") or []
                    self.toast(f"Done ({len(result.get('steps') or [])} step(s))."
                               + (f" {len(warnings)} warning(s)." if warnings else ""), 9.0)
                    for line in (result.get("steps") or [])[:12]:
                        LOG.info("plan step: %s", line)
                    for line in warnings[:8]:
                        LOG.warning("plan warning: %s", line)
                else:
                    self.toast(f"Not applied: {result.get('error')} (changes were rolled back)", 12.0)
                if then is not None:
                    try:
                        then(result)
                    except Exception:
                        LOG.exception("plan callback failed")
            self.run_bg(work, done)

        def confirmed():
            # Authentication always follows the confirmation: the dialog is not a substitute
            # for proving it is you, and the helper re-checks with polkit anyway.
            self.require_auth(reason, go)

        if confirm is not None:
            title, body, label, destructive = confirm
            self.confirm(title, body, label, confirmed, destructive=destructive)
        else:
            self.require_auth(reason, go)

    def require_auth(self, reason, then):
        """Confirm identity before a security action, exactly as the Tk app does: fingerprint / polkit if
        available, else password. Detection can run subprocesses (up to 5 s), so it happens in a worker."""
        def detect():
            import ironclad_core as core
            import ironclad_guard as guard
            broker = core.PrivilegeBroker()
            method = guard.auth_method(broker)
            ok = guard.run_auth(method, broker) if method in ("root", "polkit", "fingerprint") else None
            return guard, method, ok

        def by_password(guard):
            def verify(pw):
                if pw is None or pw == "":
                    self.toast("Authentication cancelled.")
                    return
                self.run_bg(lambda: guard.verify_password(pw),
                            lambda ok, err: then() if ok and not err else self.toast(
                                "Not confirmed: incorrect password (or this account has no sudo rights)."))
            self.dialog("Confirm it is you", f"Enter your password to {reason}.",
                        [("Cancel", None, None), ("Confirm", "ic-primary", verify)], entry="password")

        def finished(result, error):
            if error or result is None:
                self.toast(f"Authentication could not start: {error}")
                return
            guard, method, ok = result
            if ok:
                then()
            elif method == "password" or (method == "fingerprint" and ok is False):
                by_password(guard)
            else:
                self.toast("Not confirmed: identity was not verified.")
        if reason:
            self.toast("Waiting for fingerprint / system authentication…", 25.0)
        self.run_bg(detect, finished)

    def has_icon(self, name):
        """Icon availability is checked once per name; a missing icon is skipped instead of showing a placeholder."""
        if name not in self._icons_checked:
            try:
                theme = self.Gtk.IconTheme.get_for_display(self.Gdk.Display.get_default())
                self._icons_checked[name] = bool(theme.has_icon(name))
            except Exception:
                self._icons_checked[name] = False
        return self._icons_checked[name]

    def first_icon(self, names):
        """The first icon name the current theme has, or None (a missing icon is skipped, never a placeholder)."""
        for name in names:
            if self.has_icon(name):
                return name
        return None

    def skeleton(self, lines=3):
        """Placeholder shown while a background probe runs. Modern: grey bars (pulse only if animations
        are on). Minimal: a plain text line, which is the cheapest thing to draw."""
        Gtk = self.Gtk
        if self.mode == self._uicore.MINIMAL:
            return self.label("Loading…", "ic-muted")
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        animate = self.animations_on()
        for i in range(lines):
            bar = Gtk.Box()
            bar.add_css_class("ic-skel")
            bar.set_size_request(120 if i == lines - 1 else -1, 12)
            bar.set_hexpand(i != lines - 1)
            bar.set_halign(Gtk.Align.START if i == lines - 1 else Gtk.Align.FILL)
            if animate:
                bar.add_css_class("ic-skel-shimmer")
            box.append(bar)
        try:
            box.update_property([Gtk.AccessibleProperty.LABEL], ["Loading"])
        except Exception:
            pass
        return box

    def label(self, text, css=None, wrap=False, selectable=False):
        label = self.Gtk.Label(label=text)
        label.set_xalign(0)
        if wrap:
            label.set_wrap(True)
        if selectable:
            label.set_selectable(True)
        for name in (css or "").split():
            label.add_css_class(name)
        return label

    def make_graph(self, title, key_names, suffix="%", series=1, colors=None, spark=False, height=None):
        pol = self.policy
        graph = HistoryGraph(self.Gtk, title, suffix, limit=pol.history_points, series=series,
                             height=height or (44 if spark else pol.graph_height),
                             compact=(self.mode == self._uicore.MINIMAL) and not spark,
                             is_dark=self.is_dark, colors=colors, spark=spark)
        graph.bind([self.history[k] for k in key_names])
        return graph

    def _new_history(self, old):
        size = self.policy.history_points
        keys = ("cpu", "memory", "down", "up", "gpu", "temp", "dread", "dwrite")
        return {k: collections.deque(old[k] if old else (), maxlen=size) for k in keys}

    def set_pref(self, key, value, apply=False):
        candidate = dict(self.prefs, **{key: value})
        self.prefs = self._uicore.sanitize_prefs(candidate)
        if self.persist:
            self._uicore.save_prefs(self.prefs)
        if apply:
            self.GLib.idle_add(self._apply_appearance)

    def set_mode(self, mode):
        """Switch Modern/Minimal. Deferred to idle so a widget never destroys itself mid-signal."""
        if mode not in self._uicore.MODES or mode == self.prefs["ui_mode"]:
            return
        LOG.info("UI mode -> %s", mode)
        self.set_pref("ui_mode", mode)
        self.GLib.idle_add(self._apply_mode)

    # ------------------------------------------------------------------ #
    # appearance
    # ------------------------------------------------------------------ #
    def _init_adw(self):
        """libadwaita is only loaded in Modern mode (it costs memory; Minimal never needs it)."""
        if self.adw is not None or self.mode == self._uicore.MINIMAL:
            return
        try:
            import gi
            gi.require_version("Adw", "1")
            from gi.repository import Adw
            Adw.init()
            self.adw = Adw
            self.adw_version = f"{Adw.get_major_version()}.{Adw.get_minor_version()}.{Adw.get_micro_version()}"
            Adw.StyleManager.get_default().connect("notify::dark", lambda *_: self._apply_appearance())
        except (ImportError, ValueError) as exc:
            LOG.info("libadwaita unavailable (%s); using plain GTK4 styling", exc)

    def _resolve_dark(self):
        theme = self.prefs["theme"]
        if self.adw is not None:
            manager = self.adw.StyleManager.get_default()
            manager.set_color_scheme({"dark": self.adw.ColorScheme.FORCE_DARK,
                                      "light": self.adw.ColorScheme.FORCE_LIGHT}.get(
                                          theme, self.adw.ColorScheme.DEFAULT))
            return bool(manager.get_dark())
        settings = self.Gtk.Settings.get_default()
        if theme == "system":
            return bool(settings.get_property("gtk-application-prefer-dark-theme")) if settings else True
        if settings:
            settings.set_property("gtk-application-prefer-dark-theme", theme == "dark")
        return theme == "dark"

    def _apply_appearance(self):
        if self._closed or self.window is None:
            return False
        try:
            self._dark = self._resolve_dark()
        except Exception:
            # Theme detection is cosmetic: fall back to dark and keep the app running.
            LOG.exception("could not resolve light/dark preference; using dark")
            self._dark = True
        animations = self.animations_on() and self.policy.page_transitions
        css = self._theme.build_css(self.mode, self._dark, animations)
        if self._provider is None:
            self._provider = self.Gtk.CssProvider()
            display = self.Gdk.Display.get_default()
            if display:
                self.Gtk.StyleContext.add_provider_for_display(
                    display, self._provider, self.Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        if hasattr(self._provider, "load_from_string"):
            self._provider.load_from_string(css)
        else:                                                   # GTK < 4.12
            self._provider.load_from_data(css.encode("utf-8"))
        self._layout()
        if animations:
            self.stack.set_transition_type(self.Gtk.StackTransitionType.CROSSFADE)
            self.stack.set_transition_duration(self.policy.transition_ms or 150)
        else:
            self.stack.set_transition_type(self.Gtk.StackTransitionType.NONE)
        self._sync_animation_switch()
        self._sync_pill()
        for _page, scrolled in self._pages.values():
            scrolled.queue_draw()
        return False

    def _sync_animation_switch(self):
        """Keep the sidebar switch in step with the preference, mode and desktop setting."""
        switch = self._anim_switch
        if switch is None:
            return
        enabled, reason = self._uicore.animations_effective(self.prefs, self.mode, self.system_animations_enabled())
        minimal = self.mode == self._uicore.MINIMAL
        self._anim_switch.handler_block(self._anim_handler)
        try:
            switch.set_active(bool(self.prefs["animations"]) and not minimal)
        finally:
            self._anim_switch.handler_unblock(self._anim_handler)
        switch.set_sensitive(not minimal)
        switch.set_tooltip_text("Animations are on." if enabled else
                                f"Animations are off: {reason}.")

    def _on_animation_switch(self, switch, _param):
        self.set_pref("animations", bool(switch.get_active()), apply=True)

    def _apply_mode(self):
        """Apply a mode change without touching anything outside this window."""
        if self._closed:
            return False
        self.telemetry.set_interval(self.policy.refresh_seconds)   # same sampler, new rate
        self.history = self._new_history(self.history)
        self._init_adw()
        self._apply_appearance()
        self._sync_animation_switch()
        keep = self.current_id
        for pid in list(self._pages):                               # layouts differ per mode
            self._release_page(pid)
        self.current_id = None
        self._schedule_tick()
        self._hide_banner()
        self.show_page(keep or self.registry[0].id)
        return False

    # ------------------------------------------------------------------ #
    # window construction
    # ------------------------------------------------------------------ #
    def activate(self, gtk_app):
        if self.window is not None:                # second launch: just raise the window
            self.window.present()
            return
        Gtk = self.Gtk
        self._probe_display()
        self._init_adw()
        self.window = Gtk.ApplicationWindow(application=gtk_app, title="IRONCLAD")
        self.window.add_css_class("ic-window")
        if self.size:
            self.window.set_default_size(*self.size)
        else:
            self.window.set_default_size(1180 if self.mode == self._uicore.MODERN else 960,
                                         800 if self.mode == self._uicore.MODERN else 620)
        # Gdk.Surface "layout" fires on every real size change (notify::default-width does not).
        self.window.connect("realize", self._on_realize)
        try:   # GTK >= 4.12: 'suspended' is true while the window is minimised or fully hidden
            self.window.connect("notify::suspended", lambda w, _p: self._set_suspended(bool(w.get_property("suspended"))))
        except Exception:
            LOG.info("GtkWindow:suspended is not available; minimise detection uses the surface state only")
        self._add_shortcuts()
        outer = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=0)
        self.window.set_child(outer)

        self.sidebar = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        self.sidebar.add_css_class("ic-sidebar")
        self.sidebar.set_hexpand(False)      # explicit: a hexpand child must not make the sidebar grow
        brand = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        brand.add_css_class("ic-brandrow")
        import ironclad_widgets
        logo = ironclad_widgets.ShieldArt(Gtk, self.is_dark, 26, 32, state="brand")
        self._logo = logo
        if logo.available:
            brand.append(logo.area)
        self._brand_label = self.label("IRONCLAD", "ic-brand")
        brand.append(self._brand_label)
        self.sidebar.append(brand)
        self._nav_labels = []
        self.nav = Gtk.ListBox()
        self.nav.add_css_class("ic-nav")
        self.nav.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self.nav.set_header_func(self._nav_header)
        for cls in self.registry:
            row = Gtk.ListBoxRow()
            row.set_child(self._nav_content(cls))
            row.ic_page_id = cls.id
            try:
                row.update_property([Gtk.AccessibleProperty.LABEL], [f"{cls.group.title()}: {cls.title}"])
            except Exception:
                pass
            self.nav.append(row)
            self._rows[cls.id] = row
        self.nav.connect("row-selected", self._on_row_selected)
        scroller = Gtk.ScrolledWindow()
        scroller.set_vexpand(True)
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroller.set_child(self.nav)
        self.sidebar.append(scroller)
        foot = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        foot.add_css_class("ic-sidebar-foot")
        anim_label = self.label("Animations", "ic-muted")
        anim_label.set_hexpand(True)
        self._nav_labels.append(anim_label)
        foot.append(anim_label)
        self._anim_switch = Gtk.Switch()
        self._anim_switch.set_valign(Gtk.Align.CENTER)
        try:
            self._anim_switch.update_property([Gtk.AccessibleProperty.LABEL], ["Animations"])
        except Exception:
            pass
        self._anim_handler = self._anim_switch.connect("notify::active", self._on_animation_switch)
        foot.append(self._anim_switch)
        self.sidebar.append(foot)
        outer.append(self.sidebar)

        right = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        right.set_hexpand(True)
        right.append(self._build_header())
        self.banner_slot = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        right.append(self.banner_slot)
        self.stack = Gtk.Stack()
        self.stack.set_vexpand(True)
        right.append(self.stack)
        self.status = self.label("Starting telemetry…", "ic-muted ic-status")
        right.append(self.status)
        outer.append(right)

        self._apply_appearance()
        self.window.present()
        self._maybe_show_banner()
        try:
            self.telemetry.start()
        except Exception as exc:
            LOG.exception("telemetry could not start")
            self.status.set_text(f"Telemetry could not start: {type(exc).__name__}: {exc}")
        self._schedule_tick()
        # One background services check shortly after startup so Overview/Health have an answer.
        self.GLib.timeout_add(1500, lambda: (self.health.refresh(lambda *_: None), False)[1])
        start = self.page_override if self.page_override in self._rows else self.registry[0].id
        self.nav.select_row(self._rows[start])

    # Tried in order when the desktop's icon theme does not ship the preferred sidebar icon.
    ICON_FALLBACKS = {
        "utilities-system-monitor-symbolic": ("org.gnome.SystemMonitor-symbolic", "speedometer-symbolic",
                                              "power-profile-performance-symbolic", "view-continuous-symbolic"),
        "emblem-ok-symbolic": ("emblem-default-symbolic", "object-select-symbolic", "dialog-ok-symbolic",
                               "security-high-symbolic", "starred-symbolic"),
    }
    COMPACT_BELOW = 760          # px: narrower windows get an icon-only sidebar
    MEDIUM_BELOW = 1000          # px: medium windows get a slimmer sidebar

    def _layout(self, width=None):
        """Responsive tweak: slimmer sidebar in narrow windows. Cheap; runs only on resize."""
        if self.window is None or self._closed:
            return
        width = width or self.window.get_width() or self.window.get_default_size()[0]
        side = self.policy.sidebar_width
        narrow = bool(width and width < self.COMPACT_BELOW)
        icon_only = narrow and getattr(self, "_nav_icon_rows", False)
        if icon_only:
            side = 64                                   # icons only
        elif width and width < self.MEDIUM_BELOW:
            side = min(side, 190)
        if icon_only != getattr(self, "_icon_only", None):
            self._icon_only = icon_only
            for label in self._nav_labels:
                label.set_visible(not icon_only)
            self._brand_label.set_visible(not icon_only)
        self.sidebar.set_size_request(side, -1)
        if narrow != getattr(self, "_narrow", None):          # toggle only when it changes
            self._narrow = narrow
            (self.window.add_css_class if narrow else self.window.remove_css_class)("ic-narrow")

    def _on_realize(self, window):
        surface = window.get_surface()
        surface.connect("layout", lambda _s, width, _h: self._layout(width))
        try:                                    # minimise detection that also works on X11
            surface.connect("notify::state", self._on_surface_state)
        except Exception:
            LOG.info("surface state notifications unavailable")

    def _on_surface_state(self, surface, _param):
        try:
            minimized = bool(surface.get_state() & self.Gdk.ToplevelState.MINIMIZED)
        except Exception:
            return
        self._set_suspended(minimized)

    def _set_suspended(self, suspended):
        """Minimised or hidden: stop sampling and ticking. Resume (and refresh once) when shown again.
        Security monitoring is a separate process and is unaffected."""
        if self._closed or suspended == self._suspended:
            return
        self._suspended = suspended
        LOG.info("window %s: telemetry %s", "hidden" if suspended else "visible", "paused" if suspended else "resumed")
        if suspended:
            self.telemetry.pause()
            if self._tick_source is not None:
                self.GLib.source_remove(self._tick_source)
                self._tick_source = None
        else:
            self.telemetry.resume()
            self._schedule_tick()
            self._update_current(self.telemetry.latest())

    def _nav_content(self, cls):
        """Sidebar entry: a symbolic icon (when the icon theme has it) and the label. Narrow windows hide the
        label and keep the icon, so the sidebar stays usable at any width."""
        Gtk = self.Gtk
        icon = getattr(cls, "icon", "")
        label = self.label(cls.title)
        self._nav_labels.append(label)
        if icon and not self.has_icon(icon):
            for alt in self.ICON_FALLBACKS.get(icon, ()) + ("applications-system-symbolic", "text-x-generic-symbolic"):
                if self.has_icon(alt):
                    icon = alt
                    break
        if icon and self.has_icon(icon):
            box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            image = Gtk.Image.new_from_icon_name(icon)
            image.add_css_class("ic-nav-icon")
            box.append(image)
            box.append(label)
            box._ic_has_icon = True
            self._nav_icon_rows = True
            box.set_tooltip_text(cls.title)
            return box
        return label

    # ---- header: page title, subtitle and the Modern | Minimal switch ------------------------------------
    def _build_header(self):
        Gtk = self.Gtk
        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        bar.add_css_class("ic-header")
        text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        text.set_hexpand(True)
        text.set_valign(Gtk.Align.CENTER)
        self._h_title = self.label("", "ic-page-title")
        self._h_sub = self.label("", "ic-page-sub", wrap=True)
        text.append(self._h_title)
        text.append(self._h_sub)
        bar.append(text)
        pill = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=0)
        pill.add_css_class("ic-pill")
        pill.set_valign(Gtk.Align.CENTER)
        self._pill = {}
        for mode, name in ((self._uicore.MODERN, "Modern"), (self._uicore.MINIMAL, "Minimal")):
            button = Gtk.Button(label=name)
            button.set_focus_on_click(False)
            button.set_tooltip_text(f"Switch to {name} mode. The security engine and your settings are not affected.")
            button.connect("clicked", lambda _b, m=mode: self.set_mode(m))
            try:
                button.update_property([Gtk.AccessibleProperty.LABEL], [f"{name} mode"])
            except Exception:
                pass
            pill.append(button)
            self._pill[mode] = button
        bar.append(pill)
        return bar

    def _sync_pill(self):
        for mode, button in getattr(self, "_pill", {}).items():
            on = mode == self.mode
            (button.add_css_class if on else button.remove_css_class)("ic-pill-on")

    def set_header(self, title, subtitle=""):
        self.set_text(self._h_title, title)
        self.set_text(self._h_sub, subtitle)
        self._h_sub.set_visible(bool(subtitle))

    def set_subtitle(self, subtitle):
        """Pages with a live status line (Overview) call this; unchanged text costs nothing."""
        self.set_text(self._h_sub, subtitle)
        self._h_sub.set_visible(bool(subtitle))

    def _add_shortcuts(self):
        """Ctrl+Q quits; Ctrl+PageUp / Ctrl+PageDown move through the pages."""
        Gtk = self.Gtk
        controller = Gtk.ShortcutController()
        controller.set_scope(Gtk.ShortcutScope.GLOBAL)

        def add(trigger, func):
            controller.add_shortcut(Gtk.Shortcut.new(Gtk.ShortcutTrigger.parse_string(trigger),
                                                     Gtk.CallbackAction.new(lambda *_: (func(), True)[1])))
        add("<Primary>q", lambda: self.window.close())
        add("<Primary>Page_Down", lambda: self._step_page(1))
        add("<Primary>Page_Up", lambda: self._step_page(-1))
        add("<Primary>comma", lambda: self.show_page("preferences") if "preferences" in self._rows else None)
        self.window.add_controller(controller)

    def _step_page(self, delta):
        ids = [c.id for c in self.registry]
        if self.current_id in ids:
            self.show_page(ids[(ids.index(self.current_id) + delta) % len(ids)])

    def _probe_display(self):
        screen = None
        try:
            monitors = self.Gdk.Display.get_default().get_monitors()
            geometry = monitors.get_item(0).get_geometry()
            screen = (geometry.width, geometry.height)
        except Exception:
            pass
        self.recommendation = self._uicore.probe_system(screen)

    def _nav_header(self, row, before):
        """A thin rule between groups (no group captions: the reference design has none)."""
        group = next((c.group for c in self.registry if c.id == row.ic_page_id), "")
        prev = next((c.group for c in self.registry if before is not None and c.id == before.ic_page_id), None)
        if before is not None and group != prev:
            rule = self.Gtk.Box()
            rule.add_css_class("ic-navsep")
            row.set_header(rule)
        else:
            row.set_header(None)

    def _maybe_show_banner(self):
        uc = self._uicore
        if (self.mode == uc.MODERN and self.recommendation["mode"] == uc.MINIMAL
                and not self.prefs["recommendation_dismissed"]):
            Gtk = self.Gtk
            box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            box.add_css_class("ic-banner")
            box.set_margin_top(8); box.set_margin_start(8); box.set_margin_end(8)
            text = ("This computer looks resource-constrained (" + "; ".join(self.recommendation["reasons"])
                    + "). Minimal mode uses less memory and CPU.")
            box.append(self.label(text, wrap=True))
            switch = Gtk.Button(label="Switch to Minimal")
            switch.connect("clicked", lambda *_: self.set_mode(uc.MINIMAL))
            keep = Gtk.Button(label="Keep Modern")
            keep.connect("clicked", lambda *_: (self.set_pref("recommendation_dismissed", True), self._hide_banner()))
            for b in (switch, keep):
                b.set_valign(Gtk.Align.CENTER)
                box.append(b)
            self.banner = box
            self.banner_slot.append(box)

    def _hide_banner(self):
        if self.banner is not None:
            self.banner_slot.remove(self.banner)
            self.banner = None

    # ------------------------------------------------------------------ #
    # pages
    # ------------------------------------------------------------------ #
    def _on_row_selected(self, _box, row):
        if row is not None:
            self.show_page(row.ic_page_id)

    def _build_page(self, pid):
        cls = next(c for c in self.registry if c.id == pid)
        try:
            page = cls(self)
            widget = page.build()
        except Exception as exc:
            # A broken page must not take the window (or the backend) down with it.
            LOG.exception("page %s failed to build", pid)
            page = self._pages_mod.ErrorPage(self, cls, exc)
            widget = page.build()
        Gtk = self.Gtk
        scrolled = Gtk.ScrolledWindow()
        scrolled.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scrolled.set_child(widget)
        self.stack.add_named(scrolled, pid)
        self._pages[pid] = (page, scrolled)
        return page

    def _evict(self):
        """Keep at most policy.max_cached_pages pages; release least recently shown (never the current)."""
        limit = max(1, self.policy.max_cached_pages)
        for pid in list(self._lru):
            if len(self._pages) <= limit:
                break
            if pid != self.current_id and pid in self._pages:
                self._release_page(pid)

    def _release_page(self, pid):
        entry = self._pages.pop(pid, None)
        if pid in self._lru:
            self._lru.remove(pid)
        if entry is None:
            return
        page, scrolled = entry
        try:
            page.on_hide()
            self.stack.remove(scrolled)
            page.destroy()
        except Exception:
            LOG.exception("releasing page %s failed", pid)

    def show_page(self, pid):
        if pid == self.current_id and pid in self._pages:
            return
        old = self.current_id
        page = self._pages.get(pid, (None,))[0] or self._build_page(pid)
        self.stack.set_visible_child_name(pid)
        if old and old in self._pages:
            try:
                self._pages[old][0].on_hide()
            except Exception:
                LOG.exception("on_hide failed for %s", old)
            if not self.policy.keep_pages_alive:
                self._release_page(old)              # Minimal: one page in memory at a time
        self.current_id = pid
        self.set_header(getattr(page, "header_title", "") or getattr(page, "title", "") or pid, getattr(page, "subtitle", ""))
        if pid in self._lru:
            self._lru.remove(pid)
        self._lru.append(pid)
        self._evict()
        try:
            page.on_show()
        except Exception:
            LOG.exception("on_show failed for %s", pid)
        row = self._rows.get(pid)
        if row is not None and self.nav.get_selected_row() is not row:
            self.nav.select_row(row)
        self._update_current(self.telemetry.latest())

    def _update_current(self, sample):
        entry = self._pages.get(self.current_id)
        if not entry:
            return
        try:
            entry[0].update(sample)
        except Exception as exc:
            key = (self.current_id, type(exc).__name__)
            self._update_errors[key] = self._update_errors.get(key, 0) + 1
            if self._update_errors[key] == 1:            # log the first one with traceback, count the rest
                LOG.exception("page %s update failed", self.current_id)
            self.status.set_text(f"Page update problem: {type(exc).__name__}: {exc}")

    # ------------------------------------------------------------------ #
    # shared telemetry tick (one timer for the whole app)
    # ------------------------------------------------------------------ #
    def _schedule_tick(self):
        if self._tick_source is not None:
            self.GLib.source_remove(self._tick_source)
        self._tick_source = self.GLib.timeout_add(int(self.policy.refresh_seconds * 1000), self._tick)

    def _poll_security(self):
        """Re-read the security state while a page that shows it is visible (worker thread, never on the GTK thread)."""
        entry = self._pages.get(self.current_id)
        if not entry or not getattr(entry[0], "wants_security", False):
            return
        every = 5.0 if self.mode == self._uicore.MODERN else 15.0
        now = time.monotonic()
        if now - self._last_security_poll >= every and not self.security.busy:
            self._last_security_poll = now
            self.security.refresh(lambda *_: None)

    def _tick(self):
        if self._closed:
            return False
        if self._suspended:
            self._tick_source = None
            return False
        try:
            sample = self.telemetry.latest()
            if not sample or not sample.get("telemetry_samples"):
                self.status.set_text("Waiting for first system sample…")
                return True
            if sample["telemetry_samples"] != self._last_sample_count:     # record each sample once
                self._last_sample_count = sample["telemetry_samples"]
                s = self._pages_mod.summarize_sample(sample)
                for key, value in (("cpu", s["cpu_value"]), ("memory", s["mem_value"]),
                                   ("down", s["down_value"]), ("up", s["up_value"]), ("gpu", s["gpu_value"]),
                                   ("temp", s["temp_value"]), ("dread", s["dread_value"]), ("dwrite", s["dwrite_value"])):
                    if value is not None:
                        self.history[key].append(value)
            self._poll_security()
            self._update_current(sample)
            error = sample.get("telemetry_error")
            if time.monotonic() < self._toast_until:
                return True                                    # a recent message stays visible
            self.set_text(self.status,
                f"Telemetry warning: {str(error)[:200]}" if error else
                f"Live · {sample['telemetry_samples']} sample{'s' if sample['telemetry_samples'] != 1 else ''} · {self.policy.refresh_seconds:g} s interval · "
                f"{self.mode.capitalize()} mode")
        except Exception as exc:
            LOG.exception("tick failed")                   # keep the GLib loop alive
            self.status.set_text(f"Dashboard update error: {type(exc).__name__}: {exc}")
        return True

    def shutdown(self):
        if self._closed:
            return
        self._closed = True
        if self._tick_source is not None:
            try:
                self.GLib.source_remove(self._tick_source)
            except Exception:
                pass
        try:
            self.scan_job.stop()               # manual scan only; the background watcher is its own process
        except Exception:
            LOG.exception("scan stop failed")
        for page, _scrolled in list(self._pages.values()):   # cancel tweens/timers pages own (widgets are going away anyway)
            try:
                page.on_hide()
                page.destroy()
            except Exception:
                LOG.exception("page cleanup at shutdown failed")
        self._pages.clear()
        try:
            self.telemetry.stop()
        except Exception:
            LOG.exception("telemetry stop failed")        # must not mask the original exit

    # ------------------------------------------------------------------ #
    # headless self-check (python3 ironclad_gtk.py --smoke)
    # ------------------------------------------------------------------ #
    def _pump(self, seconds=0.0):
        ctx = self.GLib.MainContext.default()
        end = time.monotonic() + seconds
        while True:
            while ctx.pending():
                ctx.iteration(False)
            if time.monotonic() >= end:
                return
            time.sleep(0.02)

    def _smoke_animations(self):
        """Flip the animation preference both ways and confirm the effective state and the sidebar switch follow.
        The user's original value is restored."""
        saved, out = bool(self.prefs["animations"]), {"mode": self.mode}
        try:
            self.set_pref("animations", True, apply=True)
            self._pump(0.2)
            out["on_requested_effective"] = self.animations_on()     # False is legitimate in Minimal or with reduce-motion
            self.set_pref("animations", False, apply=True)
            self._pump(0.2)
            out["off_after_toggle"] = not self.animations_on()
            out["switch_follows_pref"] = not self._anim_switch.get_active()
            out["stack_transition_none"] = self.stack.get_transition_type() == self.Gtk.StackTransitionType.NONE
        finally:
            self.set_pref("animations", saved, apply=True)
            self._pump(0.2)
        return out

    def _smoke_shell(self, original_mode):
        """Header text, the Modern|Minimal pill (state and a real click), and the sidebar separators."""
        out = {}
        self.show_page("overview")
        self._pump(0.3)
        out["header_title"] = self._h_title.get_text()
        out["pill_matches_mode"] = all(btn.has_css_class("ic-pill-on") == (mode == self.mode)
                                       for mode, btn in self._pill.items())
        self._pill[original_mode].emit("clicked")            # the same path a user takes
        self._pump(0.6)
        out["pill_click_switches_mode"] = self.mode == original_mode
        out["pill_matches_mode_after_click"] = all(btn.has_css_class("ic-pill-on") == (mode == self.mode)
                                                   for mode, btn in self._pill.items())
        return out

    def run_smoke(self, gtk_app, started):
        """Visit every page in both modes, check the shared sampler survives the switch, print JSON."""
        report = {"start_mode": self.mode, "startup_seconds": round(time.monotonic() - started, 3)}
        try:
            self._pump(1.2)                                   # let layout and first samples happen
            thread_before = self.telemetry._thread
            samples_before = self.telemetry.latest().get("telemetry_samples", 0)

            def cycle():
                result = {}
                for cls in self.registry:
                    self.show_page(cls.id)
                    self._pump(0.25)
                    page = self._pages[cls.id][0]
                    cache = getattr(page, "_cache", None)       # scanning pages: wait for their worker
                    if cache is not None:
                        deadline = time.monotonic() + 8
                        while cache.data is None and cache.error is None and time.monotonic() < deadline:
                            self._pump(0.1)
                        self._pump(0.1)
                    result[cls.id] = "error" if isinstance(page, self._pages_mod.ErrorPage) else "ok"
                return result

            report["pages"] = cycle()
            report["pages_alive_after_cycle"] = len(self._pages)
            report["rss_kb_after_cycle"] = _rss_kb()
            other = self._uicore.MINIMAL if self.mode == self._uicore.MODERN else self._uicore.MODERN
            self.set_mode(other)
            self._pump(0.5)
            report["switched_to"] = self.mode
            report["pages_after_switch"] = cycle()
            report["pages_alive_after_switch_cycle"] = len(self._pages)
            report["telemetry_thread_unchanged"] = self.telemetry._thread is thread_before and thread_before.is_alive()
            report["telemetry_samples_grew"] = self.telemetry.latest().get("telemetry_samples", 0) >= samples_before
            report["telemetry_interval"] = self.telemetry.interval
            report["animations"] = self._smoke_animations()
            report["shell"] = self._smoke_shell(report["start_mode"])
            report["rss_kb_end"] = _rss_kb()
            report["ok"] = (all(v == "ok" for v in report["pages"].values())
                            and report["animations"]["off_after_toggle"] and report["animations"]["switch_follows_pref"]
                            and all(v == "ok" for v in report["pages_after_switch"].values())
                            and report["telemetry_thread_unchanged"]
                            and report["shell"]["header_title"] == "System overview"
                            and report["shell"]["pill_matches_mode"] and report["shell"]["pill_click_switches_mode"]
                            and report["shell"]["pill_matches_mode_after_click"])
        except Exception as exc:
            LOG.exception("smoke run failed")
            report["ok"] = False
            report["error"] = f"{type(exc).__name__}: {exc}"
        print(json.dumps(report, indent=2))
        self.exit_code = 0 if report.get("ok") else 1
        gtk_app.quit()
        return False


def _rss_kb():
    try:
        with open("/proc/self/status") as stream:
            for line in stream:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return None


def _usb_diagnosis() -> dict:
    """Headless report for --diagnose-usb: devices, trust, lockdown, boot service. No GTK."""
    import ironclad_core as core
    import ironclad_devices as dv
    feature = core.usb_lockdown_feature()
    state = dv.lockdown_state(feature)
    connected = core.enumerate_usb_devices()
    active = core.registry_active(core.registry_load())
    rows = dv.usb_rows(connected, active, active, bool(state.get("locked")))
    return {"lockdown": state,
            "boot_restore": dv.restore_service_state(),
            "hosts": core.usb_root_hub_files(),
            "devices": [{k: v for k, v in r.items() if k != "device"} for r in rows],
            "note": "This report is read-only. IRONCLAD does not change USB state unless you ask it to."}


def _parse_args(argv):
    parser = argparse.ArgumentParser(prog="ironclad_gtk", add_help=True,
                                     description="IRONCLAD GTK4 application (Modern and Minimal modes).")
    parser.add_argument("--mode", choices=("modern", "minimal"),
                        help="start in this mode for this run (not saved)")
    parser.add_argument("--page", help="open this page id first (e.g. hardware, preferences)")
    parser.add_argument("--tab", help="same as --page; accepts the legacy interface's tab names (threat opens the Security Centre)")
    parser.add_argument("--size", metavar="WxH", help="initial window size, e.g. 800x600 (to test responsiveness)")
    parser.add_argument("--recommend", action="store_true",
                        help="print the low-resource recommendation as JSON and exit (no GTK needed)")
    parser.add_argument("--diagnose-fingerprint", action="store_true",
                        help="print what this computer exposes about fingerprint readers as JSON and exit "
                             "(no GTK needed; includes fprintd state and setup commands)")
    parser.add_argument("--diagnose-usb", action="store_true",
                        help="print USB devices, trust state and lockdown state as JSON and exit (no GTK needed)")
    parser.add_argument("--smoke", action="store_true",
                        help="headless self-check: visit every page in both modes, print JSON, exit")
    args, _unknown = parser.parse_known_args(argv)        # --gtk etc. are handled by the caller
    if not args.page and args.tab:
        tab = args.tab.strip().lower()
        args.page = {"threat": "security", "usb": "usb", "privacy": "overview"}.get(tab, tab)
    return args


def main(argv=None):
    args = _parse_args(list(argv or []))
    import ironclad_uicore as uicore
    if args.recommend:
        print(json.dumps(uicore.probe_system(), indent=2))
        return 0
    if args.diagnose_fingerprint:
        import ironclad_bio
        print(json.dumps(ironclad_bio.fingerprint_inventory(), indent=2, default=str))
        return 0
    if args.diagnose_usb:
        print(json.dumps(_usb_diagnosis(), indent=2, default=str))
        return 0
    try:
        Gdk, GLib, Gtk = _load_gtk()
    except GtkUnavailable as exc:
        print(f"IRONCLAD GTK4: {exc}", file=sys.stderr)
        return 2
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        print("IRONCLAD GTK4 needs a graphical session (DISPLAY or WAYLAND_DISPLAY).", file=sys.stderr)
        return 2
    started = time.monotonic()
    _ring, log_file = uicore.setup_logging()
    prefs, _existed = uicore.load_prefs()
    if args.mode:
        prefs["ui_mode"] = args.mode                      # per-run override, never written to disk
    size = None
    if args.size:
        try:
            w, h = (int(x) for x in args.size.lower().split("x"))
            size = (max(320, min(w, 7680)), max(240, min(h, 4320)))
        except ValueError:
            print(f"IRONCLAD GTK4: --size must look like 800x600, got {args.size!r}", file=sys.stderr)
            return 2
    shell = App(Gdk, GLib, Gtk, prefs, persist=not (args.smoke or args.mode or size),
                page_override=args.page, size=size)
    shell.log_file = log_file
    from gi.repository import Gio
    flags = Gio.ApplicationFlags.NON_UNIQUE if args.smoke else Gio.ApplicationFlags.DEFAULT_FLAGS
    app = Gtk.Application(application_id="org.ironclad.ControlCenter", flags=flags)
    app.connect("activate", shell.activate)
    if args.smoke:
        app.connect("activate", lambda gtk_app: GLib.idle_add(shell.run_smoke, gtk_app, started))
    app.connect("shutdown", lambda *_: shell.shutdown())
    try:
        code = app.run(["ironclad"])
    except Exception as exc:
        shell.shutdown()
        print(f"IRONCLAD GTK4 startup failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    return code or shell.exit_code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
