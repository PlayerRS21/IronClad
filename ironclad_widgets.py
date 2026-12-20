#!/usr/bin/env python3
"""Small custom-drawn widgets for the Modern interface (new in v12.15).

* Top half: pure helpers (easing, colours, thresholds). No GTK, unit-tested.
* Bottom half: Cairo widgets. They get ``Gtk`` handed in (like the rest of the GTK
  code) so importing this module never needs GTK or pycairo.

Rules the widgets follow
  - They redraw only when their value or state really changed, and not while
    unmapped (hidden page, minimised window).
  - Easing runs only while a value is travelling, only if animations are enabled,
    and removes its tick callback the moment it arrives. No idle frame clock use.
  - A drawing failure is logged once and never propagates into the GTK main loop.
  - ShieldArt is STATIC by design: it has no animation code path at all.
"""
from __future__ import annotations

import logging
import math
import time
from typing import Callable, Optional, Tuple

LOG = logging.getLogger("ironclad.ui.widgets")

RGB = Tuple[float, float, float]


# =========================================================================== #
# Pure helpers
# =========================================================================== #
def ease_out_cubic(t: float) -> float:
    t = min(1.0, max(0.0, t))
    return 1.0 - (1.0 - t) ** 3


def tween_value(start: float, end: float, elapsed_ms: float, duration_ms: float) -> float:
    """Value between start and end after elapsed_ms. duration <= 0 means 'arrive immediately'."""
    if duration_ms <= 0 or elapsed_ms >= duration_ms:
        return end
    return start + (end - start) * ease_out_cubic(elapsed_ms / duration_ms)


def clamp_fraction(value) -> Optional[float]:
    """0..1 or None for anything that is not a finite number (None = 'no data', drawn honestly as n/a)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if value != value or value in (float("inf"), float("-inf")):
        return None
    return min(1.0, max(0.0, float(value)))


def level_for(fraction: Optional[float], warn: float = 0.75, bad: float = 0.9) -> str:
    """'good' | 'warn' | 'bad' | 'none'. Used for colour AND for the accessible label (not colour alone)."""
    if fraction is None:
        return "none"
    return "bad" if fraction >= bad else "warn" if fraction >= warn else "good"


PALETTE = {
    True:  {"good": (0.31, 0.82, 0.63), "warn": (0.95, 0.76, 0.31), "bad": (1.0, 0.48, 0.48),
            "info": (0.47, 0.71, 1.0), "none": (0.48, 0.54, 0.62), "track": (0.58, 0.64, 0.72), "text": (0.91, 0.93, 0.96)},
    False: {"good": (0.08, 0.47, 0.35), "warn": (0.69, 0.45, 0.0), "bad": (0.70, 0.15, 0.12),
            "info": (0.11, 0.37, 0.77), "none": (0.40, 0.46, 0.54), "track": (0.25, 0.30, 0.38), "text": (0.11, 0.14, 0.19)},
}

# security state -> palette key and the glyph drawn inside the shield (a shape, so colour is never the only cue)
SHIELD_STYLE = {"protected": ("good", "check"), "scanning": ("info", "magnifier"), "warning": ("warn", "exclaim"),
                "threat": ("bad", "cross"), "unknown": ("none", "question")}
LOGO_STYLE = ("info", "check")                   # the IRONCLAD logo in the sidebar: a picture, never a status
SHIELD_LABEL = {"protected": "Protected", "scanning": "Scanning", "warning": "Warning",
                "threat": "Threat detected", "unknown": "Unknown"}


def shield_style(state: str) -> Tuple[str, str]:
    if state == "brand":
        return LOGO_STYLE
    return SHIELD_STYLE.get(state, SHIELD_STYLE["unknown"])


# =========================================================================== #
# Cairo widgets
# =========================================================================== #
class _DrawBase:
    """Shared plumbing: availability check, one-time error logging, label for screen readers."""

    def __init__(self, Gtk, is_dark: Callable[[], bool], name: str):
        self.Gtk, self.is_dark, self.name = Gtk, is_dark, name
        self._failed = False
        try:
            import cairo  # noqa: F401
            self.available = True
        except ImportError:
            self.available = False
        self.area = Gtk.DrawingArea()
        self.area.set_hexpand(False)

    def _label(self, text: str) -> None:
        try:                                    # cosmetic; failure must not matter
            self.area.update_property([self.Gtk.AccessibleProperty.LABEL], [text])
        except Exception:
            pass

    def _safe_draw(self, impl, cr, w, h):
        try:
            impl(cr, w, h)
        except Exception as exc:
            if not self._failed:
                self._failed = True
                LOG.error("widget %r cannot be drawn: %s: %s", self.name, type(exc).__name__, exc)

    def _redraw(self):
        mapped = getattr(self.area, "get_mapped", None)
        if mapped is None or mapped():          # unmapped (hidden page / minimised) widgets are not redrawn
            self.area.queue_draw()


class Gauge(_DrawBase):
    """A ring gauge. ``set_value(fraction|None, text, caption)``; None = no data (dashed ring, 'n/a')."""

    def __init__(self, Gtk, is_dark, title: str, size: int = 96, tween_ms: Callable[[], int] = lambda: 0,
                 invert: bool = False):
        super().__init__(Gtk, is_dark, f"gauge:{title}")
        # invert=True: a LOW value is the bad one (battery charge)
        self.title, self.size, self._tween_ms, self.invert = title, size, tween_ms, invert
        self._shown: Optional[float] = None     # fraction currently drawn
        self._target: Optional[float] = None
        self._text, self._caption = "n/a", ""
        self._tick = None
        self._t0 = 0.0
        self._from = 0.0
        self.area.set_content_width(size)
        self.area.set_content_height(size)
        self.area.set_halign(Gtk.Align.CENTER)
        if self.available:
            self.area.set_draw_func(lambda _a, cr, w, h: self._safe_draw(self._draw, cr, w, h))
        self._label(f"{title}: no data")

    def set_value(self, fraction, text: str, caption: str = "") -> None:
        frac = clamp_fraction(fraction)
        if frac == self._target and text == self._text and caption == self._caption:
            return                                  # nothing changed: no redraw, no tween
        self._target, self._text, self._caption = frac, text, caption
        self._label(f"{self.title}: {text}" + (f", {caption}" if caption else ""))
        duration = self._tween_ms()
        if frac is None or self._shown is None or duration <= 0 or abs(frac - self._shown) < 0.004:
            self._stop_tween()
            self._shown = frac
            self._redraw()
            return
        self._from, self._t0 = self._shown, time.monotonic()
        if self._tick is None:
            self._tick = self.area.add_tick_callback(self._step)

    def _step(self, _widget, _clock):
        duration = self._tween_ms()
        elapsed = (time.monotonic() - self._t0) * 1000.0
        if self._target is None or duration <= 0 or elapsed >= duration:
            self._shown, self._tick = self._target, None
            self._redraw()
            return False                            # remove the tick callback: idle again
        self._shown = tween_value(self._from, self._target, elapsed, duration)
        self._redraw()
        return True

    def _stop_tween(self):
        if self._tick is not None:
            try:
                self.area.remove_tick_callback(self._tick)
            except Exception:
                pass
            self._tick = None

    def destroy(self):
        self._stop_tween()

    def _draw(self, cr, w, h):
        pal = PALETTE[bool(self.is_dark())]
        cx, cy = w / 2.0, h / 2.0
        radius = min(w, h) / 2.0 - 8.0
        width = max(5.0, radius * 0.16)
        cr.set_line_width(width)
        cr.set_line_cap(1)                          # round
        cr.set_source_rgba(*pal["track"], 0.22)
        cr.arc(cx, cy, radius, 0, 2 * math.pi)
        cr.stroke()
        frac = self._shown
        if frac is None:
            cr.set_dash([4.0, 6.0])
            cr.set_source_rgba(*pal["none"], 0.7)
            cr.arc(cx, cy, radius, 0, 2 * math.pi)
            cr.stroke()
            cr.set_dash([])
        elif frac > 0.0:
            cr.set_source_rgb(*pal[level_for(1.0 - frac if self.invert else frac)])
            start = -math.pi / 2
            cr.arc(cx, cy, radius, start, start + 2 * math.pi * max(frac, 0.015))
            cr.stroke()
        cr.set_source_rgb(*pal["text"])
        cr.select_font_face("Sans", 0, 1)
        cr.set_font_size(radius * 0.52)
        ext = cr.text_extents(self._text)
        cr.move_to(cx - ext.width / 2 - ext.x_bearing, cy + (ext.height / 2 if not self._caption else 0) - (0 if not self._caption else 1))
        cr.show_text(self._text)
        if self._caption:
            cr.select_font_face("Sans", 0, 0)
            cr.set_font_size(max(9.0, radius * 0.24))
            cr.set_source_rgba(*pal["text"], 0.65)
            ext = cr.text_extents(self._caption)
            cr.move_to(cx - ext.width / 2 - ext.x_bearing, cy + radius * 0.42)
            cr.show_text(self._caption)


class ShieldArt(_DrawBase):
    """The Security Centre illustration. STATIC: drawn once per state change, never animated.

    Shape cue per state (so colour is not the only signal): check = protected,
    magnifier = scanning, exclamation = warning, cross = threat, question mark = unknown.
    """

    def __init__(self, Gtk, is_dark, width: int = 132, height: int = 158, state: str = "unknown"):
        super().__init__(Gtk, is_dark, "shield")
        self.state = state if (state in SHIELD_STYLE or state == "brand") else "unknown"
        self.area.set_content_width(width)
        self.area.set_content_height(height)
        self.area.set_halign(Gtk.Align.CENTER)
        if self.available:
            self.area.set_draw_func(lambda _a, cr, w, h: self._safe_draw(self._draw, cr, w, h))
        self._label("IRONCLAD" if self.state == "brand" else "Security status: Unknown")

    def set_state(self, state: str) -> None:
        state = state if state in SHIELD_STYLE else "unknown"
        if state == self.state:
            return
        self.state = state
        self._label(f"Security status: {SHIELD_LABEL[state]}")
        self._redraw()

    def _draw(self, cr, w, h):
        import cairo
        pal = PALETTE[bool(self.is_dark())]
        key, glyph = shield_style(self.state)
        base = pal[key]
        scale = min(w / 100.0, h / 120.0)
        cr.translate((w - 100.0 * scale) / 2.0, (h - 120.0 * scale) / 2.0)
        cr.scale(scale, scale)

        def outline():
            cr.move_to(50, 4)
            cr.curve_to(62, 12, 78, 16, 92, 16)
            cr.curve_to(92, 62, 80, 98, 50, 116)
            cr.curve_to(20, 98, 8, 62, 8, 16)
            cr.curve_to(22, 16, 38, 12, 50, 4)
            cr.close_path()
        outline()
        grad = cairo.LinearGradient(0, 0, 0, 120)
        lift = 0.16 if self.is_dark() else 0.10
        grad.add_color_stop_rgba(0, min(1.0, base[0] + lift), min(1.0, base[1] + lift), min(1.0, base[2] + lift), 0.95)
        grad.add_color_stop_rgba(1, base[0], base[1], base[2], 0.78)
        cr.set_source(grad)
        cr.fill_preserve()
        cr.set_source_rgba(*base, 1.0)
        cr.set_line_width(3.0)
        cr.set_line_join(1)
        cr.stroke()
        # inner rim for depth (one thin stroke: no blur, no shadow)
        cr.save()
        cr.translate(50, 60)
        cr.scale(0.86, 0.86)
        cr.translate(-50, -60)
        outline()
        cr.set_source_rgba(1, 1, 1, 0.22)
        cr.set_line_width(1.2)
        cr.stroke()
        cr.restore()
        # glyph, white on the shield
        cr.set_source_rgba(1, 1, 1, 0.96)
        cr.set_line_width(8.0)
        cr.set_line_cap(1)
        cr.set_line_join(1)
        if glyph == "check":
            cr.move_to(32, 60); cr.line_to(45, 74); cr.line_to(70, 44); cr.stroke()
        elif glyph == "exclaim":
            cr.move_to(50, 38); cr.line_to(50, 68); cr.stroke()
            cr.arc(50, 86, 4.6, 0, 2 * math.pi); cr.fill()
        elif glyph == "cross":
            cr.move_to(36, 46); cr.line_to(64, 76); cr.stroke()
            cr.move_to(64, 46); cr.line_to(36, 76); cr.stroke()
        elif glyph == "magnifier":
            cr.set_line_width(6.5)
            cr.arc(47, 56, 15, 0, 2 * math.pi); cr.stroke()
            cr.move_to(58, 67); cr.line_to(71, 80); cr.stroke()
        else:                                        # question mark
            cr.select_font_face("Sans", 0, 1)
            cr.set_font_size(58)
            ext = cr.text_extents("?")
            cr.move_to(50 - ext.width / 2 - ext.x_bearing, 60 + ext.height / 2)
            cr.show_text("?")
