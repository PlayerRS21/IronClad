#!/usr/bin/env python3
"""CSS for the IRONCLAD GTK application. Pure string building, no GTK import.

Modern  : refined cards with ONE very light top-down gradient, a restrained accent,
          rounded corners, status chips. Motion (hover fades, skeleton pulse) is
          emitted only when ``animations`` is true. No blur and no box-shadow:
          they force extra compositing and are the first thing that hurts on
          integrated graphics.
Minimal : flat surfaces, 1px borders, 2px corners, NO gradients, shadows, blur,
          transitions or keyframes. Enforced by a unit test on the generated text.

``animations`` is the single switch for everything that moves (see
ironclad_uicore.animations_effective). With it false the CSS contains no
``transition``, ``animation`` or ``@keyframes`` at all.
"""
from __future__ import annotations

from typing import Dict

PALETTES: Dict[str, Dict[str, str]] = {
    "dark": dict(bg="#0a1830", side="#0a1430", card="#0e1d38", border="#1c3358", text="#eaf0fa",
                 muted="#8fa0ba", accent="#6aaeff", sel="#14274a", good="#3fd68f", warn="#f2c14e",
                 bad="#ff7b7b", info="#6aaeff", hair="255,255,255", solid="#2570f0", on_solid="#ffffff"),
    "light": dict(bg="#f3f5f9", side="#e8ecf3", card="#ffffff", border="#d5dbe5", text="#19212d",
                  muted="#566174", accent="#1b5fc4", sel="#d7e6fb", good="#14795a", warn="#8a6100",
                  bad="#b3261e", info="#1b5fc4", hair="0,0,0", solid="#1b62d6", on_solid="#ffffff"),
}

# Minimal + dark: flat, slightly darker navy surfaces (no gradients) so Minimal never looks like a light theme.
MINIMAL_DARK = dict(bg="#0c1424", side="#09101e", card="#111b2f", border="#22314d", muted="#9bacc6", sel="#162a4d")


def _rgb(hex_color: str):
    h = hex_color.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def _rgba(hex_color: str, alpha: float) -> str:
    r, g, b = _rgb(hex_color)
    return f"rgba({r},{g},{b},{alpha})"


def build_css(mode: str, dark: bool, animations: bool = True) -> str:
    minimal = (mode == "minimal")
    p = dict(PALETTES["dark" if dark else "light"])
    if minimal and dark:
        p.update(MINIMAL_DARK)
    radius_card = 2 if minimal else 14
    radius_item = 2 if minimal else 10
    radius_chip = 2 if minimal else 99
    pad_card = 8 if minimal else 16
    pad_nav = "4px 8px" if minimal else "9px 12px"
    font = 12 if minimal else 14
    metric = 16 if minimal else 22
    section = 13 if minimal else 16
    hair = p["hair"]

    css = f"""
window.ic-window {{ background: {p['bg']}; color: {p['text']}; font-size: {font}px; }}
.ic-sidebar {{ background: {p['side']}; padding: {4 if minimal else 14}px {4 if minimal else 10}px; border-right: 1px solid {p['border']}; }}
.ic-brand {{ color: {p['text']}; font-size: {14 if minimal else 18}px; font-weight: 800; padding: {4 if minimal else 8}px 8px {6 if minimal else 14}px; }}
.ic-group {{ color: {p['muted']}; font-size: {10 if minimal else 10}px; font-weight: 700; padding: {6 if minimal else 14}px 8px 3px; }}
list.ic-nav {{ background: transparent; }}
list.ic-nav row {{ color: {p['muted']}; padding: {pad_nav}; border-radius: {radius_item}px; }}
list.ic-nav row:hover {{ background: rgba({hair},0.05); }}
list.ic-nav row:selected {{ background: {p['solid']}; color: {p['on_solid']}; font-weight: 700; }}
list.ic-nav row:selected label {{ color: {p['on_solid']}; }}
list.ic-nav row:selected image {{ color: {p['on_solid']}; opacity: 1; }}
list.ic-nav row:focus-visible {{ outline: 2px solid {p['accent']}; outline-offset: -2px; }}
.ic-nav-icon {{ opacity: 0.85; }}
.ic-sidebar-foot {{ border-top: 1px solid {p['border']}; padding: {4 if minimal else 10}px 6px 2px; }}
.ic-muted {{ color: {p['muted']}; }}
.ic-good {{ color: {p['good']}; font-weight: 700; }}
.ic-warn {{ color: {p['warn']}; font-weight: 700; }}
.ic-bad {{ color: {p['bad']}; font-weight: 700; }}
.ic-info {{ color: {p['info']}; font-weight: 700; }}
.ic-title {{ color: {p['text']}; font-size: {section + (0 if minimal else 6)}px; font-weight: 750; }}
.ic-section {{ color: {p['text']}; font-size: {section}px; font-weight: 700; }}
.ic-metric {{ color: {p['text']}; font-size: {metric}px; font-weight: 750; }}
.ic-caption {{ color: {p['muted']}; font-size: {11 if minimal else 12}px; }}
.ic-card {{ background: {p['card']}; border: 1px solid {p['border']}; border-radius: {radius_card}px; padding: {pad_card}px; }}
.ic-row {{ border-bottom: 1px solid {p['border']}; padding: {2 if minimal else 5}px 0; }}
.ic-banner {{ background: {p['sel']}; border: 1px solid {p['accent']}; border-radius: {radius_item}px; padding: {4 if minimal else 10}px {8 if minimal else 14}px; }}
.ic-mono {{ font-family: monospace; font-size: {11 if minimal else 12}px; }}
label.ic-status {{ border-top: 1px solid {p['border']}; padding: {2 if minimal else 5}px 8px; }}
button {{ border-radius: {radius_item}px; }}
button.ic-primary {{ background: {p['accent']}; color: {'#06101f' if dark else '#ffffff'}; font-weight: 700; }}
button.ic-danger {{ color: {p['bad']}; }}
.ic-chip {{ border-radius: {radius_chip}px; padding: {0 if minimal else 1}px {5 if minimal else 9}px; font-size: {10 if minimal else 11}px; font-weight: 700; border: 1px solid {p['border']}; color: {p['muted']}; }}
.ic-chip-good {{ color: {p['good']}; border-color: {_rgba(p['good'], 0.55)}; background: {_rgba(p['good'], 0.10)}; }}
.ic-chip-warn {{ color: {p['warn']}; border-color: {_rgba(p['warn'], 0.55)}; background: {_rgba(p['warn'], 0.10)}; }}
.ic-chip-bad {{ color: {p['bad']}; border-color: {_rgba(p['bad'], 0.55)}; background: {_rgba(p['bad'], 0.10)}; }}
.ic-chip-info {{ color: {p['info']}; border-color: {_rgba(p['info'], 0.55)}; background: {_rgba(p['info'], 0.10)}; }}
.ic-chip-none {{ color: {p['muted']}; }}
.ic-event {{ background: {p['card']}; border: 1px solid {p['border']}; border-left-width: 4px; border-radius: {radius_item}px; padding: {4 if minimal else 10}px {6 if minimal else 12}px; }}
.ic-sev-critical {{ border-left-color: {p['bad']}; }}
.ic-sev-warning {{ border-left-color: {p['warn']}; }}
.ic-sev-info {{ border-left-color: {p['info']}; }}
.ic-sev-resolved {{ border-left-color: {p['muted']}; }}
.ic-hero {{ background: {p['card']}; border: 1px solid {p['border']}; border-radius: {radius_card}px; padding: {pad_card + (0 if minimal else 6)}px; }}
.ic-hero-good {{ border-color: {_rgba(p['good'], 0.55)}; }}
.ic-hero-warn {{ border-color: {_rgba(p['warn'], 0.6)}; }}
.ic-hero-bad {{ border-color: {_rgba(p['bad'], 0.7)}; }}
.ic-hero-info {{ border-color: {_rgba(p['info'], 0.6)}; }}
.ic-hero-none {{ border-color: {p['border']}; }}
.ic-hero-headline {{ font-size: {16 if minimal else 22}px; font-weight: 800; }}
.ic-skel {{ background: {_rgba(p['muted'], 0.22)}; border-radius: {2 if minimal else 6}px; min-height: {10 if minimal else 12}px; }}
progressbar trough, progressbar progress {{ min-height: {4 if minimal else 6}px; border-radius: {radius_chip}px; }}
.ic-narrow .ic-card {{ padding: {min(pad_card, 10)}px; }}
.ic-narrow .ic-metric {{ font-size: {min(metric, 18)}px; }}
.ic-narrow .ic-title {{ font-size: {section + (0 if minimal else 2)}px; }}

.ic-header {{ padding: {6 if minimal else 22}px {10 if minimal else 28}px {0 if minimal else 4}px; }}
.ic-page-title {{ color: {p['text']}; font-size: {18 if minimal else 26}px; font-weight: 800; }}
.ic-page-sub {{ color: {p['muted']}; font-size: {12 if minimal else 14}px; }}
.ic-pill {{ background: {p['card']}; border: 1px solid {p['border']}; border-radius: 99px; padding: 2px; }}
.ic-pill button {{ background: transparent; border: none; border-radius: 99px; padding: {2 if minimal else 4}px {12 if minimal else 18}px; min-height: 0; color: {p['muted']}; }}
.ic-pill button.ic-pill-on {{ background: {p['solid']}; color: {p['on_solid']}; font-weight: 700; }}
.ic-brandrow {{ padding: {2 if minimal else 6}px 6px {6 if minimal else 12}px; }}
.ic-navsep {{ min-height: 1px; background: {p['border']}; margin: {4 if minimal else 8}px 8px; }}
.ic-stripe {{ border: 1px solid {p['border']}; border-radius: {radius_card}px; padding: {6 if minimal else 14}px {10 if minimal else 20}px; background: {p['card']}; }}
.ic-stripe-good {{ border-color: {_rgba(p['good'], 0.55)}; background: {_rgba(p['good'], 0.08)}; }}
.ic-stripe-warn {{ border-color: {_rgba(p['warn'], 0.6)}; background: {_rgba(p['warn'], 0.09)}; }}
.ic-stripe-bad {{ border-color: {_rgba(p['bad'], 0.7)}; background: {_rgba(p['bad'], 0.10)}; }}
.ic-stripe-info {{ border-color: {_rgba(p['info'], 0.6)}; background: {_rgba(p['info'], 0.08)}; }}
.ic-stripe-none {{ border-color: {p['border']}; }}
.ic-stripe-headline {{ font-size: {17 if minimal else 22}px; font-weight: 800; }}
.ic-stripe-headline-good {{ color: {p['good']}; }}
.ic-stripe-headline-warn {{ color: {p['warn']}; }}
.ic-stripe-headline-bad {{ color: {p['bad']}; }}
.ic-stripe-headline-info {{ color: {p['info']}; }}
.ic-stat-title {{ color: {p['text']}; font-size: {12 if minimal else 14}px; }}
.ic-stat-value {{ color: {p['text']}; font-size: {20 if minimal else 30}px; font-weight: 800; }}
.ic-stat-unit {{ color: {p['muted']}; font-size: {12 if minimal else 16}px; font-weight: 600; }}
.ic-vsep {{ min-width: 1px; background: {p['border']}; margin: 2px 0; }}
button.ic-link {{ background: rgba({hair},0.06); border: 1px solid {p['border']}; padding: {1 if minimal else 3}px {10 if minimal else 14}px; min-height: 0; font-size: {11 if minimal else 12}px; }}
.ic-evtime {{ color: {p['muted']}; font-family: monospace; font-size: {11 if minimal else 12}px; }}
.ic-legend {{ color: {p['muted']}; font-size: 12px; }}
.ic-narrow .ic-page-title {{ font-size: {18 if minimal else 20}px; }}
.ic-narrow .ic-stat-value {{ font-size: {18 if minimal else 22}px; }}
.ic-narrow .ic-header {{ padding-left: 12px; padding-right: 12px; }}
"""
    if not minimal and dark:
        css += "window.ic-window { background-image: linear-gradient(135deg, #0b1d3d, #08122a 70%); }\n"
        css += ".ic-sidebar { background-image: linear-gradient(180deg, #0c1a3a, #09112a); }\n"
    if not minimal:
        # One very light vertical gradient on surfaces: depth without shadows, blur or transparency layers.
        top = "rgba(255,255,255,0.035)" if dark else "rgba(255,255,255,0.0)"
        bottom = "rgba(255,255,255,0.0)" if dark else "rgba(20,40,80,0.025)"
        wash = f"linear-gradient(180deg, {top}, {bottom})"
        css += f"""
.ic-card, .ic-hero {{ background-image: {wash}; }}
list.ic-nav row:selected {{ background-image: linear-gradient(90deg, rgba(255,255,255,0.10), rgba(255,255,255,0.0)); }}
.ic-hero-good {{ background-image: linear-gradient(180deg, {_rgba(p['good'], 0.10)}, rgba(0,0,0,0)); }}
.ic-hero-warn {{ background-image: linear-gradient(180deg, {_rgba(p['warn'], 0.12)}, rgba(0,0,0,0)); }}
.ic-hero-bad {{ background-image: linear-gradient(180deg, {_rgba(p['bad'], 0.14)}, rgba(0,0,0,0)); }}
.ic-hero-info {{ background-image: linear-gradient(180deg, {_rgba(p['info'], 0.10)}, rgba(0,0,0,0)); }}
.ic-stripe-good {{ background-image: linear-gradient(90deg, {_rgba(p['good'], 0.20)}, {_rgba(p['good'], 0.03)}); }}
.ic-stripe-warn {{ background-image: linear-gradient(90deg, {_rgba(p['warn'], 0.20)}, {_rgba(p['warn'], 0.03)}); }}
.ic-stripe-bad {{ background-image: linear-gradient(90deg, {_rgba(p['bad'], 0.22)}, {_rgba(p['bad'], 0.03)}); }}
.ic-stripe-info {{ background-image: linear-gradient(90deg, {_rgba(p['info'], 0.18)}, {_rgba(p['info'], 0.03)}); }}
"""
    if not minimal and animations:
        # All motion in the application, in one place. Each is short and nonblocking.
        css += """
list.ic-nav row { transition: background 120ms ease-out, color 120ms ease-out; }
button { transition: background 100ms ease-out, color 100ms ease-out; }
.ic-card { transition: border-color 140ms ease-out; }
@keyframes ic-pulse { from { opacity: 0.45; } to { opacity: 1.0; } }
.ic-skel-shimmer { animation: ic-pulse 900ms ease-in-out infinite alternate; }
"""
    return css
