#!/usr/bin/env python3
"""
ironclad_ui.py - IRONCLAD design system (replaces the old theme file)

WHY THE OLD UI LOOKED BLURRY
  Tk is an X11 toolkit. On a scaled Wayland desktop (Hyprland, Sway, GNOME with fractional scaling) the
  compositor renders X11 apps small and then STRETCHES the bitmap, which blurs every pixel.
  What this file does about it:
    * all sizes are real font points + scaled pixels (px()), so a larger UI scale re-renders crisply;
    * detect_scale() finds the right scale automatically where the compositor allows it
      (Hyprland with xwayland:force_zero_scaling), otherwise you pick it in Appearance;
    * calm typography, one accent colour, generous spacing, no neon-on-black text.
"""
import json
import os
import re
import shutil
import subprocess
import tkinter as tk
import tkinter.font as tkfont

PALETTES = {
    "dark": dict(bg="#0E1116", side="#0A0D12", card="#151A22", card_hi="#1D2430", line="#262F3C",
                 text="#E8ECF1", sub="#9AA5B4", dim="#667284",
                 accent="#4C9AFF", accent_hi="#6CB0FF", on_accent="#08121F", accent_bg="#13233A",
                 good="#3DD598", good_bg="#0F2A20", good_hi="#16402F",
                 warn="#F5B94A", warn_bg="#2B2310",
                 bad="#FF6B6B", bad_bg="#2E1518", bad_hi="#47202A"),
    "light": dict(bg="#F3F5F8", side="#E8ECF1", card="#FFFFFF", card_hi="#EEF1F5", line="#D8DEE6",
                  text="#17202B", sub="#5B6776", dim="#8A95A3",
                  accent="#1F6FEB", accent_hi="#3A84F5", on_accent="#FFFFFF", accent_bg="#E3EEFD",
                  good="#12834A", good_bg="#E1F4EA", good_hi="#CDEBDB",
                  warn="#A86B0A", warn_bg="#FDF1D6",
                  bad="#C93A3A", bad_bg="#FCE6E6", bad_hi="#F8D2D2"),
}
C = dict(PALETTES["dark"])
SCALE = 1.0
_fonts = {}


def set_theme(mode):
    C.clear()
    C.update(PALETTES.get(mode, PALETTES["dark"]))


def set_scale(root, scale):
    """Tk 'scaling' = pixels per point. 96 dpi / 72 = 1.333 at 100%."""
    global SCALE
    SCALE = max(0.75, min(3.0, float(scale)))
    root.tk.call("tk", "scaling", (96 / 72.0) * SCALE)
    _fonts.clear()


def px(n):
    return max(1, int(round(n * SCALE)))


def font(size=10, bold=False, mono=False):
    key = (size, bold, mono)
    if key not in _fonts:
        _fonts[key] = tkfont.Font(family="monospace" if mono else "sans-serif", size=size, weight="bold" if bold else "normal")
    return _fonts[key]


def _run(cmd):
    if not shutil.which(cmd[0]):
        return ""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=2).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def detect_scale():
    """Best automatic scale. Only scales when the compositor will NOT stretch us (otherwise it would be doubled)."""
    env = os.environ.get("IRONCLAD_SCALE")
    if env:
        try:
            return float(env)
        except ValueError:
            pass
    if re.search(r'"int"\s*:\s*1', _run(["hyprctl", "getoption", "xwayland:force_zero_scaling", "-j"])):
        try:
            return max(float(m.get("scale", 1)) for m in json.loads(_run(["hyprctl", "monitors", "-j"])))
        except (ValueError, TypeError):
            pass
    m = re.search(r"Xft\.dpi:\s*(\d+)", _run(["xrdb", "-query"]))
    if m and not os.environ.get("WAYLAND_DISPLAY"):
        return int(m.group(1)) / 96.0
    return 1.0


# ==========================================================================
# BASIC WIDGETS
# ==========================================================================
class Button(tk.Label):
    KINDS = {"primary": ("accent", "on_accent", "accent_hi"), "secondary": ("card_hi", "text", "line"),
             "danger": ("bad_bg", "bad", "bad_hi"), "good": ("good_bg", "good", "good_hi"), "ghost": (None, "sub", "card_hi")}

    def __init__(self, parent, text, command=None, kind="secondary", size=9):
        bg_key, self.fg_key, self.hover_key = self.KINDS[kind]
        self.bg = C[bg_key] if bg_key else parent.cget("bg")
        super().__init__(parent, text=text, bg=self.bg, fg=C[self.fg_key], font=font(size, True), cursor="hand2",
                         padx=px(12), pady=px(5))
        self.command, self.enabled = command, True
        self.bind("<Enter>", lambda e: self.enabled and self.configure(bg=C[self.hover_key]))
        self.bind("<Leave>", lambda e: self.configure(bg=self.bg))
        self.bind("<ButtonRelease-1>", self._click)

    def _click(self, e):
        if self.enabled and self.command and 0 <= e.x <= self.winfo_width() and 0 <= e.y <= self.winfo_height():
            self.command()

    def set_enabled(self, on):
        self.enabled = on
        self.configure(fg=C[self.fg_key] if on else C["dim"], cursor="hand2" if on else "arrow")


class Badge(tk.Label):
    KINDS = {"ok": ("good_bg", "good"), "warn": ("warn_bg", "warn"), "bad": ("bad_bg", "bad"),
             "info": ("accent_bg", "accent"), "neutral": ("card_hi", "sub")}

    def __init__(self, parent, text, kind="neutral"):
        bg, fg = self.KINDS[kind]
        super().__init__(parent, text=text, bg=C[bg], fg=C[fg], font=font(8, True), padx=px(8), pady=px(2))


class Toggle(tk.Canvas):
    """Pill switch. command() is called on click; the page decides what to do and re-renders."""

    def __init__(self, parent, on, command=None, disabled=False):
        self.w, self.h = px(42), px(22)
        super().__init__(parent, width=self.w, height=self.h, bg=parent.cget("bg"), highlightthickness=0,
                         cursor="arrow" if disabled else "hand2")
        self.command, self.disabled = command, disabled
        self.draw(on)
        self.bind("<ButtonRelease-1>", lambda e: (not disabled) and command and command())

    def draw(self, on):
        self.delete("all")
        h, w, track = self.h, self.w, C["good"] if on else C["line"]
        self.create_oval(0, 0, h, h, fill=track, outline=track)
        self.create_oval(w - h, 0, w, h, fill=track, outline=track)
        self.create_rectangle(h // 2, 0, w - h // 2, h, fill=track, outline=track)
        pad = px(3)
        x = w - h + pad if on else pad
        self.create_oval(x, pad, x + h - 2 * pad, h - pad, fill="#FFFFFF" if on else C["sub"], outline="")


class Segmented(tk.Frame):
    """Choose one of several options, e.g. power modes."""

    def __init__(self, parent, options, value, command):
        super().__init__(parent, bg=C["card_hi"], padx=px(2), pady=px(2))
        for val, label in options:
            on = val == value
            b = tk.Label(self, text=label, font=font(9, True), padx=px(12), pady=px(5), cursor="hand2",
                         bg=C["accent"] if on else C["card_hi"], fg=C["on_accent"] if on else C["sub"])
            b.pack(side="left")
            b.bind("<ButtonRelease-1>", lambda e, v=val: command(v))


class Slider(tk.Frame):
    """Slider with a live value label. on_release(value) fires when you let go (so we only apply once)."""

    def __init__(self, parent, lo, hi, value, on_release, unit="%", width=220):
        super().__init__(parent, bg=parent.cget("bg"))
        self.unit = unit
        self.label = tk.Label(self, text=f"{int(value)}{unit}", font=font(9, True), bg=parent.cget("bg"), fg=C["text"], width=6, anchor="e")
        self.scale = tk.Scale(self, from_=lo, to=hi, orient="horizontal", showvalue=0, length=px(width), bg=parent.cget("bg"),
                              troughcolor=C["line"], activebackground=C["accent_hi"], highlightthickness=0, bd=0,
                              sliderlength=px(18), width=px(10), relief="flat", command=self._live)
        self.scale.set(value)
        self.scale.pack(side="left")
        self.label.pack(side="left", padx=(px(8), 0))
        self.scale.bind("<ButtonRelease-1>", lambda e: on_release(self.scale.get()))

    def _live(self, v):
        self.label.config(text=f"{int(float(v))}{self.unit}")


class Bar(tk.Canvas):
    def __init__(self, parent, width=200, height=8):
        self.w, self.h = px(width), px(height)
        super().__init__(parent, width=self.w, height=self.h, bg=C["line"], highlightthickness=0)

    def set(self, pct, invert=False):
        pct = max(0.0, min(100.0, pct))
        good = pct >= 70 if invert else pct < 70
        mid = (35 <= pct < 70) if invert else (70 <= pct < 90)
        self.delete("all")
        self.create_rectangle(0, 0, int(self.w * pct / 100), self.h, outline="", fill=C["good"] if good else (C["warn"] if mid else C["bad"]))


# ==========================================================================
# LAYOUT WIDGETS
# ==========================================================================
class Card(tk.Frame):
    def __init__(self, parent, title="", subtitle="", pad=16):
        super().__init__(parent, bg=C["card"], highlightthickness=1, highlightbackground=C["line"], highlightcolor=C["line"])
        self.pack(fill="x", pady=(0, px(12)))
        self.head = tk.Frame(self, bg=C["card"])
        if title:
            self.head.pack(fill="x", padx=px(pad), pady=(px(pad - 2), 0))
            tk.Label(self.head, text=title, font=font(11, True), bg=C["card"], fg=C["text"]).pack(side="left")
            self.actions = tk.Frame(self.head, bg=C["card"])
            self.actions.pack(side="right")
        if subtitle:
            tk.Label(self, text=subtitle, font=font(9), bg=C["card"], fg=C["sub"], wraplength=px(640), justify="left").pack(
                anchor="w", padx=px(pad), pady=(px(2), 0))
        self.body = tk.Frame(self, bg=C["card"])
        self.body.pack(fill="x", padx=px(pad), pady=(px(8), px(pad - 4)))


def row(parent, title, subtitle="", title_color=None):
    """A settings row. Returns the frame for the controls on the right."""
    if parent.winfo_children():
        tk.Frame(parent, bg=C["line"], height=1).pack(fill="x")
    r = tk.Frame(parent, bg=C["card"])
    r.pack(fill="x", pady=px(8))
    right = tk.Frame(r, bg=C["card"])
    right.pack(side="right", padx=(px(12), 0))
    left = tk.Frame(r, bg=C["card"])
    left.pack(side="left", fill="x", expand=True)
    t = tk.Label(left, text=title, font=font(10, True), bg=C["card"], fg=title_color or C["text"], anchor="w", justify="left")
    t.pack(anchor="w", fill="x")
    labels = [t]
    if subtitle:
        s = tk.Label(left, text=subtitle, font=font(9), bg=C["card"], fg=C["sub"], anchor="w", justify="left")
        s.pack(anchor="w", fill="x", pady=(px(2), 0))
        labels.append(s)
    r.bind("<Configure>", lambda e: [l.configure(wraplength=max(px(180), e.width - right.winfo_reqwidth() - px(28))) for l in labels])
    right.title = t
    return right


def note(parent, text, kind="sub", size=9, wrap=None):
    colors = {"sub": C["sub"], "warn": C["warn"], "bad": C["bad"], "ok": C["good"], "text": C["text"]}
    tk.Label(parent, text=text, font=font(size), bg=parent.cget("bg"), fg=colors[kind], wraplength=wrap or px(640), justify="left",
             anchor="w").pack(anchor="w", pady=(px(2), 0), fill="x")


def code_box(parent, text):
    box = tk.Text(parent, height=text.count("\n") + 1, font=font(9, mono=True), bg=C["bg"], fg=C["text"], relief="flat",
                  padx=px(10), pady=px(8), highlightthickness=1, highlightbackground=C["line"], wrap="none")
    box.insert("1.0", text)
    box.configure(state="disabled")
    box.pack(fill="x", pady=(px(6), 0))
    return box


class ScrollFrame(tk.Frame):
    def __init__(self, parent):
        super().__init__(parent, bg=C["bg"])
        self.canvas = tk.Canvas(self, bg=C["bg"], highlightthickness=0)
        self.bar = tk.Scrollbar(self, orient="vertical", command=self.canvas.yview, width=px(10), bd=0, relief="flat",
                                troughcolor=C["bg"], bg=C["line"], activebackground=C["dim"], highlightthickness=0)
        self.body = tk.Frame(self.canvas, bg=C["bg"])
        self.body.bind("<Configure>", lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.win = self.canvas.create_window((0, 0), window=self.body, anchor="nw")
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfig(self.win, width=max(e.width - px(14), 100)))  # gap before the scrollbar
        self.canvas.configure(yscrollcommand=self.bar.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.bar.pack(side="right", fill="y")

    def scroll(self, units):
        if self.body.winfo_reqheight() > self.canvas.winfo_height():
            self.canvas.yview_scroll(units, "units")

    def to_top(self):
        self.canvas.yview_moveto(0)


class Sidebar(tk.Frame):
    def __init__(self, parent, groups, on_select):
        super().__init__(parent, bg=C["side"], width=px(228))
        self.pack_propagate(False)
        self.on_select, self.items, self.badges = on_select, {}, {}
        self.group_headers, self.group_items = [], []
        tk.Label(self, text="IRONCLAD", font=font(14, True), bg=C["side"], fg=C["text"], anchor="w").pack(fill="x", padx=px(20), pady=(px(20), 0))
        tk.Label(self, text="Privacy · System · Settings", font=font(8), bg=C["side"], fg=C["dim"], anchor="w").pack(fill="x", padx=px(20), pady=(0, px(10)))
        search_wrap = tk.Frame(self, bg=C["card"], highlightthickness=1, highlightbackground=C["line"])
        search_wrap.pack(fill="x", padx=px(12), pady=(0, px(8)))
        tk.Label(search_wrap, text="⌕", font=font(13), bg=C["card"], fg=C["dim"]).pack(side="left", padx=(px(8), px(2)))
        self.search_var = tk.StringVar()
        self.search = tk.Entry(search_wrap, textvariable=self.search_var, bg=C["card"], fg=C["text"],
                               insertbackground=C["text"], relief="flat", bd=0, font=font(9))
        self.search.pack(side="left", fill="x", expand=True, padx=(0, px(8)), ipady=px(7))
        self.search_var.trace_add("write", lambda *_: self._filter_items())
        for heading, entries in groups:
            header = tk.Label(self, text=heading, font=font(8, True), bg=C["side"], fg=C["dim"], anchor="w")
            header.pack(fill="x", padx=px(20), pady=(px(12), px(4)))
            members = []
            for pid, label in entries:
                self._item(pid, label)
                members.append((pid, label))
            self.group_headers.append((header, members))

    def _item(self, pid, label):
        f = tk.Frame(self, bg=C["side"], cursor="hand2")
        f.pack(fill="x", padx=px(10), pady=px(1))
        bar = tk.Frame(f, bg=C["side"], width=px(3))
        bar.pack(side="left", fill="y")
        lab = tk.Label(f, text=label, font=font(10), bg=C["side"], fg=C["sub"], anchor="w", padx=px(10), pady=px(6))
        lab.pack(side="left", fill="x", expand=True)
        badge = tk.Label(f, text="", font=font(8, True), bg=C["side"], fg=C["on_accent"], padx=px(6))
        badge.pack(side="right", padx=px(6))
        for w in (f, lab, badge):
            w.bind("<ButtonRelease-1>", lambda e, p=pid: self.on_select(p))
            w.bind("<Enter>", lambda e, p=pid: self.items[p][3] != "on" and self._paint(p, C["card"], C["text"], C["side"]))
            w.bind("<Leave>", lambda e, p=pid: self.items[p][3] != "on" and self._paint(p, C["side"], C["sub"], C["side"]))
        self.items[pid] = (f, lab, bar, "off", badge)

    def _filter_items(self):
        query = self.search_var.get().strip().casefold()
        for header, members in self.group_headers:
            visible = 0
            for pid, label in members:
                frame = self.items[pid][0]
                match = not query or query in label.casefold() or query in pid.casefold()
                if match:
                    frame.pack(fill="x", padx=px(10), pady=px(1))
                    visible += 1
                else:
                    frame.pack_forget()
            if visible:
                header.pack(fill="x", padx=px(20), pady=(px(12), px(4)))
            else:
                header.pack_forget()

    def _paint(self, pid, bg, fg, barcolor):
        f, lab, bar, state, badge = self.items[pid]
        for w in (f, lab):
            w.configure(bg=bg)
        lab.configure(fg=fg)
        bar.configure(bg=barcolor)
        if not badge.cget("text"):
            badge.configure(bg=bg)

    def select(self, pid):
        for p in self.items:
            f, lab, bar, _, badge = self.items[p]
            self.items[p] = (f, lab, bar, "on" if p == pid else "off", badge)
            if p == pid:
                self._paint(p, C["card"], C["text"], C["accent"])
            else:
                self._paint(p, C["side"], C["sub"], C["side"])

    def set_badge(self, pid, text, kind="bad"):
        badge = self.items[pid][4]
        badge.configure(text=text, bg=C[kind] if text else self.items[pid][1].cget("bg"))


# ==========================================================================
# DIALOGS (themed; replaces the dated native message boxes)
# ==========================================================================
def _center(win, parent):
    win.update_idletasks()
    w, h = win.winfo_reqwidth(), win.winfo_reqheight()
    x = parent.winfo_rootx() + max((parent.winfo_width() - w) // 2, 0)
    y = parent.winfo_rooty() + max((parent.winfo_height() - h) // 3, 0)
    win.geometry(f"+{x}+{y}")


def _make_dialog(parent, title, width=460):
    d = tk.Toplevel(parent)
    d.withdraw()
    d.title(title)
    d.configure(bg=C["card"])
    d.resizable(False, False)
    d.transient(parent)
    body = tk.Frame(d, bg=C["card"], padx=px(22), pady=px(18), width=px(width))
    body.pack(fill="both", expand=True)
    return d, body


def _show(d, parent):
    _center(d, parent)
    d.deiconify()

    def grab():
        try:
            d.grab_set()
        except tk.TclError:
            d.after(50, grab)
    d.after(20, grab)
    parent.wait_window(d)


def confirm(parent, title, text, ok="Continue", danger=False, cancel="Cancel"):
    d, body = _make_dialog(parent, title)
    result = {"v": False}
    tk.Label(body, text=title, font=font(12, True), bg=C["card"], fg=C["text"], anchor="w").pack(fill="x")
    tk.Label(body, text=text, font=font(10), bg=C["card"], fg=C["sub"], wraplength=px(440), justify="left", anchor="w").pack(fill="x", pady=(px(8), px(16)))
    bar = tk.Frame(body, bg=C["card"])
    bar.pack(fill="x")

    def done(v):
        result["v"] = v
        d.destroy()
    Button(bar, ok, lambda: done(True), "danger" if danger else "primary", 10).pack(side="right")
    if cancel:
        Button(bar, cancel, lambda: done(False), "ghost", 10).pack(side="right", padx=(0, px(8)))
    d.bind("<Escape>", lambda e: done(False))
    d.protocol("WM_DELETE_WINDOW", lambda: done(False))
    _show(d, parent)
    return result["v"]


def message(parent, title, text, kind="info"):
    confirm(parent, title, text, ok="OK", cancel=None, danger=(kind == "bad"))


def ask_text(parent, title, prompt, initial="", password=False, ok="OK"):
    d, body = _make_dialog(parent, title)
    result = {"v": None}
    tk.Label(body, text=title, font=font(12, True), bg=C["card"], fg=C["text"], anchor="w").pack(fill="x")
    tk.Label(body, text=prompt, font=font(10), bg=C["card"], fg=C["sub"], wraplength=px(440), justify="left", anchor="w").pack(fill="x", pady=(px(6), px(10)))
    entry = tk.Entry(body, show="•" if password else "", font=font(11), bg=C["bg"], fg=C["text"], insertbackground=C["text"], relief="flat",
                     highlightthickness=1, highlightbackground=C["line"], highlightcolor=C["accent"])
    entry.insert(0, initial)
    entry.pack(fill="x", ipady=px(6))
    bar = tk.Frame(body, bg=C["card"])
    bar.pack(fill="x", pady=(px(16), 0))

    def done(v):
        result["v"] = entry.get() if v else None
        d.destroy()
    Button(bar, ok, lambda: done(True), "primary", 10).pack(side="right")
    Button(bar, "Cancel", lambda: done(False), "ghost", 10).pack(side="right", padx=(0, px(8)))
    entry.bind("<Return>", lambda e: done(True))
    d.bind("<Escape>", lambda e: done(False))
    d.protocol("WM_DELETE_WINDOW", lambda: done(False))
    d.after(60, entry.focus_force)
    _show(d, parent)
    return result["v"]


class Picker(tk.Frame):
    """Type to filter a long list (timezones, keymaps), click a match. Calls on_pick(value)."""

    def __init__(self, parent, values, current, on_pick, width=34):
        super().__init__(parent, bg=parent.cget("bg"))
        self.values, self.on_pick = values, on_pick
        self.var = tk.StringVar(value=current)
        self.entry = tk.Entry(self, textvariable=self.var, width=width, font=font(10), bg=C["bg"], fg=C["text"], insertbackground=C["text"],
                              relief="flat", highlightthickness=1, highlightbackground=C["line"], highlightcolor=C["accent"])
        self.entry.pack(fill="x", ipady=px(4))
        self.box = tk.Listbox(self, height=6, font=font(10), bg=C["card_hi"], fg=C["text"], relief="flat", highlightthickness=0,
                              selectbackground=C["accent"], selectforeground=C["on_accent"], activestyle="none")
        self.entry.bind("<KeyRelease>", self._filter)
        self.entry.bind("<FocusIn>", self._filter)
        self.box.bind("<ButtonRelease-1>", self._choose)

    def _filter(self, _e=None):
        q = self.var.get().lower().replace(" ", "_")
        hits = [v for v in self.values if q in v.lower()][:60]
        self.box.delete(0, "end")
        for h in hits:
            self.box.insert("end", h)
        if hits and q:
            self.box.pack(fill="x", pady=(px(2), 0))
        else:
            self.box.pack_forget()

    def _choose(self, _e):
        sel = self.box.curselection()
        if sel:
            self.var.set(self.box.get(sel[0]))
            self.box.pack_forget()
            self.on_pick(self.var.get())

    def value(self):
        return self.var.get()
