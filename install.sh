#!/bin/sh
# ============================================================================
#  IRONCLAD installer v12.3 - plug and play for any Linux
#  (apt, dnf, yum, pacman, zypper, apk, xbps, emerge; systemd or not; X11 or Wayland)
#
#    sudo sh install.sh                  install everything (asks nothing it can work out itself)
#    sudo sh install.sh -y               never ask: answer yes to everything
#    sh install.sh --user                no root: install for this user only
#    sh install.sh --check               report what this computer has, change nothing
#    sudo sh install.sh --uninstall      remove the app. Your protections AND your data stay.
#    sudo sh install.sh --uninstall --purge        also remove the rules IRONCLAD wrote in /etc.
#                                        Your authorized devices and remembered settings still stay.
#    sudo sh install.sh --uninstall --purge-data   ALSO delete devices + remembered settings (irreversible)
#
#  Other options:  --no-deps  --with-extras  --no-user-setup  --user-setup  --destdir DIR  -h
#  Re-running the installer upgrades in place and never touches your data.
# ============================================================================
set -eu
PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH

SRC=$(cd "$(dirname "$0")" && pwd)
FILES="ironclad_hardware.py ironclad_gpu.py ironclad_bio.py ironclad_biomgr.py ironclad_power.py ironclad_audio.py ironclad_services.py ironclad_display.py ironclad_clipguard.py ironclad_devices.py ironclad_core.py ironclad_engine.py ironclad_guard.py ironclad_sys.py ironclad_settings.py ironclad_waybar.py ironclad_watch.py ironclad_ui.py ironclad_telemetry.py ironclad_pages.py ironclad_pages_sys.py ironclad_gtk.py ironclad_gtk_pages.py ironclad_cooling.py ironclad_kbd.py ironclad_gtk_hw.py ironclad_uicore.py ironclad_theme.py ironclad_connectivity.py ironclad_health.py ironclad_peripherals.py ironclad_secview.py ironclad_capmap.py ironclad_widgets.py ironclad_gui.py"
MODE=system ACTION=install D="" YES=0 PURGE=0 PURGE_DATA=0 DEPS=1 EXTRAS=0 HWEXTRAS=1 TUNE_AUTH=yes USER_SETUP=ask

say() { printf '%s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
warn() { printf 'NOTE: %s\n' "$*"; }
die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
usage() { sed -n '2,19p' "$0" | sed 's/^# \{0,2\}//'; exit 0; }

while [ $# -gt 0 ]; do
  case "$1" in
    --user) MODE=user ;;
    --uninstall) ACTION=uninstall ;;
    --purge) PURGE=1 ;;
    --purge-data) PURGE=1; PURGE_DATA=1 ;;
    --no-deps) DEPS=0 ;;
    --install-deps) DEPS=1 ;;
    --with-extras) EXTRAS=1 ;;
    --no-hw-extras) HWEXTRAS=0 ;;
    --ask-password-for-tuning) TUNE_AUTH=auth_admin_keep ;;
    --no-user-setup) USER_SETUP=no ;;
    --user-setup) USER_SETUP=yes ;;
    --check) ACTION=check ;;
    --destdir) shift; D=${1:?--destdir needs a directory} ;;
    -y|--yes) YES=1 ;;
    -h|--help) usage ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
  shift
done

confirm() {  # confirm "question" -> 0 for yes. With -y always yes; without a terminal always no.
  [ "$YES" = 1 ] && return 0
  [ -t 0 ] || return 1
  printf '%s [y/N] ' "$1"; read -r ans || return 1
  case "$ans" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
}

# ---------------------------------------------------------------- distro knowledge
detect_pm() {
  for pm in apt-get dnf yum pacman zypper apk xbps-install emerge; do
    if have "$pm"; then echo "$pm"; return; fi
  done
  echo unknown
}
PM=$(detect_pm)

pkg() {  # package name for a purpose on this distro family
  case "$PM:$1" in
    apt-get:python|dnf:python|yum:python|zypper:python|apk:python|xbps-install:python) echo python3 ;;
    pacman:python) echo python ;;
    emerge:python) echo dev-lang/python ;;
    apt-get:tk|zypper:tk) echo python3-tk ;;
    dnf:tk|yum:tk|xbps-install:tk) echo python3-tkinter ;;
    pacman:tk) echo tk ;;
    apk:tk) echo py3-tkinter ;;
    emerge:tk) echo dev-lang/tk ;;
    apt-get:polkit) echo policykit-1 ;;
    apt-get:gtk) echo "python3-gi python3-gi-cairo gir1.2-gtk-4.0" ;;
    dnf:gtk|yum:gtk|xbps-install:gtk) echo "python3-gobject gtk4 python3-cairo" ;;
    pacman:gtk) echo "python-gobject gtk4 python-cairo" ;;
    zypper:gtk) echo "python3-gobject python3-gobject-cairo typelib-1_0-Gtk-4_0" ;;
    apk:gtk) echo "py3-gobject3 gtk4.0 py3-cairo" ;;
    emerge:gtk) echo "dev-python/pygobject gui-libs/gtk dev-python/pycairo" ;;
    emerge:polkit) echo sys-auth/polkit ;;
    *:polkit) echo polkit ;;
    emerge:smart) echo sys-apps/smartmontools ;;
    *:smart) echo smartmontools ;;
    apt-get:fprint) echo "fprintd libpam-fprintd" ;;
    dnf:fprint|yum:fprint|zypper:fprint|apk:fprint) echo "fprintd fprintd-pam" ;;
    emerge:fprint) echo sys-auth/fprintd ;;
    *:fprint) echo fprintd ;;
    apk:pci) echo "pciutils hwdata-pci" ;;
    emerge:pci) echo "sys-apps/pciutils sys-apps/hwdata" ;;
    *:pci) echo "pciutils hwdata" ;;
    emerge:clip) echo "gui-misc/wl-clipboard x11-misc/xclip" ;;
    *:clip) echo "wl-clipboard xclip" ;;
    *:ddc) echo ddcutil ;;
    apt-get:xrandr) echo x11-xserver-utils ;;
    pacman:xrandr) echo xorg-xrandr ;;
    *:xrandr) echo xrandr ;;
    apt-get:audio|dnf:audio|yum:audio|zypper:audio|apk:audio|xbps-install:audio) echo pulseaudio-utils ;;
    pacman:audio) echo libpulse ;;
    emerge:audio) echo media-libs/libpulse ;;
    emerge:v4l) echo media-video/v4l-utils ;;
    *:v4l) echo v4l-utils ;;
    apk:openrgb|emerge:openrgb) echo "" ;;
    xbps-install:openrgb) echo OpenRGB ;;
    *:openrgb) echo openrgb ;;
    *:clam) echo clamav ;;
    *) echo "" ;;
  esac
}

install_cmd() {
  case "$PM" in
    apt-get) echo "apt-get install -y" ;;
    dnf) echo "dnf install -y" ;;
    yum) echo "yum install -y" ;;
    pacman) echo "pacman -S --noconfirm --needed" ;;
    zypper) echo "zypper --non-interactive install" ;;
    apk) echo "apk add" ;;
    xbps-install) echo "xbps-install -y" ;;
    emerge) echo "emerge --ask=n" ;;
    *) echo "" ;;
  esac
}

pm_install() {  # pm_install pkg...   (refreshes package lists on apt; never forces a pacman partial upgrade)
  cmd=$(install_cmd)
  [ -n "$cmd" ] || return 1
  [ "$PM" = apt-get ] && { apt-get update -qq >/dev/null 2>&1 || true; }
  # shellcheck disable=SC2086
  $cmd "$@"
}

polkit_agent_running() {
  cat /proc/[0-9]*/comm 2>/dev/null | grep -i -E 'polkit|policykit|gnome-shell|plasmashell' | grep -qvx polkitd
}

# ---------------------------------------------------------------- environment report
check_env() {
  step "This computer"
  [ -r /etc/os-release ] && say "Distribution    : $(. /etc/os-release; echo "${PRETTY_NAME:-$NAME}")"
  say "Package manager : $PM"
  if have python3; then
    PYV=$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')
    if python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 7) else 1)'; then say "Python          : $PYV (OK, 3.7 or newer)"
    else say "Python          : $PYV (TOO OLD: needs 3.7+)"; fi
    if python3 -c 'import tkinter' 2>/dev/null; then say "Tk (tkinter)    : present"; else say "Tk (tkinter)    : MISSING (the installer adds it for you)"; fi
  else say "Python          : MISSING (the installer adds it for you)"; fi
  if have pkexec; then say "polkit          : present"; else say "polkit          : missing (IRONCLAD falls back to sudo)"; fi
  if polkit_agent_running; then say "polkit agent    : running (fingerprint/password pop-ups will work)"; else say "polkit agent    : NOT running (see the hint at the end of the install)"; fi
  if have systemctl && [ -d /run/systemd/system ]; then say "Init            : systemd"; else say "Init            : not systemd (supported: cron @reboot fallback)"; fi
  say "Session         : ${XDG_SESSION_TYPE:-unknown} ${XDG_CURRENT_DESKTOP:-}"
  [ -e /etc/NIXOS ] && say "NixOS           : yes (user install; Python needs Tk via nix-shell)"
  have getenforce && say "SELinux         : $(getenforce 2>/dev/null || echo unknown)"
  have smartctl || say "Optional        : disk health   -> $(install_cmd) $(pkg smart)"
  have fprintd-verify || say "Optional        : fingerprint   -> $(install_cmd) $(pkg fprint)"
  have clamscan || say "Optional        : ClamAV (big detection boost, uses ~1 GB RAM) -> $(install_cmd) $(pkg clam)"
}
if [ "$ACTION" = check ]; then check_env; exit 0; fi

# ---------------------------------------------------------------- locations
if [ -z "$D" ] && [ "$MODE" = system ]; then
  if [ -e /etc/NIXOS ]; then
    warn "NixOS: /opt is not managed declaratively, installing for your user only."; MODE=user
  elif [ "$(id -u)" -eq 0 ] && ! { mkdir -p /opt && touch /opt/.ironclad-write-test 2>/dev/null; }; then
    warn "System folders are read-only (immutable distribution). Installing for your user only."; MODE=user
  else rm -f /opt/.ironclad-write-test 2>/dev/null || true; fi
fi
if [ "$MODE" = user ]; then
  DATA=${XDG_DATA_HOME:-$HOME/.local/share}
  OPT=$DATA/ironclad BIN=$HOME/.local/bin APPS=$DATA/applications
  ICONS=$DATA/icons/hicolor/scalable/apps POLKIT=""
else
  OPT=/opt/ironclad BIN=/usr/local/bin APPS=/usr/share/applications
  ICONS=/usr/share/icons/hicolor/scalable/apps POLKIT=/usr/share/polkit-1/actions
fi

# ---------------------------------------------------------------- become root when needed
if [ "$MODE" = system ] && [ -z "$D" ] && [ "$(id -u)" -ne 0 ]; then
  say "Installing system-wide needs administrator rights. Asking for them..."
  if have sudo; then exec sudo sh "$SRC/install.sh" "$@"; fi
  if have pkexec; then exec pkexec sh "$SRC/install.sh" "$@"; fi
  if have su; then exec su -c "sh '$SRC/install.sh' $*"; fi
  die "no sudo, pkexec or su found. Log in as root, or use:  sh install.sh --user"
fi

# the person who ran sudo/pkexec: background protection and the Waybar module belong to THEM, not to root
REAL_USER=${SUDO_USER:-}
if [ -z "$REAL_USER" ] && [ -n "${PKEXEC_UID:-}" ]; then REAL_USER=$(getent passwd "$PKEXEC_UID" | cut -d: -f1); fi
[ "$REAL_USER" = root ] && REAL_USER=""
if [ "$MODE" = user ] || [ "$(id -u)" -ne 0 ]; then REAL_USER=$(id -un); fi

run_as_user() {  # run_as_user user cmd...
  u=$1; shift
  if [ "$(id -un)" = "$u" ]; then "$@"; return; fi
  uid=$(id -u "$u"); home=$(getent passwd "$u" | cut -d: -f6)
  e1="HOME=$home"; e2="XDG_RUNTIME_DIR=/run/user/$uid"; e3="DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$uid/bus"
  if have runuser; then runuser -u "$u" -- env "$e1" "$e2" "$e3" "$@"
  elif have sudo; then sudo -u "$u" env "$e1" "$e2" "$e3" "$@"
  else su -s /bin/sh "$u" -c "env $e1 $e2 $e3 $*"; fi
}

# ---------------------------------------------------------------- UNINSTALL
if [ "$ACTION" = uninstall ]; then
  if [ "$PURGE_DATA" = 1 ]; then Q="Remove IRONCLAD, ALL its rules, AND your authorized devices + remembered settings (cannot be undone)?"
  elif [ "$PURGE" = 1 ]; then Q="Remove IRONCLAD and the rules it wrote in /etc (your authorized devices and settings are kept)?"
  else Q="Remove the IRONCLAD application (your enabled protections and all your data stay)?"; fi
  confirm "$Q" || die "cancelled, nothing was removed. Use -y to skip this question in scripts."
  step "Removing IRONCLAD ($MODE install)"
  if [ -z "$D" ] && [ -n "$REAL_USER" ] && [ -x "$BIN/ironclad" ]; then
    run_as_user "$REAL_USER" "$BIN/ironclad" --remove-user >/dev/null 2>&1 && say "Background protection and Waybar module removed for $REAL_USER." || true
  fi
  if [ -z "$D" ] && have systemctl && [ -d /run/systemd/system ]; then
    systemctl disable ironclad-restore.service >/dev/null 2>&1 || true
  fi
  MAN="$D$OPT/MANIFEST"
  if [ -f "$MAN" ]; then
    while IFS= read -r f; do [ -n "$f" ] && rm -f "$D$f"; done < "$MAN"
  fi
  rm -f "$D/etc/cron.d/ironclad-restore" "$D/etc/systemd/system/ironclad-restore.service"
  rm -rf "$D$OPT/__pycache__"; rmdir "$D$OPT" 2>/dev/null || rm -rf "$D$OPT"
  [ -z "$D" ] && have systemctl && systemctl daemon-reload >/dev/null 2>&1 || true
  say "Application removed."
  if [ "$PURGE" = 1 ] && [ "$MODE" = system ]; then
    step "Removing rules written by IRONCLAD"
    rm -f "$D"/etc/modprobe.d/ironclad_*.conf "$D"/etc/udev/rules.d/*ironclad*.rules \
          "$D"/etc/sysctl.d/*ironclad*.conf "$D"/etc/NetworkManager/conf.d/*ironclad*.conf
    [ -z "$D" ] && have udevadm && udevadm control --reload-rules >/dev/null 2>&1 || true
    say "Rules removed. Reboot to bring blocked hardware back, or re-plug the devices."
    if [ "$PURGE_DATA" = 1 ]; then
      rm -rf "$D/var/lib/ironclad" "$D/etc/ironclad"
      say "Authorized devices and remembered settings deleted."
    else
      say "Kept: authorized devices (/var/lib/ironclad, /etc/ironclad) and remembered settings. A later install picks them up again."
    fi
  else
    say "Protections you enabled (boot rules in /etc) and all your data are still in place."
  fi
  [ -z "$D" ] && have update-desktop-database && update-desktop-database "$APPS" >/dev/null 2>&1 || true
  exit 0
fi

# ---------------------------------------------------------------- INSTALL
check_env

step "Making sure everything IRONCLAD needs is present"
need_root_for_deps() { [ "$(id -u)" -eq 0 ] || die "$1 is missing. Install it with:  $(install_cmd) $2   then re-run this installer."; }
if ! have python3; then
  need_root_for_deps "Python 3" "$(pkg python)"
  [ "$DEPS" = 1 ] || die "Python 3 is required. Install it: $(install_cmd) $(pkg python)"
  say "Installing Python 3..."; pm_install "$(pkg python)" || die "could not install Python 3. Try:  $(install_cmd) $(pkg python)"
fi
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 7) else 1)' \
  || die "Python 3.7 or newer is required (found $(python3 -c 'import sys; print(sys.version.split()[0])')). Install a newer python3 from your distribution."

if ! python3 -c 'import tkinter' 2>/dev/null; then
  TK=$(pkg tk)
  [ -n "$TK" ] || die "Tk is missing and your package manager is unknown. Install Python's tkinter manually."
  need_root_for_deps "Tk (tkinter)" "$TK"
  [ "$DEPS" = 1 ] || die "Tk is required for the window. Install it: $(install_cmd) $TK"
  say "Installing Tk ($TK)..."
  pm_install "$TK" || die "could not install $TK. If your package database is out of date, update it (e.g. 'sudo pacman -Syu' or 'sudo apt update') and re-run."
fi
python3 -c 'import tkinter' 2>/dev/null || die "tkinter still cannot be imported after installing it."

# The GTK 4 interface (the new design) is the default when these exist; otherwise IRONCLAD starts the Tk interface.
if ! python3 -c 'import gi; gi.require_version("Gtk", "4.0"); from gi.repository import Gtk; import cairo' 2>/dev/null; then
  GTKPKGS=$(pkg gtk)
  if [ "$DEPS" = 1 ] && [ -n "$GTKPKGS" ] && [ "$(id -u)" -eq 0 ]; then
    say "Installing the GTK 4 interface packages ($GTKPKGS)..."
    # shellcheck disable=SC2086
    pm_install $GTKPKGS || warn "could not install the GTK 4 packages (not fatal): IRONCLAD will use the Tk interface"
  else
    warn "GTK 4 / PyGObject / pycairo not found: IRONCLAD will start the older Tk interface."
    [ -z "$GTKPKGS" ] || warn "For the new interface run as root:  $(install_cmd) $GTKPKGS   (or re-run this installer with --install-deps as root)"
  fi
fi

if [ "$EXTRAS" = 1 ] && [ "$(id -u)" -eq 0 ]; then
  say "Installing optional extras (polkit, disk health)..."
  pm_install "$(pkg polkit)" "$(pkg smart)" || warn "some optional packages could not be installed (not fatal)"
fi

# Hardware support packages (any maker): fingerprint (fprintd + PAM module), PCI names, camera tools, RGB keyboards.
# Each is optional and installed on its own, so one that your distribution lacks never blocks the others.
if [ "$HWEXTRAS" = 1 ] && [ "$DEPS" = 1 ] && [ "$PM" != unknown ]; then
  if [ "$(id -u)" -eq 0 ]; then
    step "Installing hardware support (fingerprint, cameras, graphics names, RGB keyboards)"
    for purpose in clip xrandr ddc audio fprint pci v4l openrgb; do
      HW=$(pkg "$purpose")
      [ -n "$HW" ] || continue
      # shellcheck disable=SC2086
      if pm_install $HW >/dev/null 2>&1; then say "   installed: $HW"; else warn "could not install: $HW (optional; the matching IRONCLAD page says what is missing)"; fi
    done
    if have ddcutil; then          # external-monitor brightness: i2c driver now and at boot, and access for the logged-in user
      mkdir -p /etc/modules-load.d /etc/udev/rules.d
      echo i2c-dev > /etc/modules-load.d/ironclad-ddc.conf
      echo 'KERNEL=="i2c-[0-9]*", TAG+="uaccess"' > /etc/udev/rules.d/60-ironclad-ddc.rules
      modprobe i2c-dev 2>/dev/null || true
      udevadm control --reload-rules 2>/dev/null && udevadm trigger --subsystem-match=i2c-dev 2>/dev/null || true
    fi
    have howdy || say "   Face unlock needs Howdy, which most distributions do not package: see https://github.com/boltgolt/howdy"
  else
    say "Optional hardware packages need root. As root run:  $(install_cmd) $(pkg audio) $(pkg fprint) $(pkg pci) $(pkg v4l) $(pkg openrgb)"
  fi
fi

step "Checking the files"
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT INT TERM
MISSING=""
# Browsers sometimes rename downloads ("ironclad core.py", "ironclad_core (1).py"): normalise them privately.
for f in $FILES; do
  if [ -f "$SRC/$f" ]; then cp "$SRC/$f" "$WORK/$f"; continue; fi
  base=${f%.py}; alt=$(printf '%s' "$base" | tr '_' ' '); found=""
  for c in "$SRC/$alt.py" "$SRC/$base ("[0-9]").py" "$SRC/$alt ("[0-9]").py"; do
    if [ -f "$c" ]; then found=$c; break; fi
  done
  if [ -n "$found" ]; then say "   using '$(basename "$found")' as $f"; cp "$found" "$WORK/$f"; else MISSING="$MISSING $f"; fi
done
if [ -n "$MISSING" ]; then
  say "Missing file(s):$MISSING"; say "Files found in $SRC:"; ls -1 "$SRC" | sed 's/^/   /'
  die "put ALL of these next to install.sh:  $FILES"
fi
SRCFILES=$SRC; SRC=$WORK
python3 -m py_compile $(for f in $FILES; do printf '%s ' "$SRC/$f"; done) || die "a source file failed to compile"
PY=$(command -v python3)

step "Installing to $OPT"
mkd() { mkdir -p "$@"; chmod 755 "$@"; }
mkd "$D$OPT" "$D$BIN" "$D$APPS" "$D$ICONS"
put() { cp "$1" "$2"; chmod "$3" "$2"; }      # put src dst mode  (does not rely on the 'install' tool)
MANIFEST=""
for f in $FILES; do put "$SRC/$f" "$D$OPT/$f" 644; MANIFEST="$MANIFEST$OPT/$f
"; done

# --- three tiny root-owned entry points, one per privilege level -------------------------------------------
cat > "$D$OPT/ironclad-helper" <<EOF
#!$PY -I
# IRONCLAD root helper (full scope). Started through pkexec/sudo and by the boot service. Do not edit.
import os, sys
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import ironclad_core
sys.exit(ironclad_core.main())
EOF
cat > "$D$OPT/ironclad-tune" <<EOF
#!$PY -I
# IRONCLAD root helper, TUNE scope: can only touch CPU performance, fan, brightness and disk-tuning files. Do not edit.
import os, sys
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import ironclad_core
sys.exit(ironclad_core.main(forced_scope="tune"))
EOF
printf '%s\n' '#!/bin/sh' '# Does nothing. Running it through pkexec makes polkit ask for your fingerprint/password.' 'exit 0' > "$D$OPT/ironclad-verify"
chmod 755 "$D$OPT/ironclad-helper" "$D$OPT/ironclad-tune" "$D$OPT/ironclad-verify"
MANIFEST="$MANIFEST$OPT/ironclad-helper
$OPT/ironclad-tune
$OPT/ironclad-verify
"

# --- launcher, icon, menu entry -------------------------------------------------------------------------------
cat > "$D$BIN/ironclad" <<EOF
#!/bin/sh
exec "$PY" "$OPT/ironclad_gui.py" "\$@"
EOF
chmod 755 "$D$BIN/ironclad"; MANIFEST="$MANIFEST$BIN/ironclad
"
cat > "$D$ICONS/ironclad.svg" <<'EOF'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64">
  <rect width="64" height="64" rx="14" fill="#0E1116"/>
  <path d="M32 8 L52 16 V32 C52 44 43 53 32 57 C21 53 12 44 12 32 V16 Z" fill="#13233A" stroke="#4C9AFF" stroke-width="3" stroke-linejoin="round"/>
  <path d="M22 32 L29 39 L43 24" fill="none" stroke="#3DD598" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
EOF
cat > "$D$APPS/ironclad.desktop" <<EOF
[Desktop Entry]
Type=Application
Version=1.0
Name=IRONCLAD
GenericName=Privacy, Security & Settings
Comment=Hardware privacy, threat guard, system settings and health
Exec=$BIN/ironclad
Icon=ironclad
Terminal=false
StartupWMClass=Ironclad
Categories=System;Security;Settings;
Keywords=privacy;usb;webcam;fan;performance;security;clipboard;settings;
StartupNotify=true
EOF
MANIFEST="$MANIFEST$ICONS/ironclad.svg
$APPS/ironclad.desktop
"

# --- polkit policy (system install) -------------------------------------------------------------------------------
if [ -n "$POLKIT" ]; then
  if [ -n "$D" ] || [ -d /usr/share/polkit-1 ]; then
    mkd "$D$POLKIT"
    cat > "$D$POLKIT/org.ironclad.policy" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1.0/policyconfig.dtd">
<policyconfig>
  <vendor>IRONCLAD</vendor>
  <!-- Security changes: administrator password or fingerprint EVERY time (never cached). -->
  <action id="org.ironclad.apply">
    <description>Change hardware privacy and security settings</description>
    <message>Authentication is required to change hardware privacy and security settings</message>
    <defaults><allow_any>no</allow_any><allow_inactive>no</allow_inactive><allow_active>auth_admin</allow_active></defaults>
    <annotate key="org.freedesktop.policykit.exec.path">$OPT/ironclad-helper</annotate>
  </action>
  <!-- Fan, lighting, battery-limit and brightness tuning only (a tiny allow-list, never below the safety floors): no password for the person at the keyboard. Re-install with --ask-password-for-tuning to require one. -->
  <action id="org.ironclad.tune">
    <description>Change fan speed, performance and tuning settings</description>
    <message>Authentication is required to change fan speed, performance or tuning settings</message>
    <defaults><allow_any>no</allow_any><allow_inactive>no</allow_inactive><allow_active>$TUNE_AUTH</allow_active></defaults>
    <annotate key="org.freedesktop.policykit.exec.path">$OPT/ironclad-tune</annotate>
  </action>
  <!-- "Is this really you?" Uses YOUR password or fingerprint, no administrator rights needed. -->
  <action id="org.ironclad.verify">
    <description>Confirm your identity</description>
    <message>Confirm your identity to continue</message>
    <defaults><allow_any>no</allow_any><allow_inactive>no</allow_inactive><allow_active>auth_self</allow_active></defaults>
    <annotate key="org.freedesktop.policykit.exec.path">$OPT/ironclad-verify</annotate>
  </action>
</policyconfig>
EOF
    MANIFEST="$MANIFEST$POLKIT/org.ironclad.policy
"
    say "polkit policy installed."
  else
    warn "polkit is not installed: IRONCLAD will use sudo with its own password window. For fingerprint pop-ups: $(install_cmd) $(pkg polkit)"
  fi
fi

# --- restore service: re-applies remembered settings + USB trust rules at every boot and resume -------------------------
if [ "$MODE" = system ]; then
  if [ -n "$D" ] || { have systemctl && [ -d /run/systemd/system ]; }; then
    mkd "$D/etc/systemd/system"
    cat > "$D/etc/systemd/system/ironclad-restore.service" <<EOF
[Unit]
Description=IRONCLAD: restore remembered settings and USB trust rules
After=sysinit.target suspend.target hibernate.target hybrid-sleep.target suspend-then-hibernate.target

[Service]
Type=oneshot
ExecStart=$OPT/ironclad-helper --restore

[Install]
WantedBy=multi-user.target suspend.target hibernate.target hybrid-sleep.target suspend-then-hibernate.target
EOF
    MANIFEST="$MANIFEST/etc/systemd/system/ironclad-restore.service
"
    if [ -z "$D" ]; then systemctl daemon-reload >/dev/null 2>&1 || true; systemctl enable ironclad-restore.service >/dev/null 2>&1 \
      && say "Boot/resume restore service enabled (systemd)." || warn "could not enable the restore service"; fi
  elif [ -d /etc/cron.d ]; then
    printf '%s\n' "@reboot root $OPT/ironclad-helper --restore >/dev/null 2>&1" > "$D/etc/cron.d/ironclad-restore"
    MANIFEST="$MANIFEST/etc/cron.d/ironclad-restore
"
    say "Boot restore installed (cron @reboot, no systemd on this system)."
  else
    warn "No systemd and no /etc/cron.d: remembered settings will only be re-applied when you run:  sudo $OPT/ironclad-helper --restore"
  fi
fi

printf '%s' "$MANIFEST" > "$D$OPT/MANIFEST"
if [ "$MODE" = system ]; then chown -R root:root "$D$OPT" 2>/dev/null || true; chmod 755 "$D$OPT"; fi

# ---------------------------------------------------------------- finish: self-test, restore, user setup
if [ -z "$D" ]; then
  have update-desktop-database && update-desktop-database "$APPS" >/dev/null 2>&1 || true
  have gtk-update-icon-cache && gtk-update-icon-cache -q -t -f "${ICONS%/scalable/apps}" >/dev/null 2>&1 || true
  have restorecon && restorecon -R "$OPT" "$BIN/ironclad" "$APPS/ironclad.desktop" >/dev/null 2>&1 || true   # SELinux (Fedora, RHEL)

  step "Self-test"
  PYTHONDONTWRITEBYTECODE=1 python3 -c "
import sys; sys.path.insert(0, '$OPT')
import ironclad_core, ironclad_gpu, ironclad_biomgr, ironclad_power, ironclad_audio, ironclad_services, ironclad_display, ironclad_clipguard, ironclad_engine, ironclad_guard, ironclad_sys, ironclad_settings, ironclad_waybar, ironclad_watch
import ironclad_ui, ironclad_telemetry, ironclad_pages, ironclad_pages_sys, ironclad_gtk, ironclad_gtk_pages, ironclad_cooling, ironclad_kbd, ironclad_gtk_hw, ironclad_uicore, ironclad_theme, ironclad_connectivity, ironclad_health, ironclad_peripherals, ironclad_secview, ironclad_capmap, ironclad_widgets, ironclad_gui" 2>/dev/null && say "all modules load" || die "the installed modules failed to load. Run:  python3 $OPT/ironclad_gui.py --doctor"
  if "$OPT/ironclad-helper" --apply '[]' --dry-run >/dev/null 2>&1; then say "root helper OK"; else warn "root helper self-test failed: run  $OPT/ironclad-helper --status"; fi
  if [ "$MODE" = system ] && [ "$(id -u)" -eq 0 ]; then
    "$OPT/ironclad-helper" --restore >/dev/null 2>&1 && say "remembered settings and authorized devices re-applied" || true
  fi

  if [ -n "$REAL_USER" ]; then
    DO=0
    case "$USER_SETUP" in yes) DO=1 ;; no) DO=0 ;; *) confirm "Switch on real-time protection and the Waybar alert module for $REAL_USER?" && DO=1 ;; esac
    if [ "$DO" = 1 ]; then
      step "Setting up real-time protection for $REAL_USER"
      run_as_user "$REAL_USER" "$BIN/ironclad" --setup-user 2>&1 | sed 's/^/   /' || warn "user setup did not finish; run later as yourself:  ironclad --setup-user"
    else
      say "Later, as your normal user, run:  ironclad --setup-user"
    fi
  fi
fi

step "Done"
say "Open IRONCLAD from your application menu, or run:  ironclad"
[ "$MODE" = user ] && say "User install: make sure $BIN is in your PATH. Privileged actions use sudo/pkexec (DEV MODE badge)."
if [ -z "$D" ] && [ "$MODE" = system ] && ! polkit_agent_running; then
  say ""
  say "To get fingerprint/password pop-ups, start a polkit agent from your desktop/compositor. IRONCLAD works without one"
  say "(it asks for your password in its own window), but with one you can use your fingerprint. Examples:"
  say "   Hyprland:  pacman -S hyprpolkitagent     then add to hyprland.conf:   exec-once = systemctl --user start hyprpolkitagent"
  say "   Sway / i3: install polkit-gnome or lxqt-policykit and autostart it"
fi
have clamscan || say "Tip: for much stronger malware detection install ClamAV:  $(install_cmd) $(pkg clam)  then  sudo freshclam  and enable clamav-daemon (needs ~1 GB RAM)."
say "Check everything any time with:  ironclad --doctor"
say "Remove it with:  $( [ "$MODE" = user ] && echo 'sh install.sh --user --uninstall' || echo 'sudo sh install.sh --uninstall' )   (your data is kept)"
