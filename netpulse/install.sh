#!/usr/bin/env bash
# Per-user desktop installation. Never enables a service or autostart entry.
set -euo pipefail
SOURCE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ "$EUID" -eq 0 ]]; then
  echo 'Run this installer as your normal desktop user, without sudo.' >&2
  exit 1
fi
DATA_ROOT="${XDG_DATA_HOME:-$HOME/.local/share}"
APP_DIR="$DATA_ROOT/netpulse/app"
APPLICATIONS_DIR="$DATA_ROOT/applications"
DESKTOP_DIR="$(xdg-user-dir DESKTOP 2>/dev/null || printf '%s/Desktop' "$HOME")"

# A previous always-on install must be disabled before replacing it.
if systemctl is-enabled --quiet netpulse.service 2>/dev/null || systemctl is-active --quiet netpulse.service 2>/dev/null; then
  echo 'Disabling the previous NetPulse background service (system permission required).'
  pkexec /usr/bin/systemctl disable --now netpulse.service
fi
if systemctl --user is-enabled --quiet netpulse.service 2>/dev/null || systemctl --user is-active --quiet netpulse.service 2>/dev/null; then
  systemctl --user disable --now netpulse.service
fi

if [[ "${1:-}" == '--uninstall' ]]; then
  rm -f "$APPLICATIONS_DIR/netpulse.desktop" "$DESKTOP_DIR/netpulse.desktop" "$HOME/.local/bin/netpulse"
  rm -rf "$APP_DIR"
  echo "NetPulse removed. History preserved in $DATA_ROOT/netpulse."
  exit 0
fi
/usr/bin/python3 - <<'PY'
import gi
gi.require_version('Gtk', '3.0')
gi.require_version('WebKit2', '4.1')
gi.require_version('AyatanaAppIndicator3', '0.1')
PY
command -v pkexec >/dev/null || { echo 'Install policykit-1 first.' >&2; exit 1; }
mkdir -p "$APP_DIR" "$APPLICATIONS_DIR" "$HOME/.local/bin" "$DESKTOP_DIR"
for file in netpulse.py session.py desktop.py tray.py dashboard.html netpulse.svg; do
  if [[ "$SOURCE_DIR" != "$APP_DIR" ]]; then
    install -m 644 "$SOURCE_DIR/$file" "$APP_DIR/$file"
  fi
done
mkdir -p "$APP_DIR/icons"
if [[ "$SOURCE_DIR" != "$APP_DIR" ]]; then
  install -m 644 "$SOURCE_DIR"/icons/netpulse-tray-*.svg "$APP_DIR/icons/"
fi
NETPULSE_INSTALL_DIR="$APP_DIR" NETPULSE_APPLICATIONS_DIR="$APPLICATIONS_DIR" NETPULSE_DESKTOP_DIR="$DESKTOP_DIR" /usr/bin/python3 - <<'PY'
import os
from pathlib import Path
import shlex
app = Path(os.environ['NETPULSE_INSTALL_DIR'])
launcher = Path.home() / '.local/bin/netpulse'
launcher.write_text('#!/bin/sh\nexec /usr/bin/python3 ' + shlex.quote(str(app / 'netpulse.py')) + ' "$@"\n')
launcher.chmod(0o755)
# Desktop Exec has its own escaping rules, separate from shell quoting.
quoted = str(app / 'netpulse.py').replace('\\', '\\\\').replace('"', '\\"').replace('`', '\\`').replace('$', '\\$').replace('%', '%%')
content = f'''[Desktop Entry]
Version=1.0
Type=Application
Name=NetPulse
Comment=Network usage with optional background capture
Exec=/usr/bin/python3 "{quoted}" open
Icon={app / "netpulse.svg"}
Terminal=false
Categories=Network;Monitor;
StartupWMClass=NetPulse
StartupNotify=true
Actions=Background;Quit;

[Desktop Action Background]
Name=Start in background
Exec=/usr/bin/python3 "{quoted}" open --background

[Desktop Action Quit]
Name=Quit NetPulse completely
Exec=/usr/bin/python3 "{quoted}" quit
'''
for directory in ('NETPULSE_APPLICATIONS_DIR', 'NETPULSE_DESKTOP_DIR'):
    path = Path(os.environ[directory]) / 'netpulse.desktop'
    path.write_text(content)
    path.chmod(0o755)
PY
gio set "$DESKTOP_DIR/netpulse.desktop" metadata::trusted true 2>/dev/null || true
if command -v update-desktop-database >/dev/null; then update-desktop-database "$APPLICATIONS_DIR"; fi
echo 'NetPulse installed in your Applications menu and on your Desktop.'
echo 'Open normally, or use Start in background. Quit NetPulse completely stops capture and exits.'
echo 'No service or login startup was installed. Existing history is preserved.'
