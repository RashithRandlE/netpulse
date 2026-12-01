# NetPulse

A small Linux desktop app for understanding network usage. **Closing the window keeps NetPulse running in the tray.** Opening the app requests system permission and starts capture. The X button hides the window without stopping capture. If capture is paused, it stays paused. Choose **••• → Run in background** to hide the window and keep tracking. Reopen NetPulse from the desktop shortcut or Applications to show the same running instance. Choose **••• → Quit NetPulse completely** to save usage, stop capture, and exit. No OS service or login startup is installed.

## Install and open

Debian desktop dependencies (if missing):

```sh
sudo apt install python3 python3-gi gir1.2-gtk-3.0 gir1.2-webkit2-4.1 gir1.2-ayatanaappindicator3-0.1 policykit-1
```

From this directory, as your normal user:

```sh
./install.sh
```

Open **NetPulse** from Applications or the desktop shortcut. Some desktops require “Allow Launching” once. A system authentication prompt authorizes the temporary packet-capture helper. Cancelling leaves history available without recording. The installer disables a previous NetPulse system service if one is present, requesting system permission for that migration. It never enables a service.

Run directly without installation:

```sh
python3 netpulse.py
```

## Tray icon

NetPulse keeps a native tray icon while the app is running, including when its window is hidden. The green badge means capture is active. A gray pause badge means no capture, amber means waiting/stopping, and red means capture failed. Click the icon for the current state, **Open NetPulse**, **Pause/Start capture**, and **Quit NetPulse completely**. Quitting removes the icon and stops capture.

On GNOME, the panel needs the AppIndicator/KStatusNotifier extension (already enabled on this computer). The icon uses the desktop's normal indicator area; it is not a pinned launcher and disappears when NetPulse exits.

## Background mode and quitting

- **Run in background** in the **•••** menu starts or continues capture and hides the window.
- **Settings → Start in background when I launch NetPulse** remembers your preference for future launches. It does not enable login startup.
- Reopening the desktop shortcut shows the existing app without starting another collector.
- **Quit NetPulse completely** always stops capture and exits, regardless of the launch preference. The X button only hides the window; it never resumes paused capture.
- Right-click the launcher for **Start in background** and **Quit NetPulse completely** where supported by your desktop.
- From a terminal: `netpulse open --background` or `netpulse quit`.
- New capture errors bring the hidden window back once so permission or network problems are visible. Dismissing that window with X leaves it in the tray.

## 90s desktop design

NetPulse uses a classic gray desktop interface with a blue title bar, beveled buttons, square tab controls, inset counters and tables, and a green-on-black live graph. The title-bar buttons minimize, maximize/restore, and close to the tray. Drag the blue title bar to move the window, or drag its edges to resize.

Pixel-style launcher, tab, counter, and tray icons match the classic desktop theme. Menus support Alt+F/Alt+V, arrow-key navigation and Escape; F1 opens Help, and Ctrl+Tab changes screens.

Choose **Classic gray**, **Classic dark**, or **System** from the Appearance selector. The File menu contains reports, tracking controls, and full Quit; View selects a screen or reveals the chart; Tools opens Settings; Help explains the main controls. Live upload/download speeds and per-app totals remain visible in the main table.

## Interface

- **Data usage:** separate live download and upload speed cards; live speeds and downloaded/uploaded totals for every application and service; period selection, speed sorting, search, and CSV reports. Speeds are always current, while totals use the selected period.
- **Live connections:** observed connections from the last 30 seconds.
- **Daily history:** locally saved daily totals, retained across sessions.
- **Settings:** network interface and persistent custom domain rules. Pause before changing interfaces.
- **Appearance:** System, Light, or Dark, saved across launches. All assets are local; no CDN or web fonts.

## What is measured

The helper uses `AF_PACKET` for IPv4/IPv6 traffic and `/proc` to attribute sockets to applications. LAN traffic is included; loopback is excluded. Counts include IP headers and retransmissions. Other IP protocols are counted under Unattributed when there is no socket owner. Very short connections can finish between process scans and remain unattributed. Processes in other network namespaces may also be unattributed.

DNS responses and visible TLS ClientHello/HTTP hostnames provide **best-effort** service names. Consecutive TCP segments of an initial TLS record are buffered, but this is not a full TCP reassembly engine. QUIC payload decryption and ECH are not implemented. Encrypted DNS, DNS via a loopback resolver, shared CDN addresses, tunnels, or connections opened before capture may prevent accurate service identification. Unknown endpoints remain visible rather than inventing names. DNS associations expire after five minutes; they are hints, not authoritative DNS cache entries.

All-interface capture can observe the same traffic at multiple layers with VPNs, bridges, or containers. Select a single relevant interface in Settings for those configurations. Host-to-host loopback is excluded. Kernel receive-buffer drops and NIC offload can affect precision at high throughput; this is an observational monitor, not a billing meter.

## Privacy and lifetime

The UI, HTTP loopback server, and SQLite database run as your normal user. Only the temporary helper is privileged. It sends accounting records through an anonymous pipe and never writes the database. Quitting the app closes its control pipe; hiding the window keeps the owning app alive. On quit, EOF stops capture and flushes the final batch. Missing heartbeats also stop the helper within eight seconds. UI-process termination closes the pipe even if normal cleanup cannot run; unsaved in-flight records can be lost on a crash. Nothing restarts the helper automatically.

The UI API binds only to `127.0.0.1` on a random port and requires a random per-launch token. There is no telemetry or cloud upload. History is in `~/.local/share/netpulse/usage.db` (override with `NETPULSE_DATA_DIR`). UI preferences are alongside it. Installed application files are in `~/.local/share/netpulse/app`. A legacy `/var/lib/netpulse/usage.db` is preserved and not automatically merged.

## CLI

The CLI reads the same personal database as the desktop app. It does not start capture for queries.

```sh
~/.local/bin/netpulse summary --period today
~/.local/bin/netpulse app Firefox --period 30d
~/.local/bin/netpulse history --days 30
~/.local/bin/netpulse history --months 12
~/.local/bin/netpulse export --period 30d --format csv > usage.csv
~/.local/bin/netpulse rules add --domain example.com --service "My workspace"
```

`python3 netpulse.py demo --seed-only` seeds a **separate** `demo.db`, never live history. Demo data is not shown in the live desktop app. `start` is an alias for opening the desktop window, not a daemon command.

## Development checks

```sh
python3 -m unittest discover -s tests -v
bash -n install.sh
# Optional: exercise real desktop windows with an isolated fake capture helper
python3 tests/native_background_check.py
```

## Uninstall

```sh
./install.sh --uninstall
```

This removes the desktop launchers and app files, preserving history. Quit NetPulse completely before installing an update or uninstalling it.
