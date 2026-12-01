# NetPulse

A zero-dependency Linux desktop & CLI network monitor for tracking per-application and per-service bandwidth usage using raw `AF_PACKET` sockets, `/proc` socket attribution, and best-effort TLS SNI / HTTP / DNS inspection.

![NetPulse Dashboard](screenshots/dashboard.png)

## Highlights

- **Per-app & per-service breakdown:** Live download/upload speeds and historical totals grouped by application and detected service/domain.
- **90s classic desktop UI:** Local WebKit2GTK window with classic gray/dark/system themes, native tray icon, and zero external web fonts or CDNs.
- **Privacy-first:** All UI, loopback API (`127.0.0.1` with per-launch random token), and SQLite storage (`~/.local/share/netpulse/usage.db`) run as your normal user—only the temporary `pkexec` capture helper is privileged.
- **CLI & CSV export:** Query summaries, daily/monthly history, custom domain rules, or export CSV reports from the terminal.

## Quick start

Install Debian desktop dependencies (if missing):

```sh
sudo apt install python3 python3-gi gir1.2-gtk-3.0 gir1.2-webkit2-4.1 gir1.2-ayatanaappindicator3-0.1 policykit-1
```

Install or run directly from `netpulse/`:

```sh
cd netpulse
./install.sh
# or run without installing:
python3 netpulse.py
```

Seed an isolated demo database without touching live history:

```sh
python3 netpulse/netpulse.py demo --seed-only
```

## Documentation

See [netpulse/README.md](netpulse/README.md) for full details on tray behavior, background mode, measurement methodology, CLI commands, and development tests.
