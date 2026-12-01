#!/usr/bin/env python3
"""NetPulse: on-demand network accounting for Linux.
The desktop app owns persistence; its temporary capture helper exits on pipe EOF.
TLS SNI and plain DNS provide best-effort service names; encrypted DNS, ECH,
QUIC without visible DNS, tunnels, and pre-existing connections may show IPs.
"""

import argparse
import contextlib
import fcntl
import select
import csv
import datetime as dt
import glob
import ipaddress
import json
import os
import pathlib
import signal
import socket
import sqlite3
import struct
import sys
import threading
import time
import urllib.parse
from collections import defaultdict

VERSION = "2.0.0"

# Default paths (automatically falls back to ~/.local/share/netpulse when run without root)
def get_data_dir() -> pathlib.Path:
    env_dir = os.environ.get("NETPULSE_DATA_DIR")
    if env_dir:
        p = pathlib.Path(env_dir)
    else:
        p = pathlib.Path(os.environ.get("XDG_DATA_HOME", pathlib.Path.home() / ".local" / "share")) / "netpulse"
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    return p


# ---------------------------------------------------------------------------
# 1. Smart Domain -> Service Classifier ("if related to youtube say YouTube")
# ---------------------------------------------------------------------------

DEFAULT_SERVICE_RULES = [
    # Video & Streaming
    ("youtube.com", "YouTube"),
    ("googlevideo.com", "YouTube"),
    ("ytimg.com", "YouTube"),
    ("youtu.be", "YouTube"),
    ("youtubei.googleapis.com", "YouTube"),
    ("youtube-nocookie.com", "YouTube"),
    ("ggpht.com", "YouTube"),
    ("netflix.com", "Netflix"),
    ("nflxvideo.net", "Netflix"),
    ("nflxso.net", "Netflix"),
    ("nflximg.net", "Netflix"),
    ("nflxext.com", "Netflix"),
    ("twitch.tv", "Twitch"),
    ("ttvnw.net", "Twitch"),
    ("jtvnw.net", "Twitch"),
    ("live-video.net", "Twitch"),
    ("spotify.com", "Spotify"),
    ("scdn.co", "Spotify"),
    ("spotifycdn.com", "Spotify"),
    ("pscdn.co", "Spotify"),
    ("audio-ak-spotify-com.akamaized.net", "Spotify"),
    # Social & Messaging
    ("facebook.com", "Facebook"),
    ("fbcdn.net", "Facebook"),
    ("fbsbx.com", "Facebook"),
    ("fb.com", "Facebook"),
    ("messenger.com", "Facebook"),
    ("facebook.net", "Facebook"),
    ("instagram.com", "Instagram"),
    ("cdninstagram.com", "Instagram"),
    ("whatsapp.com", "WhatsApp"),
    ("whatsapp.net", "WhatsApp"),
    ("reddit.com", "Reddit"),
    ("redd.it", "Reddit"),
    ("redditmedia.com", "Reddit"),
    ("redditstatic.com", "Reddit"),
    ("discord.com", "Discord"),
    ("discordapp.com", "Discord"),
    ("discordapp.net", "Discord"),
    ("discord.gg", "Discord"),
    ("discord.media", "Discord"),
    ("telegram.org", "Telegram"),
    ("t.me", "Telegram"),
    ("tdesktop.com", "Telegram"),
    ("tiktok.com", "TikTok"),
    ("tiktokcdn.com", "TikTok"),
    ("twitter.com", "X (Twitter)"),
    ("x.com", "X (Twitter)"),
    ("twimg.com", "X (Twitter)"),
    # Dev, Cloud & AI
    ("github.com", "GitHub"),
    ("githubusercontent.com", "GitHub"),
    ("githubassets.com", "GitHub"),
    ("ghcr.io", "GitHub"),
    ("gitlab.com", "GitLab"),
    ("openai.com", "ChatGPT"),
    ("chatgpt.com", "ChatGPT"),
    ("oaistatic.com", "ChatGPT"),
    ("oaiusercontent.com", "ChatGPT"),
    ("anthropic.com", "Claude"),
    ("claude.ai", "Claude"),
    ("debian.org", "Debian Mirrors"),
    ("pypi.org", "Python PyPI"),
    ("files.pythonhosted.org", "Python PyPI"),
    ("npmjs.org", "npm Registry"),
    ("docker.io", "Docker Hub"),
    ("docker.com", "Docker Hub"),
    # Gaming
    ("steampowered.com", "Steam"),
    ("steamcontent.com", "Steam"),
    ("steamstatic.com", "Steam"),
    ("steamcommunity.com", "Steam"),
    ("steamserver.net", "Steam"),
    # General Tech Platforms
    ("google.com", "Google"),
    ("googleapis.com", "Google"),
    ("gstatic.com", "Google"),
    ("1e100.net", "Google"),
    ("googleusercontent.com", "Google"),
    ("cloudflare.com", "Cloudflare"),
    ("cloudflare.net", "Cloudflare"),
    ("amazonaws.com", "Amazon / AWS"),
    ("cloudfront.net", "Amazon / AWS"),
    ("amazon.com", "Amazon / AWS"),
    ("microsoft.com", "Microsoft"),
    ("msedge.net", "Microsoft"),
    ("live.com", "Microsoft"),
    ("office.com", "Microsoft"),
    ("apple.com", "Apple"),
    ("icloud.com", "Apple"),
    ("zoom.us", "Zoom"),
    ("slack.com", "Slack"),
    ("slack-edge.com", "Slack"),
]

# Multi-part TLDs for clean eTLD+1 extraction on unknown domains
MULTI_PART_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.jp", "co.in", "com.br", "com.sg", "co.nz", "co.za", "lk", "ac.lk", "gov.lk"
}


class ServiceClassifier:
    def __init__(self, custom_rules=None):
        # Sort longer suffixes first so specific subdomains (e.g. youtubei.googleapis.com)
        # match before broader ones (googleapis.com).
        rules = list(DEFAULT_SERVICE_RULES)
        if custom_rules:
            rules = list(custom_rules) + rules
        self.rules = sorted(rules, key=lambda item: len(item[0]), reverse=True)

    def add_rule(self, suffix: str, service: str):
        suffix = suffix.strip().lower().lstrip("*.")
        self.rules.append((suffix, service.strip()))
        self.rules.sort(key=lambda item: len(item[0]), reverse=True)

    def classify(self, domain_or_ip: str) -> str:
        if not domain_or_ip:
            return "Unknown Endpoint"
        host = domain_or_ip.strip().lower().rstrip(".")

        # Check if raw IP
        try:
            ip_obj = ipaddress.ip_address(host)
            if ip_obj.is_private:
                return "Local Network (LAN)"
            return f"Direct IP ({host})"
        except ValueError:
            pass

        for suffix, service in self.rules:
            if host == suffix or host.endswith("." + suffix):
                return service

        # Heuristic keyword checks for common CDN patterns
        if "youtube" in host or "googlevideo" in host or "ytimg" in host:
            return "YouTube"
        if "fbcdn" in host or "facebook" in host:
            return "Facebook"
        if "nflx" in host or "netflix" in host:
            return "Netflix"
        if "steam" in host:
            return "Steam"

        # Extract base eTLD+1 domain (e.g. en.wikipedia.org -> wikipedia.org)
        parts = host.split(".")
        if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_PART_TLDS:
            base = ".".join(parts[-3:])
        elif len(parts) >= 2:
            base = ".".join(parts[-2:])
        else:
            base = host
        return base


# ---------------------------------------------------------------------------
# 2. Protocol Parsers: TLS ClientHello SNI, HTTP Host, DNS Replies
# ---------------------------------------------------------------------------

def extract_tls_sni(payload: bytes) -> str:
    """
    Parses a TCP payload for a TLS ClientHello record and returns the SNI hostname,
    or a cleartext HTTP Host header.
    """
    n = len(payload)

    # 1. Standard TLS Record (ContentType 0x16 = Handshake, HandshakeType 0x01 = ClientHello)
    if n >= 43 and payload[0] == 0x16 and payload[1] == 0x03 and payload[5] == 0x01:
        try:
            pos = 5 + 4 + 2 + 32  # Skip record hdr (5), handshake hdr (4), version (2), random (32)
            if pos >= n:
                return ""
            session_id_len = payload[pos]
            pos += 1 + session_id_len
            if pos + 2 > n:
                return ""
            cipher_len = struct.unpack("!H", payload[pos:pos + 2])[0]
            pos += 2 + cipher_len
            if pos + 1 > n:
                return ""
            comp_len = payload[pos]
            pos += 1 + comp_len
            if pos + 2 > n:
                return ""
            ext_total_len = struct.unpack("!H", payload[pos:pos + 2])[0]
            pos += 2
            end_ext = min(n, pos + ext_total_len)
            while pos + 4 <= end_ext:
                ext_type, ext_len = struct.unpack("!HH", payload[pos:pos + 4])
                pos += 4
                if ext_type == 0x0000 and pos + 5 <= end_ext:  # server_name extension
                    list_len = struct.unpack("!H", payload[pos:pos + 2])[0]
                    name_type = payload[pos + 2]
                    name_len = struct.unpack("!H", payload[pos + 3:pos + 5])[0]
                    if name_type == 0 and pos + 5 + name_len <= end_ext:
                        sni = payload[pos + 5:pos + 5 + name_len].decode("ascii", errors="ignore")
                        if "." in sni:
                            return sni.lower()
                pos += ext_len
        except Exception:
            pass

    # 2. Cleartext HTTP Host header check
    if payload.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT ", b"CONNECT ")):
        try:
            head = payload[:512].decode("latin1", errors="ignore")
            for line in head.split("\r\n"):
                if line.lower().startswith("host:"):
                    host = line.split(":", 1)[1].strip().split(":")[0]
                    if "." in host:
                        return host.lower()
        except Exception:
            pass

    return ""


def _read_dns_name(packet: bytes, offset: int, max_jumps: int = 10):
    labels = []
    pos = offset
    jumped = False
    orig_next = offset
    jumps = 0

    while pos < len(packet) and jumps < max_jumps:
        length = packet[pos]
        if length == 0:
            if not jumped:
                orig_next = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(packet):
                break
            if not jumped:
                orig_next = pos + 2
            pos = ((length & 0x3F) << 8) | packet[pos + 1]
            jumped = True
            jumps += 1
            continue
        pos += 1
        if pos + length > len(packet):
            break
        labels.append(packet[pos:pos + length].decode("ascii", errors="ignore"))
        pos += length

    return ".".join(labels).lower(), orig_next


def parse_dns_response(payload: bytes):
    """
    Parses a UDP DNS response payload (from port 53) and returns a dict mapping
    resolved IPv4/IPv6 strings -> queried domain name.
    """
    results = {}
    if len(payload) < 12:
        return results
    try:
        flags, qdcount, ancount, _, _ = struct.unpack("!HHHHH", payload[2:12])
        if (flags & 0x8000) == 0 or ancount == 0:  # Not a response or 0 answers
            return results
        pos = 12
        query_name = ""
        for _ in range(qdcount):
            qname, pos = _read_dns_name(payload, pos)
            if not query_name:
                query_name = qname
            pos += 4  # qtype + qclass
            if pos > len(payload):
                return results

        cname_map = {}
        ip_records = []
        for _ in range(ancount):
            if pos >= len(payload):
                break
            rname, pos = _read_dns_name(payload, pos)
            if pos + 10 > len(payload):
                break
            rtype, rclass, _, rdlen = struct.unpack("!HHIH", payload[pos:pos + 10])
            pos += 10
            if pos + rdlen > len(payload):
                break
            rdata = payload[pos:pos + rdlen]
            if rtype == 5 and rclass == 1:  # CNAME
                cname_target, _ = _read_dns_name(payload, pos)
                if rname and cname_target:
                    cname_map[cname_target] = rname
            elif rtype == 1 and rclass == 1 and rdlen == 4:  # A record
                ip_str = socket.inet_ntop(socket.AF_INET, rdata)
                ip_records.append((ip_str, rname or query_name))
            elif rtype == 28 and rclass == 1 and rdlen == 16:  # AAAA record
                ip_str = socket.inet_ntop(socket.AF_INET6, rdata)
                ip_records.append((ip_str, rname or query_name))
            pos += rdlen

        for ip_str, rname in ip_records:
            # Prefer original query name or CNAME chain root
            domain = query_name or rname
            results[ip_str] = domain
    except Exception:
        pass
    return results


# ---------------------------------------------------------------------------
# 3. Kernel Socket -> Process Application Name Resolver (/proc)
# ---------------------------------------------------------------------------

FRIENDLY_APP_NAMES = {
    "firefox": "Firefox",
    "firefox-esr": "Firefox",
    "firefox-bin": "Firefox",
    "web content": "Firefox",
    "isolated web co": "Firefox",
    "socket process": "Firefox",
    "privileged cont": "Firefox",
    "chrome": "Chrome",
    "google-chrome": "Chrome",
    "chromium": "Chromium",
    "brave": "Brave",
    "vivaldi-bin": "Vivaldi",
    "msedge": "Microsoft Edge",
    "spotify": "Spotify",
    "discord": "Discord",
    "steam": "Steam",
    "steamwebhelper": "Steam",
    "telegram-deskto": "Telegram",
    "slack": "Slack",
    "zoom": "Zoom",
    "code": "VS Code",
    "curl": "cURL",
    "wget": "Wget",
    "git-remote-http": "Git",
    "git": "Git",
    "apt": "APT (Debian)",
    "apt-get": "APT (Debian)",
    "http": "APT (Debian)",
    "https": "APT (Debian)",
    "transmission-gt": "Transmission",
    "qbittorrent": "qBittorrent",
    "mpv": "MPV Player",
    "vlc": "VLC Player",
    "python3": "Python3",
    "node": "Node.js",
}


class ProcessMapper:
    """
    Maps (proto, local_ip, local_port, remote_ip, remote_port) or (proto, local_port)
    to a friendly Linux application name by reading /proc/net/{tcp,tcp6,udp,udp6}
    and /proc/<pid>/fd/* with parent-process tree walking.
    """

    def __init__(self):
        self.flow_to_app = {}
        self.port_to_app = {}
        self.inode_to_app = {}
        self.last_proc_scan = 0.0
        self.lock = threading.Lock()

    def _resolve_pid_app_name(self, pid: str) -> str:
        """
        Walks up the parent PID tree (/proc/<pid>/stat) to check if a subprocess
        (like Firefox's 'Socket Process' or APT's 'http' worker) belongs to a
        top-level desktop application.
        """
        visited = set()
        curr_pid = str(pid)
        best_candidate = ""

        while curr_pid and curr_pid not in visited and curr_pid != "0" and curr_pid != "1":
            visited.add(curr_pid)
            try:
                with open(f"/proc/{curr_pid}/comm", "r", encoding="utf-8", errors="ignore") as f:
                    comm = f.read().strip()
            except OSError:
                break

            low_comm = comm.lower()
            if low_comm in ("firefox", "firefox-esr", "chrome", "chromium", "brave", "steam", "discord", "spotify", "code", "vlc", "mpv", "apt", "apt-get"):
                return FRIENDLY_APP_NAMES.get(low_comm, comm)

            if not best_candidate:
                best_candidate = FRIENDLY_APP_NAMES.get(low_comm, comm)

            # Check parent PID via /proc/<pid>/stat
            try:
                with open(f"/proc/{curr_pid}/stat", "r", encoding="utf-8", errors="ignore") as f:
                    stat_str = f.read()
                rpar = stat_str.rfind(")")
                if rpar != -1:
                    fields = stat_str[rpar + 2:].split()
                    ppid = fields[1]
                    curr_pid = ppid
                else:
                    break
            except OSError:
                break

        return best_candidate or "System / Kernel"

    @staticmethod
    def _address(value):
        host, port = value.split(":")
        raw = bytes.fromhex(host)
        if len(raw) == 4:
            host = socket.inet_ntop(socket.AF_INET, raw[::-1])
        else:
            raw = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
            host = socket.inet_ntop(socket.AF_INET6, raw)
        parsed = ipaddress.ip_address(host)
        if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped:
            host = str(parsed.ipv4_mapped)
        return host, int(port, 16)

    def refresh_tables(self, force=False):
        now = time.monotonic()
        if not force and now - self.last_proc_scan < 1.0:
            return
        with self.lock:
            self.last_proc_scan = now
            sockets = []
            for proto, name in (("TCP", "tcp"), ("TCP", "tcp6"), ("UDP", "udp"), ("UDP", "udp6")):
                try:
                    with open("/proc/net/" + name) as f:
                        lines = f.readlines()[1:]
                except OSError:
                    continue
                for line in lines:
                    fields = line.split()
                    if len(fields) < 10 or fields[9] == "0":
                        continue
                    try:
                        sockets.append((proto, *self._address(fields[1]), *self._address(fields[2]), fields[9]))
                    except (ValueError, OSError):
                        continue
            wanted = {row[-1] for row in sockets}
            owners = {}
            for pid_dir in glob.glob("/proc/[0-9]*"):
                try:
                    fds = os.listdir(pid_dir + "/fd")
                except OSError:
                    continue
                app = None
                for fd in fds:
                    try:
                        target = os.readlink(pid_dir + "/fd/" + fd)
                    except OSError:
                        continue
                    if target.startswith("socket:[") and target[8:-1] in wanted:
                        if app is None:
                            app = self._resolve_pid_app_name(pid_dir.rsplit("/", 1)[-1])
                        owners[target[8:-1]] = app
            flows, ports = {}, {}
            for proto, lip, lp, rip, rp, inode in sockets:
                if inode not in owners:
                    continue
                app = owners[inode]
                flows[(proto, lip, lp, rip, rp)] = app
                if rp == 0:
                    ports[(proto, lip, lp)] = app
            # Replace snapshots, so vanished sockets cannot own reused ports.
            self.inode_to_app = owners
            self.flow_to_app = flows
            self.port_to_app = ports

    def lookup(self, proto, local_ip, local_port, remote_ip, remote_port):
        self.refresh_tables()
        return (self.flow_to_app.get((proto, local_ip, local_port, remote_ip, remote_port))
                or self.port_to_app.get((proto, local_ip, local_port))
                or self.port_to_app.get((proto, "0.0.0.0", local_port))
                or self.port_to_app.get((proto, "::", local_port))
                or "Unattributed")


# ---------------------------------------------------------------------------
# 4. SQLite Storage Engine (Hourly, Day-by-Day & Monthly Rollups)
# ---------------------------------------------------------------------------

class UsageDatabase:
    def __init__(self, db_path: pathlib.Path):
        self.db_path = db_path
        self.lock = threading.Lock()
        self._init_db()
        self.db_path.chmod(0o600)

    @contextlib.contextmanager
    def _connect(self):
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self):
        with self.lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS hourly_usage (
                    hour_bucket TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    service_name TEXT NOT NULL,
                    sample_domain TEXT NOT NULL DEFAULT '',
                    rx_bytes INTEGER NOT NULL DEFAULT 0,
                    tx_bytes INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (hour_bucket, app_name, service_name)
                );

                CREATE TABLE IF NOT EXISTS daily_usage (
                    day_date TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    service_name TEXT NOT NULL,
                    sample_domain TEXT NOT NULL DEFAULT '',
                    rx_bytes INTEGER NOT NULL DEFAULT 0,
                    tx_bytes INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (day_date, app_name, service_name)
                );

                CREATE TABLE IF NOT EXISTS custom_rules (
                    domain_suffix TEXT PRIMARY KEY,
                    service_name TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_daily_date ON daily_usage(day_date);
                CREATE INDEX IF NOT EXISTS idx_daily_app ON daily_usage(app_name);
                CREATE INDEX IF NOT EXISTS idx_hourly_bucket ON hourly_usage(hour_bucket);
                """
            )

    def flush_batch(self, records):
        """
        records: list of (dt_obj, app_name, service_name, sample_domain, rx_bytes, tx_bytes)
        """
        if not records:
            return
        with self.lock, self._connect() as conn:
            for ts, app, service, domain, rx, tx in records:
                hour_str = ts.strftime("%Y-%m-%d %H:00")
                day_str = ts.strftime("%Y-%m-%d")
                conn.execute(
                    """
                    INSERT INTO hourly_usage (hour_bucket, app_name, service_name, sample_domain, rx_bytes, tx_bytes)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(hour_bucket, app_name, service_name) DO UPDATE SET
                        rx_bytes = rx_bytes + excluded.rx_bytes,
                        tx_bytes = tx_bytes + excluded.tx_bytes,
                        sample_domain = CASE WHEN excluded.sample_domain != '' THEN excluded.sample_domain ELSE hourly_usage.sample_domain END
                    """,
                    (hour_str, app, service, domain, rx, tx),
                )
                conn.execute(
                    """
                    INSERT INTO daily_usage (day_date, app_name, service_name, sample_domain, rx_bytes, tx_bytes)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(day_date, app_name, service_name) DO UPDATE SET
                        rx_bytes = rx_bytes + excluded.rx_bytes,
                        tx_bytes = tx_bytes + excluded.tx_bytes,
                        sample_domain = CASE WHEN excluded.sample_domain != '' THEN excluded.sample_domain ELSE daily_usage.sample_domain END
                    """,
                    (day_str, app, service, domain, rx, tx),
                )

    def _date_filter_clause(self, period: str):
        today = dt.date.today()
        if period == "today":
            return "day_date = ?", [today.isoformat()]
        if period == "yesterday":
            yest = today - dt.timedelta(days=1)
            return "day_date = ?", [yest.isoformat()]
        if period == "7d":
            start = today - dt.timedelta(days=6)
            return "day_date >= ?", [start.isoformat()]
        if period == "30d":
            start = today - dt.timedelta(days=29)
            return "day_date >= ?", [start.isoformat()]
        if period == "month":
            prefix = today.strftime("%Y-%m")
            return "day_date LIKE ?", [f"{prefix}%"]
        return "1=1", []

    def query_app_service_summary(self, period: str = "today", app_filter: str = None):
        where_sql, params = self._date_filter_clause(period)
        if app_filter:
            where_sql += " AND LOWER(app_name) = LOWER(?)"
            params.append(app_filter)

        sql = f"""
            SELECT app_name, service_name, MAX(sample_domain) AS sample_domain,
                   SUM(rx_bytes) AS rx_bytes, SUM(tx_bytes) AS tx_bytes,
                   SUM(rx_bytes + tx_bytes) AS total_bytes
            FROM daily_usage
            WHERE {where_sql}
            GROUP BY app_name, service_name
            ORDER BY total_bytes DESC
        """
        with self.lock, self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()

        apps_map = {}
        grand_rx = 0
        grand_tx = 0
        for r in rows:
            app = r["app_name"]
            rx = int(r["rx_bytes"] or 0)
            tx = int(r["tx_bytes"] or 0)
            grand_rx += rx
            grand_tx += tx
            if app not in apps_map:
                apps_map[app] = {
                    "app": app,
                    "rx_bytes": 0,
                    "tx_bytes": 0,
                    "total_bytes": 0,
                    "services": [],
                }
            apps_map[app]["rx_bytes"] += rx
            apps_map[app]["tx_bytes"] += tx
            apps_map[app]["total_bytes"] += rx + tx
            apps_map[app]["services"].append(
                {
                    "service": r["service_name"],
                    "domain": r["sample_domain"] or "",
                    "rx_bytes": rx,
                    "tx_bytes": tx,
                    "total_bytes": rx + tx,
                }
            )

        apps_list = sorted(apps_map.values(), key=lambda x: x["total_bytes"], reverse=True)
        return {
            "period": period,
            "grand_rx_bytes": grand_rx,
            "grand_tx_bytes": grand_tx,
            "grand_total_bytes": grand_rx + grand_tx,
            "apps": apps_list,
        }

    def query_daily_history(self, days: int = 30, app_filter: str = None):
        start_date = (dt.date.today() - dt.timedelta(days=days - 1)).isoformat()
        params = [start_date]
        app_clause = ""
        if app_filter and app_filter.lower() != "all":
            app_clause = "AND LOWER(app_name) = LOWER(?)"
            params.append(app_filter)

        sql = f"""
            SELECT day_date, app_name, service_name,
                   SUM(rx_bytes) AS rx_bytes, SUM(tx_bytes) AS tx_bytes,
                   SUM(rx_bytes + tx_bytes) AS total_bytes
            FROM daily_usage
            WHERE day_date >= ? {app_clause}
            GROUP BY day_date, app_name, service_name
            ORDER BY day_date DESC, total_bytes DESC
        """
        with self.lock, self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()

        by_day = {}
        app_totals = defaultdict(lambda: defaultdict(int))
        for r in rows:
            d = r["day_date"]
            app_totals[d][r["app_name"]] += int(r["total_bytes"])
            if d not in by_day:
                by_day[d] = {
                    "period": d,
                    "rx_bytes": 0,
                    "tx_bytes": 0,
                    "total_bytes": 0,
                    "top_app": r["app_name"],
                    "top_services": [],
                }
            by_day[d]["rx_bytes"] += int(r["rx_bytes"])
            by_day[d]["tx_bytes"] += int(r["tx_bytes"])
            by_day[d]["total_bytes"] += int(r["total_bytes"])
            if len(by_day[d]["top_services"]) < 3:
                by_day[d]["top_services"].append(f"{r['app_name']}→{r['service_name']} ({format_bytes(r['total_bytes'])})")

        for d, row in by_day.items():
            row["top_app"] = max(app_totals[d], key=app_totals[d].get)
        return sorted(by_day.values(), key=lambda x: x["period"], reverse=True)

    def query_monthly_history(self, months: int = 12, app_filter: str = None):
        params = []
        app_clause = ""
        if app_filter and app_filter.lower() != "all":
            app_clause = "WHERE LOWER(app_name) = LOWER(?)"
            params.append(app_filter)

        sql = f"""
            SELECT SUBSTR(day_date, 1, 7) AS month_bucket, app_name, service_name,
                   SUM(rx_bytes) AS rx_bytes, SUM(tx_bytes) AS tx_bytes,
                   SUM(rx_bytes + tx_bytes) AS total_bytes
            FROM daily_usage
            {app_clause}
            GROUP BY month_bucket, app_name, service_name
            ORDER BY month_bucket DESC, total_bytes DESC
        """
        with self.lock, self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()

        by_month = {}
        app_totals = defaultdict(lambda: defaultdict(int))
        for r in rows:
            m = r["month_bucket"]
            app_totals[m][r["app_name"]] += int(r["total_bytes"])
            if m not in by_month:
                by_month[m] = {
                    "period": m,
                    "rx_bytes": 0,
                    "tx_bytes": 0,
                    "total_bytes": 0,
                    "top_app": r["app_name"],
                    "top_services": [],
                }
            by_month[m]["rx_bytes"] += int(r["rx_bytes"])
            by_month[m]["tx_bytes"] += int(r["tx_bytes"])
            by_month[m]["total_bytes"] += int(r["total_bytes"])
            if len(by_month[m]["top_services"]) < 3:
                by_month[m]["top_services"].append(f"{r['app_name']}→{r['service_name']} ({format_bytes(r['total_bytes'])})")

        for m, row in by_month.items():
            row["top_app"] = max(app_totals[m], key=app_totals[m].get)
        return sorted(by_month.values(), key=lambda x: x["period"], reverse=True)[:months]

    def get_custom_rules(self):
        with self.lock, self._connect() as conn:
            rows = conn.execute("SELECT domain_suffix, service_name FROM custom_rules ORDER BY domain_suffix").fetchall()
        return [(r["domain_suffix"], r["service_name"]) for r in rows]

    def add_custom_rule(self, domain_suffix: str, service_name: str):
        domain_suffix = domain_suffix.strip().lower().lstrip("*.")
        with self.lock, self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO custom_rules (domain_suffix, service_name) VALUES (?, ?)",
                (domain_suffix, service_name.strip()),
            )

    def seed_demo_data(self):
        """
        Seeds realistic multi-day and multi-month historical data (including Today's
        Firefox -> YouTube 400 MB, Facebook 100 MB profile) so the CLI and Web Dashboard
        can be explored immediately.
        """
        MB = 1024 * 1024
        now = dt.datetime.now()
        records = [
            # Today's exact flagship profile
            (now, "Firefox", "YouTube", "rr2---sn-4g5e6nze.googlevideo.com", int(400.0 * MB), int(12.4 * MB)),
            (now, "Firefox", "Facebook", "video.fcmb1-2.fna.fbcdn.net", int(100.0 * MB), int(8.1 * MB)),
            (now, "Firefox", "GitHub", "objects.githubusercontent.com", int(54.2 * MB), int(19.8 * MB)),
            (now, "Firefox", "Reddit", "v.redd.it", int(38.2 * MB), int(7.8 * MB)),
            (now, "Steam", "Steam", "cache1.steamcontent.com", int(285.0 * MB), int(6.2 * MB)),
            (now, "Steam", "Twitch", "video-edge.ttvnw.net", int(24.0 * MB), int(1.1 * MB)),
            (now, "Chrome", "Netflix", "oca.nflxvideo.net", int(96.0 * MB), int(3.1 * MB)),
            (now, "Chrome", "YouTube", "rr1---sn-4g5ednly.googlevideo.com", int(27.5 * MB), int(1.2 * MB)),
            (now, "Chrome", "ChatGPT", "chatgpt.com", int(18.5 * MB), int(14.2 * MB)),
            (now, "Discord", "Discord", "gateway.discord.gg", int(46.8 * MB), int(38.4 * MB)),
            (now, "Spotify", "Spotify", "audio-ak-spotify-com.akamaized.net", int(64.2 * MB), int(2.9 * MB)),
            (now, "APT (Debian)", "Debian Mirrors", "deb.debian.org", int(42.5 * MB), int(0.8 * MB)),
        ]

        # Seed previous 29 days and 6 prior months for day-by-day and monthly history
        for day_offset in range(1, 30):
            ts = now - dt.timedelta(days=day_offset)
            scale = 0.7 + ((day_offset % 5) * 0.18)
            records.append((ts, "Firefox", "YouTube", "googlevideo.com", int(360 * scale * MB), int(11 * scale * MB)))
            records.append((ts, "Firefox", "Facebook", "fbcdn.net", int(95 * scale * MB), int(7 * scale * MB)))
            records.append((ts, "Chrome", "Netflix", "nflxvideo.net", int(140 * scale * MB), int(4 * scale * MB)))
            records.append((ts, "Discord", "Discord", "discordapp.net", int(42 * scale * MB), int(31 * scale * MB)))
            if day_offset % 4 == 0:
                records.append((ts, "Steam", "Steam", "steamcontent.com", int(420 * scale * MB), int(9 * scale * MB)))
            if day_offset % 6 == 0:
                records.append((ts, "APT (Debian)", "Debian Mirrors", "deb.debian.org", int(85 * scale * MB), int(1 * scale * MB)))

        for month_offset in range(1, 7):
            ts = now - dt.timedelta(days=month_offset * 31)
            records.append((ts, "Firefox", "YouTube", "googlevideo.com", int(11200 * MB), int(380 * MB)))
            records.append((ts, "Firefox", "Facebook", "fbcdn.net", int(2900 * MB), int(240 * MB)))
            records.append((ts, "Steam", "Steam", "steamcontent.com", int(8400 * MB), int(190 * MB)))
            records.append((ts, "Chrome", "Netflix", "nflxvideo.net", int(4600 * MB), int(120 * MB)))

        with self.lock, self._connect() as conn:
            if conn.execute("SELECT 1 FROM daily_usage LIMIT 1").fetchone():
                raise ValueError("Demo seeding requires an empty demo database")
        self.flush_batch(records)


# ---------------------------------------------------------------------------
# 5. Live AF_PACKET Collector Daemon
# ---------------------------------------------------------------------------

class PacketCollector:
    """In-memory collector. Emits accounting records; never opens a database as root."""
    def __init__(self, classifier=None, interface=""):
        self.classifier = classifier or ServiceClassifier()
        self.interface = interface
        self.proc_mapper = ProcessMapper()
        self.local_ips = self._discover_local_ips()
        self.ip_to_domain = {}
        self.flow_to_domain = {}
        self.tls_buffers = {}
        self.pending = defaultdict(lambda: [0, 0, ""])
        self.flows = {}
        self.rx = self.tx = self.packets = 0
        self.previous_rx = self.previous_tx = 0
        self.last_tick = time.monotonic()

    @staticmethod
    def _discover_local_ips():
        ips = {"127.0.0.1", "::1"}
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for _, name in socket.if_nameindex():
                try:
                    data = fcntl.ioctl(sock.fileno(), 0x8915, struct.pack('256s', name.encode()[:15]))
                    ips.add(socket.inet_ntoa(data[20:24]))
                except OSError:
                    pass
        try:
            with open('/proc/net/if_inet6') as f:
                for line in f:
                    ips.add(socket.inet_ntop(socket.AF_INET6, bytes.fromhex(line.split()[0])))
        except OSError:
            pass
        return ips

    def process_raw_frame(self, frame, interface="", packet_type=None, hardware_type=1):
        if not frame or interface == "lo":
            return
        if hardware_type in (65534, 519, 768):  # TUN, raw IP, IP-in-IP (no Ethernet header)
            eth_proto = {4: 0x0800, 6: 0x86dd}.get(frame[0] >> 4, 0)
            offset = 0
        else:
            if len(frame) < 14:
                return
            eth_proto = struct.unpack_from("!H", frame, 12)[0]
            offset = 14
        while eth_proto in (0x8100, 0x88a8):
            if len(frame) < offset + 4:
                return
            eth_proto = struct.unpack_from("!H", frame, offset + 2)[0]
            offset += 4
        fragmented = False
        if eth_proto == 0x0800:
            if len(frame) < offset + 20:
                return
            ihl = (frame[offset] & 15) * 4
            total_len = struct.unpack_from("!H", frame, offset + 2)[0]
            if ihl < 20 or total_len < ihl or len(frame) < offset + ihl:
                return
            proto = frame[offset + 9]
            fragmented = bool(struct.unpack_from("!H", frame, offset + 6)[0] & 0x1fff)
            src_ip = socket.inet_ntop(socket.AF_INET, frame[offset + 12:offset + 16])
            dst_ip = socket.inet_ntop(socket.AF_INET, frame[offset + 16:offset + 20])
            l4_offset = offset + ihl
            pkt_bytes = total_len
        elif eth_proto == 0x86dd:
            if len(frame) < offset + 40:
                return
            size, proto = struct.unpack_from("!HB", frame, offset + 4)
            pkt_bytes = size + 40
            src_ip = socket.inet_ntop(socket.AF_INET6, frame[offset + 8:offset + 24])
            dst_ip = socket.inet_ntop(socket.AF_INET6, frame[offset + 24:offset + 40])
            l4_offset = offset + 40
            for _ in range(8):
                if proto not in (0, 43, 44, 60, 51):
                    break
                if len(frame) < l4_offset + 8:
                    return
                following, length = frame[l4_offset:l4_offset + 2]
                if proto == 44:
                    fragmented = bool(struct.unpack_from("!H", frame, l4_offset + 2)[0] & 0xfff8)
                    length = 8
                elif proto == 51:
                    length = (length + 2) * 4
                else:
                    length = (length + 1) * 8
                proto, l4_offset = following, l4_offset + length
                if fragmented:
                    break
        else:
            return
        if ipaddress.ip_address(src_ip).is_loopback or ipaddress.ip_address(dst_ip).is_loopback:
            return
        outbound = src_ip in self.local_ips
        inbound = dst_ip in self.local_ips
        # Ignore forwarded packets and the receive copy of host-to-host traffic.
        if not outbound and not inbound:
            return
        if outbound and inbound and packet_type != socket.PACKET_OUTGOING:
            return
        remote_ip = dst_ip if outbound else src_ip
        local_ip = src_ip if outbound else dst_ip
        end = min(len(frame), offset + pkt_bytes)
        sport = dport = 0
        payload = b""
        seq = None
        proto_name = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}.get(proto, str(proto))
        if not fragmented and proto == 6 and l4_offset + 20 <= end:
            sport, dport, seq = struct.unpack_from("!HHI", frame, l4_offset)
            header = (frame[l4_offset + 12] >> 4) * 4
            if header < 20 or l4_offset + header > end:
                return
            payload = frame[l4_offset + header:end]
        elif not fragmented and proto == 17 and l4_offset + 8 <= end:
            sport, dport = struct.unpack_from("!HH", frame, l4_offset)
            payload = frame[l4_offset + 8:end]
        local_port, remote_port = (sport, dport) if outbound else (dport, sport)
        key = (proto_name, local_ip, local_port, remote_ip, remote_port)
        now = time.monotonic()
        # DNS learning includes private resolvers. Loopback DNS is intentionally excluded.
        if sport == 53 and payload:
            dns_payload = payload[2:] if proto == 6 else payload
            for ip, domain in parse_dns_response(dns_payload).items():
                self.ip_to_domain[ip] = (domain, now + 300)
        if outbound and payload and proto == 6 and remote_port in (443, 80, 8443, 8080):
            combined = payload
            previous = self.tls_buffers.get(key)
            if previous and previous[1] == seq:
                combined = previous[0] + payload
            domain = extract_tls_sni(combined)
            if domain:
                self.flow_to_domain[key] = (domain, now + 300)
                self.tls_buffers.pop(key, None)
            elif combined[:1] == b'\x16' and len(combined) < 65536 and len(self.tls_buffers) < 1024:
                self.tls_buffers[key] = (combined, (seq + len(payload)) % (2**32), now)
        cached = self.flow_to_domain.get(key) or self.ip_to_domain.get(remote_ip)
        domain = cached[0] if cached and cached[1] > now else remote_ip
        if key in self.flow_to_domain:
            self.flow_to_domain[key] = (domain, now + 300)
        service = self.classifier.classify(domain)
        app = self.proc_mapper.lookup(proto_name, local_ip, local_port, remote_ip, remote_port) if local_port else "Unattributed"
        rx, tx = (0, pkt_bytes) if outbound else (pkt_bytes, 0)
        stamp = dt.datetime.now().replace(minute=0, second=0, microsecond=0).isoformat()
        entry = self.pending[(stamp, app, service)]
        entry[0] += rx
        entry[1] += tx
        entry[2] = domain
        self.rx += rx
        self.tx += tx
        self.packets += 1
        flow = self.flows.setdefault(key, {"rx_bytes": 0, "tx_bytes": 0})
        flow.update(app=app, service=service, domain=domain, remote=remote_ip,
                    port=remote_port, protocol=proto_name, interface=interface, last_seen=now)
        flow['rx_bytes'] += rx
        flow['tx_bytes'] += tx

    def tick(self):
        now = time.monotonic()
        elapsed = max(0.001, now - self.last_tick)
        records = [[stamp, app, service, domain, rx, tx]
                   for (stamp, app, service), (rx, tx, domain) in self.pending.items()]
        self.pending.clear()
        app_rates = {}
        for _, app, service, _, rx, tx in records:
            rates = app_rates.setdefault(app, {'rx_rate': 0.0, 'tx_rate': 0.0, 'services': {}})
            rates['rx_rate'] += rx / elapsed
            rates['tx_rate'] += tx / elapsed
            service_rates = rates['services'].setdefault(service, {'rx_rate': 0.0, 'tx_rate': 0.0})
            service_rates['rx_rate'] += rx / elapsed
            service_rates['tx_rate'] += tx / elapsed
        self.flows = {k: v for k, v in self.flows.items() if now - v['last_seen'] < 30}
        # Bound caches even on machines with many short connections.
        self.flows = dict(sorted(self.flows.items(), key=lambda kv: kv[1]['last_seen'])[-4096:])
        self.ip_to_domain = dict([(k, v) for k, v in self.ip_to_domain.items() if v[1] > now][-8192:])
        self.flow_to_domain = dict([(k, v) for k, v in self.flow_to_domain.items() if v[1] > now][-8192:])
        self.tls_buffers = {k: v for k, v in self.tls_buffers.items() if now - v[2] < 10}
        result = {"type": "tick", "records": records, "rx_bytes": self.rx, "tx_bytes": self.tx,
                  "app_rates": app_rates, "interval_seconds": elapsed,
                  "rx_rate": (self.rx - self.previous_rx) / elapsed,
                  "tx_rate": (self.tx - self.previous_tx) / elapsed, "packets": self.packets,
                  "flows": sorted(self.flows.values(), key=lambda f: f['last_seen'], reverse=True)[:100]}
        self.previous_rx, self.previous_tx, self.last_tick = self.rx, self.tx, now
        return result


def capture_helper():
    """Private pipe protocol. EOF, a stop command, or missing heartbeats ends capture."""
    if sys.stdin.isatty():
        print("Launch capture through the NetPulse desktop app.", file=sys.stderr)
        return 2
    def emit(event):
        print(json.dumps(event), flush=True)
    stopped = False
    def stop(*_):
        nonlocal stopped
        stopped = True
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    collector = None
    try:
        # No raw socket is opened until the owning app supplies its initial message.
        ready, _, _ = select.select([sys.stdin], [], [], 10)
        if not ready:
            return 1
        config = json.loads(sys.stdin.readline())
        collector = PacketCollector(ServiceClassifier(config.get('rules', [])), config.get('interface', ''))
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as raw:
            if collector.interface:
                raw.bind((collector.interface, 0))
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            raw.setblocking(False)
            emit({"type": "ready"})
            last_heartbeat = last_discovery = time.monotonic()
            control = b''
            while not stopped:
                if time.monotonic() - last_heartbeat > 8:
                    break
                readable, _, _ = select.select([raw, sys.stdin], [], [], 0.2)
                if sys.stdin in readable:
                    chunk = os.read(sys.stdin.fileno(), 65536)
                    if not chunk:
                        break
                    control += chunk
                    if len(control) > 131072:
                        raise ValueError('Control message too large')
                    while b'\n' in control:
                        line, control = control.split(b'\n', 1)
                        message = json.loads(line)
                        last_heartbeat = time.monotonic()
                        if message.get('type') == 'stop':
                            stopped = True
                        if 'rules' in message:
                            collector.classifier = ServiceClassifier(message['rules'])
                if raw in readable and not stopped:
                    try:
                        frame, address = raw.recvfrom(65535)
                        collector.process_raw_frame(frame, address[0], address[2], address[3])
                    except BlockingIOError:
                        pass
                if time.monotonic() - collector.last_tick >= 1:
                    emit(collector.tick())
                    collector.proc_mapper.refresh_tables()
                if time.monotonic() - last_discovery > 3:
                    collector.local_ips = collector._discover_local_ips()
                    last_discovery = time.monotonic()
    except (OSError, ValueError) as exc:
        try:
            emit({"type": "error", "message": str(exc)})
        except BrokenPipeError:
            pass
        return 1
    finally:
        if collector:
            try:
                emit(collector.tick())
            except BrokenPipeError:
                pass
    return 0


# ---------------------------------------------------------------------------
# 7. CLI Formatting & Commands
# ---------------------------------------------------------------------------

def format_bytes(num_bytes: int) -> str:
    num = float(num_bytes or 0)
    if num >= 1024 ** 3:
        return f"{num / (1024 ** 3):.2f} GB"
    if num >= 1024 ** 2:
        return f"{num / (1024 ** 2):.1f} MB"
    if num >= 1024:
        return f"{num / 1024:.1f} KB"
    return f"{int(num)} B"


def print_cli_summary(db: UsageDatabase, period: str, app_filter: str = None):
    data = db.query_app_service_summary(period=period, app_filter=app_filter)
    apps = data["apps"]
    grand_total = data["grand_total_bytes"] or 1

    print(f"\nNetPulse Network Usage Summary — Period: {period.upper()}")
    print("═" * 84)
    print(f"{'APPLICATION / SERVICE':<34} {'DOWNLOAD':>12} {'UPLOAD':>12} {'TOTAL':>12} {'SHARE':>8}")
    print("─" * 84)

    if not apps:
        print("No traffic recorded for this period yet. (Run `netpulse demo` to seed sample data.)")
        print("═" * 84)
        return

    for app_obj in apps:
        app_share = (app_obj["total_bytes"] / grand_total) * 100.0
        print(
            f"{app_obj['app']:<34} "
            f"{format_bytes(app_obj['rx_bytes']):>12} "
            f"{format_bytes(app_obj['tx_bytes']):>12} "
            f"{format_bytes(app_obj['total_bytes']):>12} "
            f"{app_share:>7.1f}%"
        )
        services = app_obj["services"]
        app_total = app_obj["total_bytes"] or 1
        for idx, srv in enumerate(services):
            branch = "└─" if idx == len(services) - 1 else "├─"
            srv_share = (srv["total_bytes"] / app_total) * 100.0
            label = f"  {branch} {srv['service']}"
            if srv["domain"] and srv["domain"] != srv["service"].lower():
                short_dom = srv["domain"][:16]
                label = f"{label} ({short_dom})"
            print(
                f"{label:<34} "
                f"{format_bytes(srv['rx_bytes']):>12} "
                f"{format_bytes(srv['tx_bytes']):>12} "
                f"{format_bytes(srv['total_bytes']):>12} "
                f"{srv_share:>7.1f}%"
            )
    print("─" * 84)
    print(
        f"{'GRAND TOTAL':<34} "
        f"{format_bytes(data['grand_rx_bytes']):>12} "
        f"{format_bytes(data['grand_tx_bytes']):>12} "
        f"{format_bytes(data['grand_total_bytes']):>12} "
        f"{'100.0%':>8}"
    )
    print("═" * 84)


def print_cli_history(db: UsageDatabase, days: int = None, months: int = None, app_filter: str = None):
    if months:
        rows = db.query_monthly_history(months=months, app_filter=app_filter)
        title = f"Month-by-Month History (Last {months} Months)"
    else:
        d = days or 14
        rows = db.query_daily_history(days=d, app_filter=app_filter)
        title = f"Day-by-Day History (Last {d} Days)"

    print(f"\nNetPulse {title}" + (f" — App: {app_filter}" if app_filter else ""))
    print("═" * 92)
    print(f"{'PERIOD':<12} {'DOWNLOAD':>11} {'UPLOAD':>11} {'TOTAL':>11}  {'TOP SERVICES INSIDE APPS'}")
    print("─" * 92)
    if not rows:
        print("No historical records found.")
    for r in rows:
        top_str = ", ".join(r["top_services"][:2])
        print(
            f"{r['period']:<12} "
            f"{format_bytes(r['rx_bytes']):>11} "
            f"{format_bytes(r['tx_bytes']):>11} "
            f"{format_bytes(r['total_bytes']):>11}  "
            f"{top_str}"
        )
    print("═" * 92)


def export_data(db: UsageDatabase, period: str, fmt: str):
    data = db.query_app_service_summary(period=period)
    if fmt == "json":
        print(json.dumps(data, indent=2))
        return
    writer = csv.writer(sys.stdout)
    writer.writerow(["period", "application", "service", "sample_domain", "download_bytes", "upload_bytes", "total_bytes"])
    for a in data["apps"]:
        for s in a["services"]:
            writer.writerow([period, a["app"], s["service"], s["domain"], s["rx_bytes"], s["tx_bytes"], s["total_bytes"]])


def build_arg_parser():
    parser = argparse.ArgumentParser(description="NetPulse — network usage while the app is open")
    sub = parser.add_subparsers(dest="command")
    for name in ("open", "start"):
        launch = sub.add_parser(name, help="Open NetPulse and start capture")
        launch.add_argument("--background", action="store_true", help="Start capture with the window hidden")
    sub.add_parser("quit", help="Stop capture and completely exit the running app")
    helper = sub.add_parser("capture-helper", help=argparse.SUPPRESS)
    demo = sub.add_parser("demo", help="Seed a separate demo database; never changes live history")
    demo.add_argument("--seed-only", action="store_true")
    for name in ("summary", "app", "export"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--period", choices=["today", "yesterday", "7d", "30d", "month", "all"], default="today")
        if name == "app":
            cmd.add_argument("name")
        if name == "export":
            cmd.add_argument("--format", choices=["json", "csv"], default="csv")
    history = sub.add_parser("history")
    history.add_argument("--days", type=int, default=14)
    history.add_argument("--months", type=int)
    history.add_argument("--app")
    rules = sub.add_parser("rules")
    rules.add_argument("action", choices=["list", "add"], default="list", nargs="?")
    rules.add_argument("--domain")
    rules.add_argument("--service")
    return parser


def main():
    parser = build_arg_parser()
    args = parser.parse_args()
    cmd = args.command or "open"
    if cmd in ("open", "start", "quit"):
        from desktop import main as desktop_main
        return desktop_main(background=getattr(args, "background", False), quit_app=cmd == "quit")
    if cmd == "capture-helper":
        return capture_helper()
    data_dir = get_data_dir()
    db = UsageDatabase(data_dir / ("demo.db" if cmd == "demo" else "usage.db"))
    if cmd == "demo":
        if not db.query_app_service_summary("all")["apps"]:
            db.seed_demo_data()
        print("Demo database: " + str(db.db_path))
        print_cli_summary(db, "today")
    elif cmd == "summary":
        print_cli_summary(db, args.period)
    elif cmd == "app":
        print_cli_summary(db, args.period, args.name)
    elif cmd == "export":
        export_data(db, args.period, args.format)
    elif cmd == "history":
        print_cli_history(db, args.days, args.months, args.app)
    elif cmd == "rules":
        if args.action == "add":
            if not args.domain or not args.service:
                parser.error("rules add requires --domain and --service")
            db.add_custom_rule(args.domain, args.service)
            print("Rule saved. Active capture reloads it automatically.")
        else:
            for domain, service in ServiceClassifier(db.get_custom_rules()).rules:
                print(f"{domain:<36} {service}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
