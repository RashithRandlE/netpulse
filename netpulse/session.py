"""Unprivileged application session and loopback-only UI API."""
import datetime as dt
import hmac
import http.server
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.parse

from netpulse import UsageDatabase, get_data_dir


class AppSession:
    def __init__(self, data_dir=None, command=None):
        self.data_dir = Path(data_dir) if data_dir else get_data_dir()
        self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.db = UsageDatabase(self.data_dir / 'usage.db')
        self.command = command or ['/usr/bin/pkexec', '--disable-internal-agent', '/usr/bin/python3',
                                   str(Path(__file__).with_name('netpulse.py')), 'capture-helper']
        self.lock = threading.RLock()
        self.write_lock = threading.Lock()
        self.process = None
        self.reader = None
        self.closed = False
        self.status = 'stopped'
        self.error = ''
        self.started_at = dt.datetime.now().isoformat(timespec='seconds')
        self.rx = self.tx = self.packets = 0
        self.rx_rate = self.tx_rate = 0
        self.flows = []
        self.app_rates = {}
        self.last_sample_at = None
        self.settings = {'theme': 'system', 'interface': '', 'start_in_background': False}
        self.window_visible = False
        self.window_maximized = False
        try:
            saved = json.loads((self.data_dir / 'settings.json').read_text())
            self.settings.update({k: saved[k] for k in self.settings if k in saved})
        except (OSError, ValueError, TypeError):
            pass
        self.settings['start_in_background'] = self.settings['start_in_background'] is True

    def _send(self, message):
        with self.write_lock:
            proc = self.process
            if proc and proc.stdin and not proc.stdin.closed:
                proc.stdin.write(json.dumps(message) + '\n')
                proc.stdin.flush()

    def start(self):
        with self.lock:
            if self.closed or (self.reader and self.reader.is_alive()) or (self.process and self.process.poll() is None):
                return
            self.status, self.error = 'authorizing', ''
            try:
                self.process = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                                stderr=subprocess.STDOUT, text=True, bufsize=1)
                self._send({'rules': self.db.get_custom_rules(), 'interface': self.settings['interface']})
            except OSError as exc:
                self.status, self.error = 'error', str(exc)
                if self.process and self.process.stdin:
                    self.process.stdin.close()
                return
            proc = self.process
            self.reader = threading.Thread(target=self._read, args=(proc,), name='capture-reader')
            self.reader.start()
            threading.Thread(target=self._heartbeat, args=(proc,), daemon=True).start()

    def _heartbeat(self, proc):
        while proc.poll() is None:
            time.sleep(2)
            with self.lock:
                if self.closed or self.process is not proc or self.status in ('stopping', 'stopped', 'error'):
                    return
            try:
                self._send({'type': 'heartbeat', 'rules': self.db.get_custom_rules()})
            except (OSError, ValueError):
                return

    def _read(self, proc):
        messages = []
        try:
            for line in proc.stdout:
                try:
                    event = json.loads(line)
                except ValueError:
                    messages.append(line.strip())
                    continue
                kind = event.get('type')
                if kind == 'tick':
                    records = [(dt.datetime.fromisoformat(ts), app, service, domain, rx, tx)
                               for ts, app, service, domain, rx, tx in event['records']]
                    self.db.flush_batch(records)
                    with self.lock:
                        self.rx += sum(row[4] for row in records)
                        self.tx += sum(row[5] for row in records)
                        self.packets = event.get('packets', 0)
                        self.rx_rate, self.tx_rate = event['rx_rate'], event['tx_rate']
                        self.flows = event['flows']
                        self.app_rates = event.get('app_rates', {})
                        self.last_sample_at = time.monotonic()
                elif kind == 'ready':
                    with self.lock:
                        if self.status == 'authorizing':
                            self.status = 'capturing'
                elif kind == 'error':
                    with self.lock:
                        self.error = event.get('message', 'Capture failed')
        except Exception as exc:
            with self.lock:
                self.error = 'Could not save captured traffic: ' + str(exc)
            # Stop privilege lifetime if the receiver or database fails.
            with self.write_lock:
                if proc.stdin and not proc.stdin.closed:
                    proc.stdin.close()
        finally:
            proc.stdout.close()
            code = proc.wait()
            with self.lock:
                if self.status != 'stopping' and not self.closed:
                    if code or self.error:
                        self.status = 'error'
                        self.error = self.error or ('Capture permission was cancelled or unavailable. ' + ' '.join(messages)[-300:])
                    else:
                        self.status = 'stopped'
                else:
                    self.status = 'stopped'
                self.rx_rate = self.tx_rate = 0
                self.flows = []
                self.app_rates = {}
                self.last_sample_at = None

    def stop(self):
        with self.lock:
            proc = self.process
            if not proc or proc.poll() is not None:
                self.status = 'stopped'
                return
            was_authorizing = self.status == 'authorizing'
            self.status = 'stopping'
        with self.write_lock:
            if proc.stdin and not proc.stdin.closed:
                proc.stdin.close()  # Privileged helper treats EOF as an unconditional stop.
        if was_authorizing:
            try:
                proc.terminate()
            except (PermissionError, ProcessLookupError):
                pass
        reader = self.reader
        if reader and reader is not threading.current_thread():
            reader.join(timeout=12)
        if proc.poll() is None:
            raise RuntimeError('Capture is still stopping. Keep the app open until it finishes.')

    def close(self):
        self.closed = True
        self.stop()

    def snapshot(self):
        with self.lock:
            rates_available = (self.status == 'capturing' and self.last_sample_at is not None
                               and time.monotonic() - self.last_sample_at <= 4)
            return dict(status=self.status, error=self.error, rx_bytes=self.rx, tx_bytes=self.tx,
                        rx_rate=self.rx_rate if rates_available else 0,
                        tx_rate=self.tx_rate if rates_available else 0,
                        app_rates=self.app_rates if rates_available else {},
                        rates_available=rates_available, packets=self.packets,
                        started_at=self.started_at, flows=list(self.flows), settings=dict(self.settings),
                        window_visible=self.window_visible, window_maximized=self.window_maximized)

    def save_settings(self, body):
        with self.lock:
            theme = body.get('theme', self.settings['theme'])
            interface = body.get('interface', self.settings['interface'])
            if theme not in ('system', 'light', 'dark'):
                raise ValueError('Choose system, light, or dark appearance')
            if interface and interface not in {name for _, name in socket.if_nameindex() if name != 'lo'}:
                raise ValueError('Network interface is unavailable')
            if interface != self.settings['interface'] and self.status not in ('stopped', 'error'):
                raise ValueError('Pause capture before changing the interface')
            background = body.get('start_in_background', self.settings['start_in_background'])
            if not isinstance(background, bool):
                raise ValueError('Start in background must be true or false')
            settings = dict(theme=theme, interface=interface, start_in_background=background)
            target = self.data_dir / 'settings.json'
            temporary = target.with_suffix('.tmp')
            temporary.write_text(json.dumps(settings))
            temporary.chmod(0o600)
            temporary.replace(target)
            self.settings = settings


def make_server(session, port=0, app_action=None):
    token = secrets.token_urlsafe(32)
    html = Path(__file__).with_name('dashboard.html').read_bytes()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send(self, data, status=200, content_type='application/json'):
            body = data if isinstance(data, bytes) else json.dumps(data).encode()
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def authorized(self):
            return hmac.compare_digest(self.headers.get('X-NetPulse-Token', ''), token)

        def do_GET(self):
            url = urllib.parse.urlparse(self.path)
            if url.path == '/':
                self.send(html, content_type='text/html; charset=utf-8')
                return
            if not self.authorized():
                self.send({'error': 'This window is not connected to the app.'}, 403)
                return
            qs = urllib.parse.parse_qs(url.query)
            try:
                if url.path == '/api/state':
                    period = qs.get('period', ['today'])[0]
                    if period not in ('today', 'yesterday', '7d', '30d', 'month', 'all'):
                        raise ValueError('Invalid period')
                    self.send({'capture': session.snapshot(), 'summary': session.db.query_app_service_summary(period),
                               'interfaces': [name for _, name in socket.if_nameindex() if name != 'lo']})
                elif url.path == '/api/history':
                    days = int(qs.get('days', ['30'])[0])
                    if not 1 <= days <= 366:
                        raise ValueError('Days must be between 1 and 366')
                    self.send({'rows': session.db.query_daily_history(days)})
                elif url.path == '/api/rules':
                    self.send({'rules': [{'domain': d, 'service': s} for d, s in session.db.get_custom_rules()]})
                else:
                    self.send({'error': 'Not found'}, 404)
            except ValueError as exc:
                self.send({'error': str(exc)}, 400)

        def do_POST(self):
            if not self.authorized():
                self.send({'error': 'Unauthorized'}, 403)
                return
            try:
                length = int(self.headers.get('Content-Length', '0'))
                if not 0 <= length <= 16384:
                    raise ValueError('Request too large')
                body = json.loads(self.rfile.read(length) or b'{}')
                if not isinstance(body, dict):
                    raise ValueError('Expected an object')
                if self.path in ('/api/app/show', '/api/app/background', '/api/app/quit',
                                 '/api/app/hide', '/api/app/minimize', '/api/app/maximize'):
                    if app_action is None:
                        raise ValueError('Desktop controls are unavailable')
                    app_action(self.path.rsplit('/', 1)[-1])
                elif self.path == '/api/capture/start':
                    session.start()
                elif self.path == '/api/capture/stop':
                    session.stop()
                elif self.path == '/api/settings':
                    session.save_settings(body)
                elif self.path == '/api/rules':
                    domain = str(body.get('domain', '')).strip().lower().lstrip('*.')
                    service = str(body.get('service', '')).strip()
                    if not domain or len(domain) > 253 or any(c not in 'abcdefghijklmnopqrstuvwxyz0123456789.-' for c in domain):
                        raise ValueError('Enter a valid domain suffix')
                    if body.get('delete'):
                        with session.db.lock, session.db._connect() as conn:
                            conn.execute('DELETE FROM custom_rules WHERE domain_suffix = ?', (domain,))
                    else:
                        if not service or len(service) > 80:
                            raise ValueError('Enter a service name, up to 80 characters')
                        session.db.add_custom_rule(domain, service)
                else:
                    self.send({'error': 'Not found'}, 404)
                    return
                self.send({'ok': True})
            except (ValueError, TypeError, RuntimeError) as exc:
                self.send({'error': str(exc)}, 400)
            except Exception:
                self.send({'error': 'Could not complete the request.'}, 500)

    server = http.server.ThreadingHTTPServer(('127.0.0.1', port), Handler)
    server.daemon_threads = True
    return server, token
