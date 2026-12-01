import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import netpulse as n
from session import AppSession, make_server


def udp_frame(src, dst, sport, dport, payload, ipv6=False):
    udp = struct.pack('!HHHH', sport, dport, 8 + len(payload), 0) + payload
    if ipv6:
        ip = struct.pack('!IHBB16s16s', 6 << 28, len(udp), 17, 64,
                         socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst))
        kind = b'\x86\xdd'
    else:
        ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
        kind = b'\x08\x00'
    return b'\0' * 12 + kind + ip + udp


def dns_response():
    return (struct.pack('!HHHHHH', 1, 0x8180, 1, 1, 0, 0) + b'\x07example\x03com\0'
            + struct.pack('!HH', 1, 1) + b'\xc0\x0c'
            + struct.pack('!HHIH', 1, 1, 60, 4) + socket.inet_aton('93.184.216.34'))


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = n.UsageDatabase(Path(self.temp.name) / 'usage.db')
    def tearDown(self):
        self.temp.cleanup()
    def test_rollups_and_top_app(self):
        now = dt.datetime.now()
        self.db.flush_batch([(now, 'A', 'one', '', 60, 0), (now, 'A', 'two', '', 60, 0), (now, 'B', 'one', '', 100, 0)])
        self.assertEqual(self.db.query_app_service_summary()['grand_total_bytes'], 220)
        self.assertEqual(self.db.query_daily_history()[0]['top_app'], 'A')
        self.assertEqual(self.db.query_monthly_history()[0]['top_app'], 'A')
    def test_demo_cannot_overwrite_history(self):
        self.db.flush_batch([(dt.datetime.now(), 'Actual', 'Real', '', 12, 4)])
        with self.assertRaises(ValueError):
            self.db.seed_demo_data()
        env = dict(os.environ, NETPULSE_DATA_DIR=self.temp.name)
        subprocess.run([sys.executable, str(Path(n.__file__)), 'demo', '--seed-only'], env=env, check=True, capture_output=True)
        self.assertEqual(self.db.query_app_service_summary()['grand_total_bytes'], 16)
        self.assertTrue((Path(self.temp.name) / 'demo.db').exists())
    def test_hour_boundary_preserved(self):
        now = dt.datetime.now().replace(minute=0)
        self.db.flush_batch([(now-dt.timedelta(hours=1), 'A', 'B', '', 1, 2), (now, 'A', 'B', '', 3, 4)])
        with self.db._connect() as conn:
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM hourly_usage').fetchone()[0], 2)


class CollectorTests(unittest.TestCase):
    def setUp(self):
        with patch.object(n.PacketCollector, '_discover_local_ips', return_value={'192.168.1.2', '2001:db8::2'}):
            self.c = n.PacketCollector()
        self.c.proc_mapper.lookup = lambda *args: 'Test App'
    def test_private_dns_then_service_and_byte_counts(self):
        dns = udp_frame('192.168.1.1', '192.168.1.2', 53, 50000, dns_response())
        self.c.process_raw_frame(dns, 'eth0')
        self.assertEqual(self.c.ip_to_domain['93.184.216.34'][0], 'example.com')
        outgoing = udp_frame('192.168.1.2', '93.184.216.34', 50001, 443, b'12345')
        self.c.process_raw_frame(outgoing, 'eth0', socket.PACKET_OUTGOING)
        tick = self.c.tick()
        self.assertEqual(tick['rx_bytes'], len(dns)-14)
        self.assertEqual(tick['tx_bytes'], len(outgoing)-14)
        self.assertIn('example.com', [r[2] for r in tick['records']])
        self.assertEqual(self.c.tick()['records'], [])
    def test_per_app_speeds_use_actual_sample_interval_and_reset(self):
        self.c.last_tick = 100.0
        self.c.proc_mapper.lookup = lambda proto, lip, lp, rip, rp: 'Browser' if lp == 5001 else 'Sync'
        inbound = udp_frame('1.1.1.1', '192.168.1.2', 443, 5001, b'download')
        outbound = udp_frame('192.168.1.2', '8.8.8.8', 5002, 443, b'upload')
        another = udp_frame('9.9.9.9', '192.168.1.2', 443, 5001, b'other service')
        with patch.object(n.time, 'monotonic', return_value=102.0):
            self.c.process_raw_frame(inbound, 'eth0')
            self.c.process_raw_frame(outbound, 'eth0', socket.PACKET_OUTGOING)
            self.c.process_raw_frame(another, 'eth0')
            tick = self.c.tick()
        apps = tick['app_rates']
        self.assertEqual(tick['interval_seconds'], 2.0)
        self.assertEqual(apps['Browser']['rx_rate'], (len(inbound) + len(another) - 28) / 2)
        self.assertEqual(apps['Browser']['tx_rate'], 0)
        self.assertEqual(apps['Sync']['tx_rate'], (len(outbound) - 14) / 2)
        self.assertEqual(apps['Sync']['rx_rate'], 0)
        self.assertEqual(sum(a['rx_rate'] for a in apps.values()), tick['rx_rate'])
        self.assertEqual(sum(a['tx_rate'] for a in apps.values()), tick['tx_rate'])
        self.assertEqual(sum(r['rx_rate'] for r in apps['Browser']['services'].values()), apps['Browser']['rx_rate'])
        with patch.object(n.time, 'monotonic', return_value=105.0):
            idle = self.c.tick()
        self.assertEqual(idle['app_rates'], {})
        self.assertEqual((idle['rx_rate'], idle['tx_rate']), (0, 0))

    def test_ipv6_and_vlan(self):
        frame = udp_frame('2001:db8::2','2001:4860:4860::8888',4000,443,b'hello',True)
        self.c.process_raw_frame(frame,'eth0',socket.PACKET_OUTGOING)
        v4 = udp_frame('192.168.1.2','1.1.1.1',4001,443,b'hello')
        vlan = v4[:12]+b'\x81\x00\x00\x01'+v4[12:]
        self.c.process_raw_frame(vlan,'eth0',socket.PACKET_OUTGOING)
        self.assertEqual(self.c.tx, (len(frame)-14)+(len(v4)-14))
    def test_tunnel_raw_ip(self):
        frame = udp_frame('192.168.1.2','1.1.1.1',4001,443,b'hello')
        self.c.process_raw_frame(frame[14:], 'CloudflareWARP', socket.PACKET_OUTGOING, 65534)
        self.assertEqual(self.c.tx,len(frame)-14)
        self.assertEqual(self.c.tick()['flows'][0]['app'],'Test App')
    def test_ipv4_mapped_proc_address(self):
        address, port=n.ProcessMapper._address('0000000000000000FFFF00000201A8C0:01BB')
        self.assertEqual((address,port),('192.168.1.2',443))
    def test_loopback_excluded(self):
        self.c.process_raw_frame(udp_frame('127.0.0.1','127.0.0.1',1,2,b'hi'),'lo')
        self.assertEqual(self.c.rx+self.c.tx,0)
    def test_short_http_host(self):
        self.assertEqual(n.extract_tls_sni(b'GET / HTTP/1.1\r\nHost: example.com\r\n\r\n'),'example.com')
    def test_stale_socket_snapshot_removed(self):
        mapper=n.ProcessMapper()
        mapper.flow_to_app[('TCP','192.168.1.2',50000,'1.1.1.1',443)]='Old App'
        with patch.object(n.glob,'glob',return_value=[]), patch('builtins.open',side_effect=FileNotFoundError):
            mapper.refresh_tables(force=True)
        self.assertEqual(mapper.lookup('TCP','192.168.1.2',50000,'1.1.1.1',443),'Unattributed')
    def test_full_flow_key(self):
        mapper=n.ProcessMapper();mapper.last_proc_scan=time.monotonic()
        mapper.flow_to_app[('TCP','192.168.1.2',50000,'1.1.1.1',443)]='A'
        self.assertEqual(mapper.lookup('TCP','192.168.1.2',50000,'8.8.8.8',443),'Unattributed')
    def test_cache_expiration(self):
        self.c.ip_to_domain['1.1.1.1']=('old.example',time.monotonic()-1)
        self.c.tick()
        self.assertFalse(self.c.ip_to_domain)
    def test_tcp_clienthello_split(self):
        host=b'example.com'
        names=b'\0'+struct.pack('!H',len(host))+host
        extension=struct.pack('!HHH',0,len(names)+2,len(names))+names
        body=b'\x03\x03'+b'\0'*32+b'\0'+b'\0\x02\x13\x01'+b'\x01\0'+struct.pack('!H',len(extension))+extension
        handshake=b'\x01'+len(body).to_bytes(3,'big')+body
        tls=b'\x16\x03\x01'+struct.pack('!H',len(handshake))+handshake
        def frame(payload,seq):
            tcp=struct.pack('!HHIIBBHHH',5000,443,seq,0,0x50,0x18,4096,0,0)+payload
            ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(tcp),0,0,64,6,0,socket.inet_aton('192.168.1.2'),socket.inet_aton('1.1.1.1'))
            return b'\0'*12+b'\x08\0'+ip+tcp
        self.c.process_raw_frame(frame(tls[:50],100),'eth0',socket.PACKET_OUTGOING)
        self.c.process_raw_frame(frame(tls[50:],150),'eth0',socket.PACKET_OUTGOING)
        self.assertEqual(next(iter(self.c.flow_to_domain.values()))[0],'example.com')


FAKE_HELPER = '''import sys,json,datetime
config=json.loads(sys.stdin.readline())
print(json.dumps({'type':'ready'}),flush=True)
for line in sys.stdin:
    pass
print(json.dumps({'type':'tick','records':[[datetime.datetime.now().isoformat(),'Actual app','Example','example.com',120,30]],'rx_bytes':120,'tx_bytes':30,'rx_rate':0,'tx_rate':0,'packets':2,'flows':[]}),flush=True)
'''


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.app=AppSession(self.temp.name,command=[sys.executable,'-u','-c',FAKE_HELPER])
    def tearDown(self):
        self.app.close();self.temp.cleanup()
    def test_stop_flushes_and_exits_and_resume(self):
        self.app.start();proc=self.app.process
        deadline=time.monotonic()+3
        while self.app.snapshot()['status']=='authorizing' and time.monotonic()<deadline:time.sleep(.01)
        self.assertEqual(self.app.snapshot()['status'],'capturing')
        self.app.stop()
        self.assertIsNotNone(proc.poll())
        self.assertEqual(self.app.db.query_app_service_summary()['grand_total_bytes'],150)
        self.app.start();self.app.close()
        self.assertIsNotNone(self.app.process.poll())
        self.assertEqual(self.app.snapshot()['status'],'stopped')
    def test_live_app_speeds_reach_snapshot_and_clear_when_paused(self):
        helper = """import sys,json,datetime
json.loads(sys.stdin.readline())
print(json.dumps({'type':'ready'}),flush=True)
print(json.dumps({'type':'tick','records':[[datetime.datetime.now().isoformat(),'Browser','Web','example.com',100,40]],'rx_rate':50,'tx_rate':20,'flows':[],'app_rates':{'Browser':{'rx_rate':50,'tx_rate':20,'services':{'Web':{'rx_rate':50,'tx_rate':20}}}}}),flush=True)
for line in sys.stdin:pass
"""
        self.app.command = [sys.executable, '-u', '-c', helper]
        self.app.start()
        deadline = time.monotonic() + 3
        while not self.app.snapshot()['rates_available'] and time.monotonic() < deadline:
            time.sleep(.01)
        live = self.app.snapshot()
        self.assertTrue(live['rates_available'])
        self.assertEqual(live['app_rates']['Browser']['rx_rate'], 50)
        self.assertEqual(live['app_rates']['Browser']['tx_rate'], 20)
        with self.app.lock:
            self.app.last_sample_at = time.monotonic() - 5
        stale = self.app.snapshot()
        self.assertFalse(stale['rates_available'])
        self.assertEqual(stale['app_rates'], {})
        self.app.stop()
        paused = self.app.snapshot()
        self.assertFalse(paused['rates_available'])
        self.assertEqual(paused['app_rates'], {})
        self.assertEqual(self.app.db.query_app_service_summary()['grand_total_bytes'], 140)

    def test_settings_persist(self):
        self.app.save_settings({'theme':'dark'})
        other=AppSession(self.temp.name)
        self.assertEqual(other.settings['theme'],'dark')
        other.close()
    def test_background_preference_is_opt_in_and_persists(self):
        self.assertFalse(self.app.settings['start_in_background'])
        self.app.save_settings({'start_in_background': True})
        self.app.save_settings({'theme': 'dark'})
        other = AppSession(self.temp.name)
        self.assertTrue(other.settings['start_in_background'])
        other.close()
        with self.assertRaises(ValueError):
            self.app.save_settings({'start_in_background': 'false'})
    def test_permission_failure_is_not_live(self):
        self.app.command=[sys.executable,'-c','import sys;sys.exit(126)']
        self.app.start();self.app.reader.join(3)
        self.assertEqual(self.app.snapshot()['status'],'error')
        self.assertEqual(self.app.snapshot()['rx_rate'],0)
    def test_api_auth_validation_and_rules(self):
        actions = []
        server,token=make_server(self.app, app_action=actions.append)
        worker=threading.Thread(target=server.serve_forever);worker.start()
        def call(path,body=None,auth=True):
            req=urllib.request.Request('http://127.0.0.1:'+str(server.server_port)+path,
                data=None if body is None else json.dumps(body).encode(),
                headers={'X-NetPulse-Token':token if auth else '', 'Content-Type':'application/json'})
            with urllib.request.urlopen(req) as r:return json.load(r)
        try:
            with self.assertRaises(urllib.error.HTTPError) as context:call('/api/state',auth=False)
            self.assertEqual(context.exception.code,403)
            self.assertEqual(call('/api/state')['summary']['grand_total_bytes'],0)
            with self.assertRaises(urllib.error.HTTPError) as context:call('/api/history?days=wat')
            self.assertEqual(context.exception.code,400)
            call('/api/rules',{'domain':'example.com','service':'Workspace'})
            self.assertEqual(call('/api/rules')['rules'][0]['service'],'Workspace')
            call('/api/rules',{'domain':'example.com','delete':True})
            self.assertEqual(call('/api/rules')['rules'],[])
            with self.assertRaises(urllib.error.HTTPError):
                call('/api/app/quit', {}, auth=False)
            self.assertEqual(actions, [])
            for action in ('background', 'show', 'hide', 'minimize', 'maximize', 'quit'):
                call('/api/app/' + action, {})
            self.assertEqual(actions, ['background', 'show', 'hide', 'minimize', 'maximize', 'quit'])
        finally:
            server.shutdown();server.server_close();worker.join()

class TrayStateTests(unittest.TestCase):
    def test_only_active_capture_gets_live_icon(self):
        from tray import display_state
        for status in ('stopped', 'authorizing', 'stopping', 'error'):
            self.assertNotEqual(display_state(status, False)[0], 'active')
        self.assertEqual(display_state('capturing', False)[0], 'active')
        self.assertIn('background', display_state('capturing', False)[1])
        self.assertIn('window open', display_state('capturing', True)[1])
    def test_quitting_disables_capture_action(self):
        from tray import display_state
        icon, text, label, enabled = display_state('capturing', False, closing=True)
        self.assertNotEqual(icon, 'active')
        self.assertFalse(enabled)
        self.assertIn('quitting', text)

if __name__=='__main__':unittest.main()
