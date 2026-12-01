"""Optional desktop integration check: python3 tests/native_background_check.py.
Requires GTK/WebKit and a graphical session; uses a fake helper and temporary history.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
FAKE = r'''
import datetime,json,select,sys,time
json.loads(sys.stdin.readline())
print(json.dumps({'type':'ready'}),flush=True)
while not select.select([sys.stdin],[],[],0.2)[0] or sys.stdin.readline():
 print(json.dumps({'type':'tick','records':[[datetime.datetime.now().isoformat(),'Test app','Test','test.invalid',100,10]],'rx_bytes':100,'tx_bytes':10,'rx_rate':500,'tx_rate':50,'packets':1,'flows':[]}),flush=True)
'''
DRIVER = r'''
import sys,os,json
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import session,desktop
original=session.AppSession.__init__
def initialize(self,*a,**kw):
 original(self,*a,**kw)
 self.command=[sys.executable,'-u','-c',os.environ['NETPULSE_TEST_HELPER']]
session.AppSession.__init__=initialize
import gi
gi.require_version('Gtk','3.0')
from gi.repository import GLib,Gtk,Gdk
root=Path(os.environ['NETPULSE_DATA_DIR'])
minimize_requests=0
original_iconify=Gtk.Window.iconify
def observe_iconify(window):
 global minimize_requests
 minimize_requests+=1
 return original_iconify(window)
Gtk.Window.iconify=observe_iconify
page_ready=False
def read_ready(view,result):
 global page_ready
 try:page_ready=view.evaluate_javascript_finish(result).to_boolean()
 except Exception:page_ready=False
def inspect():
 for window in Gtk.Window.list_toplevels():
  if window.get_title()=='NetPulse':
   native=window.get_window()
   window.get_child().evaluate_javascript("Boolean(document.getElementById('windowMaximize'))",-1,None,None,None,read_ready)
   payload={'maximized':window.is_maximized(),'decorated':window.get_decorated(),'page_ready':page_ready,'minimize_requests':minimize_requests,'iconified':bool(native and native.get_state() & Gdk.WindowState.ICONIFIED)}
   (root/'frame-state.tmp').write_text(json.dumps(payload));(root/'frame-state.tmp').replace(root/'frame-state.json')
 command=root/'ui-command'
 if command.exists():
  script=command.read_text();command.unlink()
  for window in Gtk.Window.list_toplevels():
   if window.get_title()=='NetPulse':
    if script=='close':window.close()
    else:window.get_child().evaluate_javascript(script,-1)
 return True
GLib.timeout_add(100,inspect)
sys.exit(desktop.main(background='background' in sys.argv))
'''


def wait_for(check, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            result = check()
            if result:
                return result
        except (OSError, ValueError, KeyError):
            pass
        time.sleep(.1)
    raise AssertionError('Timed out waiting for desktop state')


def main():
    with tempfile.TemporaryDirectory(prefix='netpulse-background-test-') as directory:
        root = Path(directory)
        env = dict(os.environ, NETPULSE_DATA_DIR=directory, NETPULSE_TEST_HELPER=FAKE)
        proc = None
        def launch(background=False):
            return subprocess.Popen([sys.executable, '-u', '-c', DRIVER, str(ROOT)] +
                                    (['background'] if background else []), env=env)
        def call(path, body=None):
            info = json.loads((root/'instance.json').read_text())
            req = urllib.request.Request(f"http://127.0.0.1:{info['port']}{path}",
                    data=None if body is None else json.dumps(body).encode(),
                    headers={'X-NetPulse-Token': info['token']})
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=2) as response:
                return json.load(response)
        def state():
            return call('/api/state')['capture']
        def ui(script):
            (root/'ui-command').write_text(script)
        def cli(*args):
            subprocess.run([sys.executable,str(ROOT/'netpulse.py'),*args],env=env,check=True,timeout=10)
        try:
            proc = launch(True)
            wait_for(lambda: state()['status']=='capturing')
            assert not state()['window_visible']
            before = state()['rx_bytes']
            wait_for(lambda: state()['rx_bytes'] > before)
            cli('open')
            wait_for(lambda: state()['window_visible'])
            ui("document.getElementById('startInBackground').checked=true;document.getElementById('startInBackground').dispatchEvent(new Event('change'));")
            wait_for(lambda: state()['settings']['start_in_background'])
            ui("document.getElementById('backgroundButton').click()")
            wait_for(lambda: not state()['window_visible'])
            cli('open')
            wait_for(lambda: state()['window_visible'])
            ui("document.getElementById('quitButton').click()")
            assert proc.wait(timeout=15)==0
            assert not (root/'instance.json').exists()
            # Saved preference starts hidden; CLI quit also reaches a hidden app.
            proc = launch()
            wait_for(lambda: state()['status']=='capturing')
            assert not state()['window_visible']
            call('/api/settings', {'start_in_background':False})
            cli('quit')
            assert proc.wait(timeout=15)==0
            proc = launch()
            wait_for(lambda: state()['status']=='capturing')
            assert state()['window_visible']
            frame=lambda:json.loads((root/'frame-state.json').read_text())
            wait_for(lambda:frame()['page_ready'])
            assert not frame()['decorated']
            ui("document.getElementById('windowMaximize').click()")
            wait_for(lambda:frame()['maximized'] and state().get('window_maximized'))
            ui("document.getElementById('windowMaximize').click()")
            wait_for(lambda:not frame()['maximized'] and not state().get('window_maximized'))
            ui("document.getElementById('windowMinimize').click()")
            wait_for(lambda:frame()['minimize_requests']>0)
            cli('open')
            wait_for(lambda:not frame()['iconified'])
            ui("document.getElementById('windowHide').click()")
            wait_for(lambda:not state()['window_visible'])
            cli('open')
            wait_for(lambda:state()['window_visible'])
            ui('close')
            wait_for(lambda: not state()['window_visible'])
            assert proc.poll() is None and state()['status'] == 'capturing'
            before = state()['rx_bytes']
            wait_for(lambda: state()['rx_bytes'] > before)
            cli('open')
            wait_for(lambda: state()['window_visible'])
            call('/api/capture/stop', {})
            wait_for(lambda: state()['status'] == 'stopped')
            ui('close')
            wait_for(lambda: not state()['window_visible'])
            time.sleep(1.2)
            assert state()['status'] == 'stopped' and proc.poll() is None
            cli('quit')
            assert proc.wait(timeout=15)==0
            # Permission failures cannot leave an inaccessible hidden error.
            env['NETPULSE_TEST_HELPER']='raise SystemExit(126)'
            proc = launch(True)
            wait_for(lambda: state()['status']=='error' and state()['window_visible'])
            ui('close')
            wait_for(lambda: not state()['window_visible'])
            time.sleep(1.5)
            assert not state()['window_visible'] and state()['status']=='error'
            cli('quit')
            assert proc.wait(timeout=15)==0
            print('PASS: background capture, launcher reopen, native menu actions, persisted launch mode, hidden quit, retro minimize/maximize/restore controls, X-to-tray with continued capture, paused capture preserved, explicit quit, and dismissible permission errors.')
        finally:
            if proc and proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=15)

if __name__=='__main__':
    main()
