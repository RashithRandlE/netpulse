"""Exercise the real system tray using isolated capture fixtures, not live traffic."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import urllib.request

from native_background_check import ROOT, FAKE, wait_for

DRIVER = r'''
import os,sys,json
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import session,desktop,tray
from gi.repository import GLib,Gio,Gtk
original=session.AppSession.__init__
def initialize(self,*a,**kw):
 original(self,*a,**kw)
 self.command=[sys.executable,'-u','-c',os.environ['NETPULSE_TEST_HELPER']]
session.AppSession.__init__=initialize
original_tray=tray.TrayIndicator.__init__
indicators=[]
def observe(self,*a,**kw):
 original_tray(self,*a,**kw);indicators.append(self)
tray.TrayIndicator.__init__=observe
root=Path(os.environ['NETPULSE_DATA_DIR'])
def inspect():
 if not indicators:return True
 t=indicators[0]
 payload=dict(connected=t.indicator.get_property('connected'),icon=t.indicator.get_icon(),status=t.status_item.get_label(),bus=Gio.bus_get_sync(Gio.BusType.SESSION,None).get_unique_name())
 (root/'tray-state.tmp').write_text(json.dumps(payload));(root/'tray-state.tmp').replace(root/'tray-state.json')
 command=root/'tray-command'
 if command.exists():
  action=command.read_text();command.unlink()
  if action=='close':
   for window in Gtk.Window.list_toplevels():
    if window.get_title()=='NetPulse':window.close()
  else:
   {'pause':t.capture_item,'resume':t.capture_item,'show':t.open_item,'background':t.hide_item,'quit':t.quit_item}[action].activate()
 return True
GLib.timeout_add(100,inspect)
sys.exit(desktop.main(background=True))
'''


def main():
    with tempfile.TemporaryDirectory(prefix='netpulse-tray-test-') as directory:
        root=Path(directory)
        env=dict(os.environ,NETPULSE_DATA_DIR=directory,NETPULSE_TEST_HELPER=FAKE)
        proc=subprocess.Popen([sys.executable,'-u','-c',DRIVER,str(ROOT)],env=env)
        def tray_state():return json.loads((root/'tray-state.json').read_text())
        def capture():
            info=json.loads((root/'instance.json').read_text())
            req=urllib.request.Request(f"http://127.0.0.1:{info['port']}/api/state",headers={'X-NetPulse-Token':info['token']})
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req,timeout=2) as response:
                return json.load(response)['capture']
        def click(action):(root/'tray-command').write_text(action)
        try:
            wait_for(lambda:tray_state()['connected'] and 'active.svg' in tray_state()['icon'])
            assert not capture()['window_visible']
            click('pause')
            wait_for(lambda: 'paused.svg' in tray_state()['icon'] and capture()['status']=='stopped')
            click('resume')
            wait_for(lambda: 'active.svg' in tray_state()['icon'] and capture()['status']=='capturing')
            click('show');wait_for(lambda:capture()['window_visible'])
            click('close');wait_for(lambda:not capture()['window_visible'])
            assert tray_state()['connected'] and 'active.svg' in tray_state()['icon']
            assert capture()['status']=='capturing' and proc.poll() is None
            click('show');wait_for(lambda:capture()['window_visible'])
            click('background');wait_for(lambda:not capture()['window_visible'])
            bus_name=tray_state()['bus']
            click('quit')
            assert proc.wait(timeout=15)==0
            assert not (root/'instance.json').exists()
            # The indicator's DBus owner must disappear, not just its window.
            import gi
            from gi.repository import Gio,GLib
            bus=Gio.bus_get_sync(Gio.BusType.SESSION,None)
            reply=bus.call_sync('org.freedesktop.DBus','/org/freedesktop/DBus','org.freedesktop.DBus','NameHasOwner',GLib.Variant('(s)',(bus_name,)),GLib.VariantType.new('(b)'),Gio.DBusCallFlags.NONE,2000,None)
            assert not reply.unpack()[0]
            print('PASS: real tray connected; active/paused icons correct; tray pause, resume, open, X-to-tray, background and full quit; indicator bus owner disappears on exit.')
        finally:
            if proc.poll() is None:
                proc.terminate();proc.wait(timeout=15)

if __name__=='__main__':main()
