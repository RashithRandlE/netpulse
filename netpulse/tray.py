"""Native panel indicator. Its lifetime is exactly the desktop app's lifetime."""
from pathlib import Path

import gi

gi.require_version('Gtk', '3.0')
gi.require_version('AyatanaAppIndicator3', '0.1')
from gi.repository import Gtk, GLib, AyatanaAppIndicator3 as AppIndicator


def display_state(capture, visible, closing=False):
    """Describe actual capture state; an open app does not imply recording."""
    if closing:
        return ('waiting', 'Saving and quitting…', 'Stopping…', False)
    if capture == 'capturing':
        where = 'window open' if visible else 'background'
        return ('active', f'Tracking live — {where}', 'Pause capture', True)
    if capture == 'authorizing':
        return ('waiting', 'Waiting for capture permission', 'Cancel capture', True)
    if capture == 'stopping':
        return ('waiting', 'Stopping capture…', 'Stopping…', False)
    if capture == 'error':
        return ('error', 'Capture unavailable — not recording', 'Retry capture', True)
    return ('paused', 'Paused — not recording', 'Start capture', True)


class TrayIndicator:
    def __init__(self, session, action):
        self.session = session
        self.action = action
        self.closing = False
        self.last_state = None
        self.icon_dir = Path(__file__).with_name('icons')
        self.indicator = AppIndicator.Indicator.new_with_path(
            'netpulse', 'netpulse-tray-paused',
            AppIndicator.IndicatorCategory.APPLICATION_STATUS, str(self.icon_dir))
        self.indicator.set_title('NetPulse')
        self.menu = Gtk.Menu()
        self.status_item = Gtk.MenuItem(label='NetPulse — starting…')
        self.status_item.set_sensitive(False)
        self.menu.append(self.status_item)
        self.menu.append(Gtk.SeparatorMenuItem())
        self.open_item = self._item('Open NetPulse', lambda *_: self.action('show'))
        self.capture_item = self._item('Start capture', self._toggle_capture)
        self.hide_item = self._item('Run in background', lambda *_: self.action('background'))
        self.menu.append(Gtk.SeparatorMenuItem())
        self.quit_item = self._item('Quit NetPulse completely', lambda *_: self.action('quit'))
        self.menu.show_all()
        self.indicator.set_menu(self.menu)
        self.indicator.set_secondary_activate_target(self.open_item)
        self.indicator.set_status(AppIndicator.IndicatorStatus.ACTIVE)
        self.refresh()
        self.timer = GLib.timeout_add(500, self.refresh)

    def _item(self, label, callback):
        item = Gtk.MenuItem(label=label)
        item.connect('activate', callback)
        self.menu.append(item)
        return item

    def _toggle_capture(self, *_):
        if self.closing:
            return
        state = self.session.snapshot()['status']
        self.action('pause' if state in ('capturing', 'authorizing') else 'resume')

    def refresh(self):
        snapshot = self.session.snapshot()
        state = display_state(snapshot['status'], snapshot['window_visible'], self.closing)
        identity = (state, snapshot['window_visible'])
        if identity != self.last_state:
            icon, title, action_label, enabled = state
            self.indicator.set_icon_full(str(self.icon_dir / f'netpulse-tray-{icon}.svg'), 'NetPulse — ' + title)
            self.status_item.set_label('NetPulse — ' + title)
            self.capture_item.set_label(action_label)
            self.capture_item.set_sensitive(enabled)
            self.open_item.set_sensitive(not self.closing)
            self.hide_item.set_sensitive(not self.closing and snapshot['window_visible'])
            self.quit_item.set_sensitive(not self.closing)
            self.last_state = identity
        return True

    def set_closing(self, closing):
        self.closing = closing
        self.refresh()

    def close(self):
        if self.timer is None:
            return
        if self.timer is not None:
            GLib.source_remove(self.timer)
            self.timer = None
        self.indicator.set_status(AppIndicator.IndicatorStatus.PASSIVE)
        self.menu.destroy()
