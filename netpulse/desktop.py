#!/usr/bin/env python3
"""An explicitly launched desktop session owns capture, visible or in background."""
import fcntl
import json
import time
import urllib.request
import urllib.error
import os
from pathlib import Path
import signal
import sys
import threading


def control_running_app(data_dir, action):
    """Contact the lock-owning instance; a stale PID can never target another app."""
    deadline = time.monotonic() + 4
    while True:
        try:
            info = json.loads((data_dir / 'instance.json').read_text())
            request = urllib.request.Request(
                f"http://127.0.0.1:{int(info['port'])}/api/app/{action}", data=b'{}',
                headers={'X-NetPulse-Token': info['token'], 'Content-Type': 'application/json'})
            # Local IPC must not pass through a configured network proxy.
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(request, timeout=1) as response:
                return json.load(response)['ok']
        except (OSError, ValueError, KeyError):
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.1)


def main(background=False, quit_app=False):
    if os.geteuid() == 0:
        print('Open NetPulse as your normal desktop user. It requests capture permission separately.', file=sys.stderr)
        return 1
    try:
        import gi
        gi.require_version('Gtk', '3.0')
        gi.require_version('WebKit2', '4.1')
        from gi.repository import Gtk, WebKit2, GLib, Gdk
        from tray import TrayIndicator
    except (ImportError, ValueError):
        print('Install desktop components: sudo apt install python3-gi gir1.2-gtk-3.0 gir1.2-webkit2-4.1 gir1.2-ayatanaappindicator3-0.1 policykit-1', file=sys.stderr)
        return 1
    from session import AppSession, make_server
    from netpulse import get_data_dir
    data_dir = get_data_dir()
    lock_file = (data_dir / 'app.lock').open('w')
    try:
        fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        action = 'quit' if quit_app else 'background' if background else 'show'
        if control_running_app(data_dir, action):
            lock_file.close()
            return 0
        dialog = Gtk.MessageDialog(message_type=Gtk.MessageType.ERROR, buttons=Gtk.ButtonsType.OK,
                                   text='Could not reach the running NetPulse app.')
        dialog.format_secondary_text('The app may still be starting or stopping. Try again in a moment.')
        dialog.run()
        dialog.destroy()
        lock_file.close()
        return 1
    if quit_app:
        lock_file.close()
        return 0
    session = AppSession(data_dir)
    server, token = make_server(session, app_action=lambda action: GLib.idle_add(dispatch, action))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    window = Gtk.Window(title='NetPulse')
    window.set_wmclass('netpulse', 'NetPulse')
    window.set_default_size(1120, 850)
    window.set_decorated(False)
    window.set_size_request(700, 540)
    window.set_position(Gtk.WindowPosition.CENTER)
    window.set_icon_from_file(str(Path(__file__).with_name('netpulse.svg')))
    view = WebKit2.WebView.new_with_context(WebKit2.WebContext.new_ephemeral())
    view.get_settings().set_enable_developer_extras(False)
    window.add(view)
    origin = 'http://127.0.0.1:' + str(server.server_port)
    view.load_uri(origin + '/#' + token)
    # Keep web content in this local application, with no external browser windows.
    def decide_policy(webview, decision, kind):
        if kind == WebKit2.PolicyDecisionType.NAVIGATION_ACTION:
            uri = decision.get_request().get_uri()
            if uri.startswith('blob:' + origin + '/'):
                decision.download()
                return True
            if not uri.startswith(origin + '/'):
                decision.ignore()
                return True
        return False
    view.connect('decide-policy', decide_policy)
    view.connect('context-menu', lambda *_: True)
    def download_started(context, download):
        def choose_destination(item, suggested):
            dialog = Gtk.FileChooserDialog(title='Export usage', transient_for=window,
                                           action=Gtk.FileChooserAction.SAVE)
            dialog.add_buttons('Cancel', Gtk.ResponseType.CANCEL, 'Save', Gtk.ResponseType.ACCEPT)
            dialog.set_current_name(suggested or 'netpulse-usage.csv')
            dialog.set_do_overwrite_confirmation(True)
            if dialog.run() == Gtk.ResponseType.ACCEPT:
                item.set_allow_overwrite(True)
                item.set_destination(Path(dialog.get_filename()).as_uri())
            else:
                item.cancel()
            dialog.destroy()
            return True
        download.connect('decide-destination', choose_destination)
    view.get_context().connect('download-started', download_started)
    closing = False
    def finish_close(error=None):
        nonlocal closing
        if error:
            closing = False
            tray.set_closing(False)
            show_window()
            dialog = Gtk.MessageDialog(transient_for=window, message_type=Gtk.MessageType.ERROR,
                                       buttons=Gtk.ButtonsType.OK, text='Capture is still stopping')
            dialog.format_secondary_text(str(error))
            dialog.run()
            dialog.destroy()
            return False
        tray.close()
        window.destroy()
        Gtk.main_quit()
        return False
    def shutdown_worker():
        try:
            session.close()
            server.shutdown()
            server.server_close()
            GLib.idle_add(finish_close)
        except Exception as exc:
            GLib.idle_add(finish_close, str(exc))
    def close(*_):
        nonlocal closing
        if not closing:
            closing = True
            tray.set_closing(True)
            window.set_title('NetPulse — saving and stopping…')
            threading.Thread(target=shutdown_worker, daemon=True).start()
        return True
    def show_window():
        if not closing:
            window.show_all()
            window.present()
            session.window_visible = True
        return False

    def hide_window(*_):
        if not closing:
            window.hide()
            session.window_visible = False
        # Consume the window-manager close request: keep the session and tray alive.
        # Hiding must not resume a capture the user deliberately paused.
        return True

    def run_background():
        if not closing:
            session.start()
            hide_window()
        return False

    def dispatch(action):
        if action == 'show':
            show_window()
        elif action == 'background':
            run_background()
        elif action == 'hide':
            hide_window()
        elif action == 'minimize' and not closing:
            window.iconify()
        elif action == 'maximize' and not closing:
            window.unmaximize() if window.is_maximized() else window.maximize()
        elif action == 'quit':
            close()
        elif action == 'pause' and not closing:
            threading.Thread(target=pause_capture, daemon=True).start()
        elif action == 'resume' and not closing:
            session.start()
        return False

    def frame_press(widget, event):
        if event.button != 1 or closing:
            return False
        x, y = event.x, event.y
        width, height = widget.get_allocated_width(), widget.get_allocated_height()
        horizontal = 'WEST' if x < 4 else 'EAST' if x > width - 4 else ''
        vertical = 'NORTH' if y < 4 else 'SOUTH' if y > height - 4 else ''
        if (horizontal or vertical) and not window.is_maximized():
            edge = getattr(Gdk.WindowEdge, '_'.join(part for part in (vertical, horizontal) if part))
            window.begin_resize_drag(edge, 1, int(event.x_root), int(event.y_root), event.time)
            return True
        if y < 34 and x < width - 90:
            if event.type == Gdk.EventType.DOUBLE_BUTTON_PRESS:
                dispatch('maximize')
            else:
                window.begin_move_drag(1, int(event.x_root), int(event.y_root), event.time)
            return True
        return False

    view.connect('button-press-event', frame_press)
    def frame_state_changed(widget, event):
        session.window_maximized = bool(event.new_window_state & Gdk.WindowState.MAXIMIZED)
        return False
    window.connect('window-state-event', frame_state_changed)

    def pause_capture():
        try:
            session.stop()
        except RuntimeError as exc:
            with session.lock:
                session.error = str(exc)
            GLib.idle_add(show_window)

    tray = TrayIndicator(session, dispatch)

    # Reopening the desktop shortcut presents this same window, without a second collector.
    # X closes only the window. Explicit Quit and OS termination stop the app.
    window.connect('delete-event', hide_window)
    def web_process_failed(*_):
        close()
    view.connect('web-process-terminated', web_process_failed)
    for sig in (signal.SIGTERM, signal.SIGINT):
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, sig, close)
    instance_file = data_dir / 'instance.json'
    temporary = data_dir / 'instance.tmp'
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, 'w') as f:
        json.dump({'port': server.server_port, 'token': token}, f)
    temporary.replace(instance_file)
    # Optional launch modes never register an OS service or login startup.
    if background or session.settings['start_in_background']:
        view.show()
    else:
        show_window()
    GLib.idle_add(lambda: (session.start(), False)[1])
    last_capture_status = None
    def reveal_capture_error():
        nonlocal last_capture_status
        status = session.snapshot()['status']
        if status == 'error' and last_capture_status != 'error' and not session.window_visible and not closing:
            show_window()
        last_capture_status = status
        return True
    error_timer = GLib.timeout_add_seconds(1, reveal_capture_error)
    try:
        Gtk.main()
    finally:
        GLib.source_remove(error_timer)
        session.close()
        tray.close()
        server.server_close()
        instance_file.unlink(missing_ok=True)
        lock_file.close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
