#!/usr/bin/env python3
"""Graphical interface for the ACME Email S/MIME client.

Starts a server on the loopback address and shows it in a desktop window
(when pywebview is installed), in the default browser, or in the background
with a notification-area icon (--tray).
"""

import argparse
import os
import subprocess
import sys
import threading
import webbrowser


def parse_args():
    parser = argparse.ArgumentParser(
        description='Graphical interface for requesting, renewing and revoking S/MIME certificates')
    parser.add_argument('-c', '--config-dir', help='Configuration directory (default: current directory)')
    parser.add_argument('-w', '--work-dir', help='Working directory (default: ./workdir)')
    parser.add_argument('-l', '--logs-dir', help='Logs directory (default: ./logs)')
    parser.add_argument('--ca-dir', help='Directory of the development CA (default: a per-user directory)')
    parser.add_argument('--port', type=int, default=0,
                        help='Port on 127.0.0.1 to listen on (default: any free port)')
    parser.add_argument('--browser', action='store_true',
                        help='Open in the default browser instead of a desktop window')
    parser.add_argument('--no-open', action='store_true',
                        help='Only print the link; do not open a window or browser')
    parser.add_argument('--tray', action='store_true',
                        help='Run in the background with a notification-area icon to open or stop it')
    parser.add_argument('--url-file',
                        help='Write the sign-in link to this file while the interface runs, and '
                             'refuse to start while another interface uses it (used by the launchers)')
    parser.add_argument('--folder-setting',
                        help='When a new certificate folder is chosen in the page, write it to this '
                             'file (used by the launchers)')
    parser.add_argument('--log-file',
                        help='Append messages and errors to this file instead of the console. '
                             'The secret sign-in link is never written to it')
    return parser.parse_args()


def redirect_output(path):
    """Send messages and tracebacks to a file; windowless runs have no console."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    stream = open(path, 'a', encoding='utf-8', buffering=1)  # pylint: disable=consider-using-with
    sys.stdout = sys.stderr = stream


def follow_folder(log_file):
    """Keep the log next to the certificates when the folder changes in the page."""
    current = dict(log=log_file)

    def changed(old, new):
        from certbot_castle.gui.folders import rebase
        if current['log']:
            moved = rebase(current['log'], old['logs_dir'], new['logs_dir'])
            if moved != current['log']:
                previous = sys.stdout
                redirect_output(moved)
                previous.close()
                current['log'] = moved
        print('Certificates are now stored in %s' % new['config_dir'])
    return changed


def _elevated():
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def open_browser(url):
    """Open the link in the user's browser, never with administrator rights."""
    if sys.platform.startswith('win') and _elevated():
        # explorer.exe hands the link to the already-running, non-elevated shell.
        subprocess.Popen(['explorer.exe', url])  # pylint: disable=consider-using-with
    else:
        webbrowser.open(url)


def print_links(app):
    for _ in sys.stdin:
        print(app.new_link())


def wait_until_stopped(app):
    # Wake up regularly so that Ctrl+C still works on Windows.
    while not app.stopping.wait(1):
        pass


def open_window(app):
    """Show the interface in a native window. Returns False when that is not possible."""
    try:
        import webview
    except ImportError:
        return False
    try:
        webview.settings['ALLOW_DOWNLOADS'] = True
    except (AttributeError, KeyError, TypeError):
        pass
    window = webview.create_window('ACME Email S/MIME', app.new_link(), width=1120, height=800,
                                   min_size=(720, 560))
    shown = threading.Event()
    threading.Thread(target=lambda: (shown.wait(), app.stopping.wait(), window.destroy()),
                     daemon=True).start()
    try:
        webview.start(shown.set)
    except Exception as e:  # pylint: disable=broad-except
        if shown.is_set():
            raise
        # Installed, but without GTK, Qt or another toolkit to draw with.
        print('No desktop window is available (%s).' % e)
        return False
    return True


def run_tray(app):
    """Show a notification-area icon until the interface stops.

    Returns False when no icon can be shown, so the caller keeps running without one.
    """
    def watch(icon):
        # pystray calls this once its loop runs, so stop() always takes effect.
        icon.visible = True
        app.stopping.wait()
        icon.stop()

    try:
        import pystray
        from PIL import Image
        from certbot_castle.gui.server import STATIC_DIR
        image = Image.open(os.path.join(STATIC_DIR, 'icon.png'))
        icon = pystray.Icon('acme-email', image, 'ACME Email S/MIME', pystray.Menu(
            pystray.MenuItem('Open ACME Email', lambda: open_browser(app.new_link()), default=True),
            pystray.MenuItem('Stop', app.stopping.set)))
        icon.run(setup=watch)
    except Exception as e:  # pylint: disable=broad-except
        print('No notification-area icon is available (%s). Use the Stop button in the page.' % e)
        return False
    app.stopping.set()  # the icon is gone, so nothing could stop the interface otherwise
    return True


def main():
    args = parse_args()
    if args.log_file:
        redirect_output(args.log_file)
    # Imported after the redirect so that a broken installation is logged too.
    from certbot_castle.gui import instance
    from certbot_castle.gui.server import App

    held = None
    if args.url_file:
        held = instance.lock(args.url_file)
        if held is None:
            print('ACME Email is already running. Open or stop it from its notification-area icon.')
            return 3

    app = App(config_dir=args.config_dir, work_dir=args.work_dir, logs_dir=args.logs_dir,
              port=args.port, ca_dir=args.ca_dir, folder_setting=args.folder_setting,
              on_folder_change=follow_folder(args.log_file))
    app.serve_in_thread()
    if args.log_file:
        print('ACME Email S/MIME is running at %s' % app.url)
    else:
        print('ACME Email S/MIME interface: %s' % app.new_link())
    print('Certificates are stored in %s' % app.config_dir)
    if args.url_file:
        instance.write_private_file(args.url_file, app.launcher_url)
    try:
        if args.tray:
            if not args.no_open:
                open_browser(app.new_link())
            if not run_tray(app):
                wait_until_stopped(app)
            return 0
        if not args.no_open and not args.browser and open_window(app):
            return 0
        if not args.no_open:
            if not args.browser:
                print('Opening the default browser instead. For a window, install pywebview and a toolkit '
                      'it supports.')
            open_browser(app.new_link())
        print('Press Ctrl+C or use the Stop button in the page to stop.')
        if not args.log_file and sys.stdin and sys.stdin.isatty():
            print('Each link works once. Press Enter for a new one.')
            threading.Thread(target=print_links, args=(app,), daemon=True).start()
        wait_until_stopped(app)
    except KeyboardInterrupt:
        pass
    finally:
        app.close()
        if args.url_file:
            instance.remove_url_file(args.url_file, app.launcher_url)
        # Released only now, so no other interface can take over the link file earlier.
        if held:
            held.close()
    return 0


if __name__ == '__main__':
    code = main()
    sys.stdout.flush()
    sys.stderr.flush()
    # Do not wait for helper threads, such as a tray icon that failed to start.
    os._exit(code)  # pylint: disable=protected-access
