#!/usr/bin/env python3
"""Graphical interface for the ACME Email S/MIME client.

Starts a server on the loopback address and shows it in a desktop window
(when pywebview is installed) or in the default browser.
"""

import argparse
import sys
import time
import webbrowser

from certbot_castle.gui.server import App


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
    return parser.parse_args()


def open_window(app):
    """Show the interface in a native window. Returns False without pywebview."""
    try:
        import webview
    except ImportError:
        return False
    try:
        webview.settings['ALLOW_DOWNLOADS'] = True
    except (AttributeError, KeyError, TypeError):
        pass
    webview.create_window('ACME Email S/MIME', app.entry_url, width=1120, height=800,
                          min_size=(720, 560))
    webview.start()
    return True


def main():
    args = parse_args()
    app = App(config_dir=args.config_dir, work_dir=args.work_dir,
              logs_dir=args.logs_dir, port=args.port, ca_dir=args.ca_dir)
    app.serve_in_thread()
    print('ACME Email S/MIME interface: %s' % app.entry_url)
    print('Certificates are stored in %s' % app.config_dir)
    try:
        if not args.no_open and not args.browser and open_window(app):
            return
        if not args.no_open:
            if not args.browser:
                print('pywebview is not installed; opening the default browser instead.')
            webbrowser.open(app.entry_url)
        print('Press Ctrl+C to stop.')
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        app.close()


if __name__ == '__main__':
    sys.exit(main())
