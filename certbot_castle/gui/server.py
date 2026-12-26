"""Loopback HTTP server behind the ACME Email S/MIME interface.

Only this machine can reach it: the socket is bound to 127.0.0.1, every
request must carry the session cookie handed out through the one-time link,
the Host header must name the loopback address (DNS rebinding), and writes
need a custom header that browsers will not send cross-site.
"""

import hmac
import json
import os
import platform
import secrets
import shlex
import sys
import threading
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

from certbot_castle import __version__
from certbot_castle.devca import DevCA, DevCAError
from certbot_castle.gui import certs
from certbot_castle.gui.jobs import JobError, JobManager, build_job

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static')
STATIC = {
    '/': ('index.html', 'text/html; charset=utf-8'),
    '/static/app.css': ('app.css', 'text/css; charset=utf-8'),
    '/static/app.js': ('app.js', 'application/javascript; charset=utf-8'),
}
COOKIE = 'acme_email_session'
MAX_BODY = 1 << 20


class App:
    def __init__(self, config_dir=None, work_dir=None, logs_dir=None, port=0,
                 worker_cmd=None, ca_dir=None):
        base = os.getcwd()
        self.config_dir = os.path.abspath(config_dir or base)
        self.dirs = dict(
            config_dir=self.config_dir,
            work_dir=os.path.abspath(work_dir or os.path.join(base, 'workdir')),
            logs_dir=os.path.abspath(logs_dir or os.path.join(base, 'logs')))
        self.devca = DevCA(ca_dir)
        self.token = secrets.token_urlsafe(32)
        self.jobs = JobManager(self.dirs, worker_cmd=worker_cmd)
        self.httpd = ThreadingHTTPServer(('127.0.0.1', port), _make_handler(self))
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]

    @property
    def url(self):
        return 'http://127.0.0.1:%d/' % self.port

    @property
    def entry_url(self):
        """One-time link that signs the browser in."""
        return '%s?token=%s' % (self.url, self.token)

    def serve_in_thread(self):
        thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        thread.start()
        return thread

    def close(self):
        self.jobs.shutdown()
        self.httpd.shutdown()
        self.httpd.server_close()

    def state(self):
        current = self.jobs.current
        return dict(version=__version__, config_dir=self.config_dir,
                    logs_dir=self.dirs['logs_dir'],
                    windows=sys.platform.startswith('win'),
                    platform=platform.system(),
                    job=current.summary() if current else None)


def _make_handler(app):

    class Handler(BaseHTTPRequestHandler):
        server_version = 'acme-email-gui'
        protocol_version = 'HTTP/1.1'

        def log_message(self, format, *args):  # pylint: disable=redefined-builtin
            pass

        # -- helpers ---------------------------------------------------
        def _send(self, status, body=b'', content_type='application/json', headers=()):
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('X-Frame-Options', 'DENY')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('Content-Security-Policy',
                             "default-src 'self'; frame-ancestors 'none'; base-uri 'none'")
            for name, value in headers:
                self.send_header(name, value)
            self.end_headers()
            if self.command != 'HEAD':
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass  # the browser went away

        def _json(self, data, status=200):
            self._send(status, json.dumps(data).encode('utf-8'))

        def _error(self, status, message):
            self._json(dict(error=message), status)

        def _host_ok(self):
            host = self.headers.get('Host', '')
            return host in ('127.0.0.1:%d' % app.port, 'localhost:%d' % app.port)

        def _signed_in(self):
            jar = cookies.SimpleCookie()
            try:
                jar.load(self.headers.get('Cookie', ''))
            except cookies.CookieError:
                return False
            morsel = jar.get(COOKIE)
            return bool(morsel) and hmac.compare_digest(morsel.value, app.token)

        def _read_body(self):
            """Always consume the body so it is not parsed as the next request."""
            try:
                length = int(self.headers.get('Content-Length') or 0)
            except ValueError:
                length = -1
            if length < 0 or length > MAX_BODY:
                self.close_connection = True
                return None
            return self.rfile.read(length) if length else b'{}'

        @staticmethod
        def _parse(raw):
            if raw is None:
                raise JobError('Request too large.')
            try:
                data = json.loads(raw.decode('utf-8'))
            except ValueError:
                raise JobError('Malformed request.')
            if not isinstance(data, dict):
                raise JobError('Malformed request.')
            return data

        # -- routing ---------------------------------------------------
        def do_GET(self):  # pylint: disable=invalid-name
            if not self._host_ok():
                return self._send(403, b'Forbidden', 'text/plain')
            url = urlsplit(self.path)
            path = url.path

            if path == '/':
                token = parse_qs(url.query).get('token', [''])[0]
                if token:
                    if not hmac.compare_digest(token, app.token):
                        return self._send(403, b'This link is no longer valid.', 'text/plain')
                    cookie = '%s=%s; Path=/; HttpOnly; SameSite=Strict' % (COOKIE, app.token)
                    return self._send(303, headers=[('Location', '/'), ('Set-Cookie', cookie)])
            if not self._signed_in():
                return self._send(
                    403, b'Open the link printed when the interface started.', 'text/plain')

            if path in STATIC:
                name, content_type = STATIC[path]
                with open(os.path.join(STATIC_DIR, name), 'rb') as f:
                    return self._send(200, f.read(), content_type)
            if path == '/api/state':
                return self._json(app.state())
            if path == '/api/certificates':
                return self._json(dict(certificates=certs.list_certificates(app.config_dir)))

            if path == '/api/dev':
                return self._json(dict(ca=app.devca.state(), certificates=app.devca.list()))
            if path == '/api/dev/root':
                # Only the certificate; the root key is never served.
                if not app.devca.exists():
                    return self._error(404, 'There is no development CA yet.')
                return self._download(app.devca.root_path, 'rootCA.crt', 'application/x-x509-ca-cert')

            parts = [unquote(p) for p in path.split('/')[1:]]
            if len(parts) == 4 and parts[:2] == ['api', 'dev'] and parts[3] == 'pfx':
                try:
                    cert = app.devca.get(parts[2])
                except DevCAError as e:
                    return self._error(404, str(e))
                return self._download(cert['pfx_path'], '%s.pfx' % cert['id'], 'application/x-pkcs12')
            if len(parts) == 4 and parts[:2] == ['api', 'certificates'] and parts[3] == 'pfx':
                return self._download_pfx(parts[2])
            if len(parts) == 3 and parts[:2] == ['api', 'jobs']:
                job = app.jobs.get(parts[2])
                if not job:
                    return self._error(404, 'No such job.')
                since = parse_qs(url.query).get('since', ['0'])[0]
                return self._json(job.snapshot(int(since) if since.isdigit() else 0))
            return self._error(404, 'Not found.')

        def _download_pfx(self, name):
            # Only names of known lineages are accepted, never a raw path.
            if not certs.find_certificate(app.config_dir, name):
                return self._error(404, 'No such certificate.')
            path = certs.latest_pfx(app.config_dir, name)
            if not path:
                return self._error(404, 'No .pfx file has been generated for this certificate.')
            return self._download(path, '%s.pfx' % name, 'application/x-pkcs12')

        def _download(self, path, filename, content_type):
            try:
                with open(path, 'rb') as f:
                    data = f.read()
            except OSError:
                return self._error(404, 'The file is missing.')
            return self._send(200, data, content_type, headers=[
                ('Content-Disposition', "attachment; filename*=UTF-8''%s" % quote(filename))])

        def _dev_action(self, action, payload):
            if action == 'create':
                names = payload.get('names')
                if not isinstance(names, list):
                    raise JobError('Malformed request.')
                passphrase = payload.get('passphrase')
                return self._json(app.devca.issue(
                    names, passphrase=str(passphrase) if passphrase else None), 201)
            if action == 'delete':
                app.devca.delete(str(payload.get('id')))
                return self._json(dict(ok=True))
            if action in ('trust', 'untrust'):
                commands = app.devca.set_trust(action == 'trust', interactive=False)
                return self._json(dict(commands=[
                    ' '.join(shlex.quote(part) for part in command) for command in commands]))
            return self._error(404, 'Not found.')

        def do_POST(self):  # pylint: disable=invalid-name
            raw = self._read_body()
            if not self._host_ok() or not self._signed_in():
                return self._send(403, b'Forbidden', 'text/plain')
            origin = self.headers.get('Origin')
            if origin and origin not in ('http://127.0.0.1:%d' % app.port,
                                         'http://localhost:%d' % app.port):
                return self._send(403, b'Forbidden', 'text/plain')
            if self.headers.get('X-ACME-Email') != '1':
                return self._send(403, b'Forbidden', 'text/plain')
            parts = urlsplit(self.path).path.split('/')[1:]
            try:
                payload = self._parse(raw)
                if len(parts) == 3 and parts[:2] == ['api', 'dev']:
                    return self._dev_action(parts[2], payload)
                if parts == ['api', 'jobs']:
                    command, args, title, on_success = build_job(payload, app.config_dir)
                    job = app.jobs.start(command, args, title, on_success)
                    return self._json(job.summary(), 201)
                if len(parts) == 4 and parts[:2] == ['api', 'jobs']:
                    job = app.jobs.get(parts[2])
                    if not job:
                        return self._error(404, 'No such job.')
                    if parts[3] == 'answer':
                        app.jobs.answer(job, payload.get('id'), payload.get('value'))
                        return self._json(dict(ok=True))
                    if parts[3] == 'cancel':
                        app.jobs.cancel(job)
                        return self._json(dict(ok=True))
            except (JobError, DevCAError) as e:
                return self._error(400, str(e))
            return self._error(404, 'Not found.')

    return Handler
