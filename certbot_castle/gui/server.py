"""Loopback HTTP server behind the ACME Email S/MIME interface.

Only this machine can reach it: the socket is bound to 127.0.0.1, the Host
header must name the loopback address (DNS rebinding), and writes need a custom
header that browsers will not send cross-site. Four secrets, new at each start,
decide who gets in:

* A sign-in link works once. It gives the browser the next two.
* The session cookie is needed for everything the browser loads. Browsers send
  cookies to every port of 127.0.0.1, so another local server could see it.
* The page key is therefore needed as well for everything under /api/. The page
  keeps it in storage that belongs to this port only and sends it in a header.
  Downloads, which cannot carry a header, use a link that works once.
* The launcher key stays in a file that only the user can read. It is never
  given to a browser, and only opens new sign-in links and stops the interface.

The launchers' challenge needs none of them and reveals nothing about them.
"""

import hmac
import json
import os
import platform
import re
import secrets
import shlex
import sys
import threading
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

from certbot_castle import __version__
from certbot_castle.devca import DevCA, DevCAError, default_dir, parse_names
from certbot_castle.gui import certs, folders, instance
from certbot_castle.gui.instance import COOKIE, KEY_HEADER, LAUNCHER_HEADER
from certbot_castle.gui.jobs import JobError, JobManager, build_job
from certbot_castle.hosts import HostsError, HostsFile

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static')
PROGRAM_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
STATIC = {
    '/': ('index.html', 'text/html; charset=utf-8'),
    '/static/app.css': ('app.css', 'text/css; charset=utf-8'),
    '/static/app.js': ('app.js', 'application/javascript; charset=utf-8'),
    '/static/icon.png': ('icon.png', 'image/png'),
}
SIGNIN = '/signin/'
HELLO = '/api/hello/'
DOWNLOAD = '/download/'
MAX_LINKS = 50  # unused sign-in links that stay valid
DOWNLOAD_SECONDS = 60
MAX_BODY = 1 << 20


class NotFound(Exception):
    """There is nothing to serve; the message is shown to the user."""


class App:
    def __init__(self, config_dir=None, work_dir=None, logs_dir=None, port=0,
                 worker_cmd=None, ca_dir=None, folder_setting=None, on_folder_change=None,
                 hosts_path=None):
        base = os.getcwd()
        self.config_dir = os.path.abspath(config_dir or base)
        self.dirs = dict(
            config_dir=self.config_dir,
            work_dir=os.path.abspath(work_dir or os.path.join(base, 'workdir')),
            logs_dir=os.path.abspath(logs_dir or os.path.join(base, 'logs')))
        self.devca = DevCA(ca_dir)
        self.hosts = HostsFile(hosts_path)
        # A folder chosen in the page is written here, so the launcher uses it next time.
        self.folder_setting = folder_setting
        self.on_folder_change = on_folder_change
        self.protected = [(PROGRAM_DIR, 'Choose a folder outside the program folder, so private '
                                        'keys can never be committed by accident.')]
        if folder_setting:
            settings = os.path.dirname(os.path.abspath(folder_setting))
            self.protected.append((settings, 'Choose a folder outside %s; the launcher keeps its '
                                             'own files there.' % settings))
        if os.environ.get('SystemRoot'):
            self.protected.append((os.environ['SystemRoot'], 'Choose a folder outside the Windows folder.'))
        self.folder_lock = threading.Lock()
        self.launcher_key = secrets.token_urlsafe(32)
        self.session = secrets.token_urlsafe(32)
        self.page_key = secrets.token_urlsafe(32)
        self._links = []
        self._downloads = {}
        self._link_lock = threading.Lock()
        self.stopping = threading.Event()  # set when the user asks the interface to stop
        self.jobs = JobManager(self.dirs, worker_cmd=worker_cmd)
        self.httpd = ThreadingHTTPServer(('127.0.0.1', port), _make_handler(self))
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]

    @property
    def url(self):
        return 'http://127.0.0.1:%d/' % self.port

    @property
    def launcher_url(self):
        """What the launchers' private file holds. It opens nothing in a browser."""
        return '%slauncher/%s' % (self.url, self.launcher_key)

    def new_link(self):
        """Link that signs a browser in, once. The token is in the path, not the
        query, because Windows drops query strings when explorer.exe opens a link."""
        token = secrets.token_urlsafe(32)
        with self._link_lock:
            self._links.append(token)
            del self._links[:-MAX_LINKS]
        return '%ssignin/%s' % (self.url, token)

    def use_link(self, token):
        """True when the token is from an unused sign-in link, which is now used."""
        with self._link_lock:
            for link in self._links:
                if _same(token, link):
                    self._links.remove(link)
                    return True
        return False

    def offer_download(self, file):
        """Path under which the page can fetch the file, once and soon."""
        ticket = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self._link_lock:
            self._downloads = {t: d for t, d in self._downloads.items() if d[0] > now}
            self._downloads[ticket] = (now + DOWNLOAD_SECONDS, file)
        return DOWNLOAD + ticket

    def take_download(self, ticket):
        with self._link_lock:
            expires, file = self._downloads.pop(ticket, (0, None))
        return file if expires > time.monotonic() else None

    def find_file(self, path):
        """``(data, file name, content type)`` for a download path, or NotFound."""
        parts = [unquote(p) for p in path.split('/')[1:]]
        if parts == ['api', 'dev', 'root']:
            # Only the certificate; the root key is never served.
            with self.devca.exclusive():  # finds a CA that was moved, and keeps it there
                if not self.devca.exists():
                    raise NotFound('There is no development CA yet.')
                return _read_file(self.devca.root_path), 'rootCA.crt', 'application/x-x509-ca-cert'
        if len(parts) == 4 and parts[:2] == ['api', 'dev'] and parts[3] == 'pfx':
            with self.devca.exclusive():
                try:
                    cert = self.devca.get(parts[2])
                except DevCAError as e:
                    raise NotFound(str(e))
                return _read_file(cert['pfx_path']), '%s.pfx' % cert['id'], 'application/x-pkcs12'
        if len(parts) == 4 and parts[:2] == ['api', 'certificates'] and parts[3] in ('pfx', 'cer'):
            name = parts[2]
            # Only names of known lineages are accepted, never a raw path.
            if not certs.find_certificate(self.config_dir, name):
                raise NotFound('No such certificate.')
            if parts[3] == 'pfx':
                pfx = certs.latest_pfx(self.config_dir, name)
                if not pfx:
                    raise NotFound('No .pfx file has been generated for this certificate.')
                return _read_file(pfx), '%s.pfx' % name, 'application/x-pkcs12'
            # Re-encoded from the parsed certificate, so only public data can leave.
            data = certs.public_certificate_der(self.config_dir, name)
            if data is None:
                raise NotFound('No such certificate.')
            return data, '%s.cer' % name, 'application/pkix-cert'
        raise NotFound('Not found.')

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
                    can_browse=folders.browse_command(self.config_dir) is not None,
                    remembers_folder=bool(self.folder_setting),
                    job=current.summary() if current else None)

    def move_development(self, path):
        """Move the development CA and its certificates to the folder the user asked for."""
        with self.folder_lock:
            self.devca.refresh()  # another copy may have moved it

            def check(folder):
                return folders.check_new_folder(folder, self.devca.dir, self.protected,
                                                'folder for development certificates')
            try:
                new = check(path)
                # A folder used for something else gets a private one inside it.
                name = os.path.basename(default_dir())
                if new == os.path.realpath(self.config_dir) or (
                        os.path.basename(new) != name and os.path.isdir(new) and os.listdir(new)):
                    new = check(os.path.join(new, name))  # it could be a link to somewhere else
                problem = self.devca.move(new)
            except OSError as e:
                raise JobError('Could not use that folder: %s' % e)
        return dict(dir=self.devca.dir, problems=[problem] if problem else [])

    def development(self):
        """The development CA, its certificates and whether their names point here."""
        entries = self.devca.list()
        hosts = dict(path=self.hosts.path, writable=self.hosts.writable(), error=None)
        for entry in entries:
            try:
                entry['hosts'] = self.hosts.state(entry['names'])
                entry['hosts_managed'] = not set(self.hosts.names()).isdisjoint(entry['names'])
            except HostsError as e:
                entry['hosts'], entry['hosts_managed'] = None, False
                hosts['error'] = str(e)
        return dict(ca=self.devca.state(), certificates=entries, hosts=hosts)

    def create_development(self, names, passphrase, use_hosts):
        # Held until the hosts file is changed too, so that it matches the certificates.
        with self.devca.exclusive():
            if use_hosts:
                self.hosts.check(parse_names(names))  # before anything is created
            previous = {entry['id']: entry['names'] for entry in self.devca.list()}
            cert = self.devca.issue(names, passphrase=passphrase)
            # A damaged certificate can be replaced by one with other names.
            dropped = [name for name in previous.get(cert['id'], []) if name not in cert['names']]
            problems = self._hosts_problems(self.hosts.remove, self._only_in(cert['id'], dropped))
            problems += self._hosts_problems(self.hosts.add, cert['names'], use_hosts)
            return dict(cert, problems=problems)

    def delete_development(self, cert_id):
        with self.devca.exclusive():
            names = self.devca.get(cert_id)['names']
            self.devca.delete(cert_id)
            return dict(problems=self._hosts_problems(self.hosts.remove, self._only_in(cert_id, names)))

    def set_hosts(self, cert_id, wanted):
        with self.devca.exclusive():
            return self._set_hosts(cert_id, wanted)

    def _set_hosts(self, cert_id, wanted):
        cert = self.devca.get(cert_id)
        if cert['status'] == 'unreadable':
            raise DevCAError('This certificate cannot be read.')
        # The certificate file is not protected, so its names are checked again.
        names = parse_names(cert['names'])
        if wanted:
            self.devca.save_names(cert_id)  # to find them when the certificate is deleted
            self.hosts.add(names)
        else:
            self.hosts.remove(names)
        return dict(problems=[])

    def _only_in(self, cert_id, names):
        """The names that no other certificate uses."""
        others = {name for entry in self.devca.list() if entry['id'] != cert_id
                  for name in entry['names']}
        return [name for name in names if name not in others]

    @staticmethod
    def _hosts_problems(change, names, wanted=True):
        """The certificate is already changed, so a failure here is only reported."""
        if not wanted or not names:
            return []
        try:
            change(names)
        except HostsError as e:
            return [str(e)]
        return []

    def change_folder(self, path, copy):
        """Switch to another certificate folder, copying the current data there if asked."""
        if not isinstance(copy, bool):
            raise JobError('Malformed request.')
        with self.folder_lock, self.devca.pinned() as devca_dir:
            new = folders.check_new_folder(path, self.config_dir, self.protected + [
                (devca_dir, 'Choose a folder outside the one for development certificates.')])
            self.jobs.while_idle(lambda: self._switch_folder(new, copy))
        return dict(config_dir=new, copied=copy)

    def start_job(self, payload):
        # Under the folder lock, so a job never mixes paths from two folders.
        with self.folder_lock:
            command, args, title, on_success = build_job(payload, self.config_dir)
            return self.jobs.start(command, args, title, on_success)

    def _switch_folder(self, new, copy):
        """Everything that can fail happens before the switch, and is undone when it does."""
        old = dict(self.dirs)
        new_dirs = dict(config_dir=new,
                        work_dir=folders.rebase(old['work_dir'], old['config_dir'], new),
                        logs_dir=folders.rebase(old['logs_dir'], old['config_dir'], new))
        with folders.prepared(old, new_dirs, copy):
            previous = _read_text(self.folder_setting)
            try:
                if self.folder_setting:
                    instance.write_private_file(self.folder_setting, new + '\n')
                if self.on_folder_change:
                    self.on_folder_change(old, new_dirs)
            except Exception as e:  # pylint: disable=broad-except
                _restore_text(self.folder_setting, previous)
                raise JobError('Could not switch to %s: %s' % (new, e))
        self.dirs.update(new_dirs)  # shared with the job manager
        self.config_dir = new


def _same(given, secret):
    return hmac.compare_digest((given or '').encode('utf-8'), secret.encode('ascii'))


def _read_file(path):
    try:
        with open(path, 'rb') as f:
            return f.read()
    except OSError:
        raise NotFound('The file is missing.')


def _read_text(path):
    try:
        with open(path, encoding='utf-8') as f:
            return f.read()
    except (OSError, TypeError, ValueError):
        return None


def _restore_text(path, text):
    if not path:
        return
    try:
        if text is None:
            os.remove(path)
        else:
            instance.write_private_file(path, text)
    except OSError:
        pass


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
            return bool(morsel) and _same(morsel.value, app.session)

        def _from_page(self):
            return self._signed_in() and _same(self.headers.get(KEY_HEADER), app.page_key)

        def _refuse(self, path):
            message = ('Open ACME Email again from its shortcut or launcher, or use an unused '
                       'link from the window where it was started.')
            if path.startswith('/api/'):
                return self._error(403, message)  # the page shows it
            return self._send(403, message.encode('ascii'), 'text/plain')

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

            if path.startswith(HELLO):
                nonce = path[len(HELLO):]
                if not instance.NONCE_RE.fullmatch(nonce):
                    return self._error(400, 'Malformed request.')
                return self._json(dict(proof=instance.proof(app.launcher_key, nonce)))
            if path.startswith(SIGNIN):
                if not app.use_link(path[len(SIGNIN):]):
                    if self._signed_in():  # reloaded, or reached with the Back button
                        return self._send(303, headers=[('Location', '/')])
                    return self._refuse(path)
                cookie = '%s=%s; Path=/; HttpOnly; SameSite=Strict' % (COOKIE, app.session)
                # The part after # is not sent to any server. The page removes it at once.
                return self._send(303, headers=[('Location', '/#key=' + app.page_key),
                                                ('Set-Cookie', cookie)])
            if not self._signed_in():
                return self._refuse(path)

            if path in STATIC:
                name, content_type = STATIC[path]
                with open(os.path.join(STATIC_DIR, name), 'rb') as f:
                    return self._send(200, f.read(), content_type)
            if path.startswith(DOWNLOAD):
                file = app.take_download(path[len(DOWNLOAD):])
                if not file:
                    return self._send(404, b'This download has expired. Start it again.', 'text/plain')
                return self._send_file(*file)
            if not self._from_page():
                return self._refuse(path)
            if path == '/api/state':
                return self._json(app.state())
            if path == '/api/certificates':
                return self._json(dict(certificates=certs.list_certificates(app.config_dir)))

            if path == '/api/dev':
                try:
                    return self._json(app.development())
                except (DevCAError, OSError) as e:  # such as a folder on a missing drive
                    return self._error(400, str(e))

            parts = [unquote(p) for p in path.split('/')[1:]]
            if len(parts) == 3 and parts[:2] == ['api', 'jobs']:
                job = app.jobs.get(parts[2])
                if not job:
                    return self._error(404, 'No such job.')
                since = parse_qs(url.query).get('since', ['0'])[0]
                return self._json(job.snapshot(int(since) if re.fullmatch('[0-9]{1,9}', since) else 0))
            return self._error(404, 'Not found.')

        def _send_file(self, data, filename, content_type):
            return self._send(200, data, content_type, headers=[
                ('Content-Disposition', "attachment; filename*=UTF-8''%s" % quote(filename))])

        def _dev_action(self, action, payload):
            if action == 'create':
                names = payload.get('names')
                if not isinstance(names, list):
                    raise JobError('Malformed request.')
                passphrase = payload.get('passphrase')
                return self._json(app.create_development(
                    names, str(passphrase) if passphrase else None, payload.get('hosts') is True), 201)
            if action == 'delete':
                return self._json(app.delete_development(str(payload.get('id'))))
            if action == 'hosts':
                if not isinstance(payload.get('add'), bool):
                    raise JobError('Malformed request.')
                return self._json(app.set_hosts(str(payload.get('id')), payload['add']))
            if action == 'folder':
                return self._json(app.move_development(payload.get('path')))
            if action in ('trust', 'untrust'):
                commands, problems = app.devca.set_trust(action == 'trust', interactive=False)
                return self._json(dict(problems=problems, commands=[
                    ' '.join(shlex.quote(part) for part in command) for command in commands]))
            return self._error(404, 'Not found.')

        def do_POST(self):  # pylint: disable=invalid-name
            raw = self._read_body()
            path = urlsplit(self.path).path
            launcher = (path in ('/api/link', '/api/stop')
                        and _same(self.headers.get(LAUNCHER_HEADER), app.launcher_key))
            if not self._host_ok():
                return self._send(403, b'Forbidden', 'text/plain')
            if not launcher and not self._from_page():
                return self._refuse(path)
            origin = self.headers.get('Origin')
            if origin and origin not in ('http://127.0.0.1:%d' % app.port,
                                         'http://localhost:%d' % app.port):
                return self._send(403, b'Forbidden', 'text/plain')
            if self.headers.get('X-ACME-Email') != '1':
                return self._send(403, b'Forbidden', 'text/plain')
            parts = path.split('/')[1:]
            try:
                payload = self._parse(raw)
                if len(parts) == 3 and parts[:2] == ['api', 'dev']:
                    with app.jobs.tracked():
                        return self._dev_action(parts[2], payload)
                if parts == ['api', 'link'] and launcher:
                    return self._json(dict(url=app.new_link()))
                if parts == ['api', 'download']:
                    # Found now, so that the page can show an error.
                    return self._json(dict(url=app.offer_download(
                        app.find_file(str(payload.get('path'))))))
                if parts == ['api', 'stop']:
                    # The launchers stop only an idle interface, and nothing may start after.
                    idle_only = payload.get('idle_only', False)
                    if not isinstance(idle_only, bool):
                        raise JobError('Malformed request.')
                    if idle_only:
                        try:
                            app.jobs.close_if_idle()
                        except JobError as e:
                            return self._error(409, str(e))
                    self._json(dict(ok=True))
                    app.stopping.set()
                    return None
                if parts == ['api', 'folder']:
                    return self._json(app.change_folder(payload.get('path'), payload.get('copy')))
                if parts == ['api', 'folder', 'browse']:
                    if payload.get('development') is True:
                        return self._json(dict(path=folders.browse(app.devca.dir, folders.DEV_PROMPT)))
                    return self._json(dict(path=folders.browse(app.config_dir)))
                if parts == ['api', 'jobs']:
                    return self._json(app.start_job(payload).summary(), 201)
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
            except NotFound as e:
                return self._error(404, str(e))
            except (JobError, DevCAError, HostsError) as e:
                return self._error(400, str(e))
            return self._error(404, 'Not found.')

    return Handler
