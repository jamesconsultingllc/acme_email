import datetime
import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAKE_CLI = os.path.join(ROOT, 'tests', 'fake_cli')
sys.path.insert(0, ROOT)

# The worker is started with the stand-in module passed in explicitly, so the
# tests can never reach the real cli.py or an ACME server.
WORKER = [sys.executable, '-c',
          'import sys; sys.path[:0] = [%r, %r]; import cli; assert cli.__file__.startswith(%r); '
          'from certbot_castle.gui import worker; worker.main(cli)' % (FAKE_CLI, ROOT, FAKE_CLI)]

from certbot_castle import devca  # noqa: E402
from certbot_castle.devca import DevCA  # noqa: E402
from certbot_castle.gui import certs, folders, instance, jobs  # noqa: E402
from certbot_castle.gui.jobs import JobError, build_job  # noqa: E402
from certbot_castle.gui.server import COOKIE, App  # noqa: E402


def make_lineage(config_dir, name, email, days_left=200, server='https://acme.invalid/directory'):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, email)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=365 - days_left))
            .not_valid_after(now + datetime.timedelta(days=days_left))
            .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(email)]), critical=False)
            .sign(key, hashes.SHA256()))
    live = os.path.join(config_dir, 'live', name)
    os.makedirs(live)
    os.makedirs(os.path.join(config_dir, 'renewal'), exist_ok=True)
    with open(os.path.join(live, 'cert.pem'), 'wb') as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(os.path.join(live, 'privkey.pem'), 'wb') as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    with open(os.path.join(live, '0000_cert.pfx'), 'wb') as f:
        f.write(b'pfx-bytes')
    with open(os.path.join(config_dir, 'renewal', name + '.conf'), 'w') as f:
        f.write('[renewalparams]\nauthenticator = castle-imap\nserver = %s\n' % server)
    return cert


class GuiTest(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.app = App(config_dir=self.dir, work_dir=os.path.join(self.dir, 'work'),
                       logs_dir=os.path.join(self.dir, 'logs'), worker_cmd=WORKER,
                       ca_dir=os.path.join(self.dir, 'devca'),
                       hosts_path=os.path.join(self.dir, 'hosts'))
        self.app.serve_in_thread()
        self.addCleanup(self.app.close)
        self.cookie = '%s=%s' % (COOKIE, self.app.session)

    def call(self, method, path, body=None, headers=None, cookie=True):
        conn = http.client.HTTPConnection('127.0.0.1', self.app.port, timeout=10)
        send = {'X-ACME-Email': '1', 'Content-Type': 'application/json'} if method == 'POST' else {}
        if cookie:
            send.update({'Cookie': self.cookie, instance.KEY_HEADER: self.app.page_key})
        send.update(headers or {})
        conn.request(method, path, json.dumps(body) if body is not None else None, send)
        response = conn.getresponse()
        data = response.read()
        conn.close()
        return response, data

    def download(self, path):
        """Fetch a file as the page does, through a link that works once."""
        response, data = self.call('POST', '/api/download', dict(path=path))
        return self.call('GET', json.loads(data)['url']) if response.status == 200 else (response, data)

    def wait(self, job_id, until):
        for _ in range(200):
            _, data = self.call('GET', '/api/jobs/%s' % job_id)
            snapshot = json.loads(data)
            if until(snapshot):
                return snapshot
            time.sleep(0.05)
        self.fail('timed out: %s' % snapshot)

    def test_access_is_restricted(self):
        self.assertEqual(self.call('GET', '/api/state', cookie=False)[0].status, 403)
        self.assertEqual(self.call('GET', '/signin/wrong', cookie=False)[0].status, 403)
        link = urllib.parse.urlsplit(self.app.new_link()).path
        response, _ = self.call('GET', link, cookie=False)
        self.assertEqual(response.status, 303)
        self.assertIn(self.app.session, response.getheader('Set-Cookie'))
        self.assertEqual(response.getheader('Location'), '/#key=' + self.app.page_key)
        self.assertEqual(self.call('GET', '/api/state')[0].status, 200)
        response, _ = self.call('GET', '/static/icon.png')
        self.assertEqual((response.status, response.getheader('Content-Type')), (200, 'image/png'))
        self.assertEqual(self.call('GET', '/api/state', headers={'Host': 'evil.example'})[0].status, 403)
        self.assertEqual(self.call('POST', '/api/jobs', {}, headers={'X-ACME-Email': '0'})[0].status, 403)
        self.assertEqual(self.call('POST', '/api/jobs', {}, headers={'Origin': 'http://evil.example'})[0].status, 403)

    def test_sign_in_link_works_once(self):
        first, second = (urllib.parse.urlsplit(self.app.new_link()).path for _ in range(2))
        self.assertEqual(self.call('GET', first, cookie=False)[0].status, 303)
        response, data = self.call('GET', first, cookie=False)
        self.assertEqual((response.status, response.getheader('Set-Cookie')), (403, None))
        self.assertNotIn(self.app.page_key.encode(), data)
        # Going back to it in the browser that used it leads to the page, with no secrets.
        response, _ = self.call('GET', first)
        self.assertEqual((response.status, response.getheader('Location'),
                          response.getheader('Set-Cookie')), (303, '/', None))
        self.assertEqual(self.call('GET', second, cookie=False)[0].status, 303)
        # The launchers' key is not a sign-in link, a cookie or a page key.
        key = self.app.launcher_key
        self.assertEqual(self.call('GET', '/signin/' + key, cookie=False)[0].status, 403)
        self.assertEqual(self.call('GET', '/launcher/' + key, cookie=False)[0].status, 403)
        launcher = {instance.LAUNCHER_HEADER: key}
        self.assertEqual(self.call('GET', '/api/state', cookie=False, headers=launcher)[0].status, 403)
        self.assertEqual(self.call('POST', '/api/jobs', {}, cookie=False, headers=launcher)[0].status, 403)
        self.assertEqual(self.call('POST', '/api/link', {}, cookie=False)[0].status, 403)

    def test_cookie_alone_is_not_enough(self):
        # Browsers send the cookie to every port of 127.0.0.1, so another server may have it.
        make_lineage(self.dir, 'me_example.com', 'me@example.com')
        stolen = {'Cookie': self.cookie}
        for path in ('/api/state', '/api/certificates', '/api/certificates/me_example.com/pfx'):
            self.assertEqual(self.call('GET', path, cookie=False, headers=stolen)[0].status, 403)
        for path in ('/api/jobs', '/api/download', '/api/stop', '/api/link'):
            self.assertEqual(self.call('POST', path, {}, cookie=False, headers=stolen)[0].status, 403)
        response, data = self.call('GET', '/', cookie=False, headers=stolen)
        self.assertEqual(response.status, 200)
        self.assertNotIn(self.app.page_key.encode(), data)
        key_only = {instance.KEY_HEADER: self.app.page_key}
        self.assertEqual(self.call('GET', '/api/state', cookie=False, headers=key_only)[0].status, 403)

    def test_download_link_works_once(self):
        make_lineage(self.dir, 'me_example.com', 'me@example.com')
        stolen = {'Cookie': self.cookie}

        def offer(path):
            response, data = self.call('POST', '/api/download', dict(path=path))
            return response.status, json.loads(data)
        status, data = offer('/api/certificates/me_example.com/pfx')
        self.assertEqual(status, 200)
        self.assertEqual(self.call('GET', data['url'], cookie=False)[0].status, 403)
        # The browser cannot add the key to a download.
        response, body = self.call('GET', data['url'], cookie=False, headers=stolen)
        self.assertEqual((response.status, body), (200, b'pfx-bytes'))
        self.assertIn('me_example.com.pfx', response.getheader('Content-Disposition'))
        self.assertEqual(self.call('GET', data['url'], cookie=False, headers=stolen)[0].status, 404)
        for path in ('/api/certificates/nobody/pfx', '/api/dev/root', '/api/state', '/etc/passwd', None):
            self.assertEqual(offer(path)[0], 404, path)
        with mock.patch('certbot_castle.gui.server.DOWNLOAD_SECONDS', -1):
            _, data = offer('/api/certificates/me_example.com/cer')
        self.assertEqual(self.call('GET', data['url'])[0].status, 404)

    def test_lists_certificates_and_serves_pfx(self):
        make_lineage(self.dir, 'me_example.com', 'me@example.com')
        make_lineage(self.dir, 'old_example.com', 'old@example.com', days_left=5,
                     server='https://acme-staging.invalid/directory')
        _, data = self.call('GET', '/api/certificates')
        listed = json.loads(data)['certificates']
        self.assertEqual([c['status'] for c in listed], ['expiring', 'valid'])
        self.assertEqual(listed[1]['emails'], ['me@example.com'])
        self.assertTrue(listed[0]['staging'])
        self.assertEqual(listed[1]['renews_with'], 'IMAP mailbox')
        response, data = self.download('/api/certificates/me_example.com/pfx')
        self.assertEqual((response.status, data), (200, b'pfx-bytes'))
        self.assertEqual(self.download('/api/certificates/..%2F..%2Fetc/pfx')[0].status, 404)
        response, data = self.download('/api/certificates/me_example.com/cer')
        self.assertEqual(response.status, 200)
        self.assertEqual(response.getheader('Content-Type'), 'application/pkix-cert')
        self.assertEqual(x509.load_der_x509_certificate(data).subject.rfc4514_string(),
                         'CN=me@example.com')
        self.assertNotIn(b'PRIVATE KEY', data)
        self.assertEqual(self.download('/api/certificates/nobody/cer')[0].status, 404)

    def test_gui_writes_sign_in_link_for_launchers(self):
        url_file = os.path.join(self.dir, 'url.txt')
        log_file = os.path.join(self.dir, 'logs', 'gui.log')
        command = [sys.executable, os.path.join(ROOT, 'gui.py'), '-c', self.dir, '-w',
                   os.path.join(self.dir, 'work'), '-l', os.path.join(self.dir, 'logs'),
                   '--no-open', '--url-file', url_file, '--log-file', log_file]
        proc = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        for _ in range(200):
            if os.path.exists(url_file):
                break
            time.sleep(0.05)
        with open(url_file, encoding='utf-8') as f:
            url = f.read()
        self.assertRegex(url, r'^http://127\.0\.0\.1:\d+/launcher/[A-Za-z0-9_-]+$')
        parts = urllib.parse.urlsplit(url)
        token = parts.path.rsplit('/', 1)[1]
        with open(log_file, encoding='utf-8') as f:
            log = f.read()
        self.assertIn('running at http://127.0.0.1:%d/' % parts.port, log)
        self.assertNotIn(token, log)

        # A second interface must not take over the link file.
        second = subprocess.run(command, capture_output=True, timeout=60, check=False)
        self.assertEqual(second.returncode, 3)
        with open(url_file, encoding='utf-8') as f:
            self.assertEqual(f.read(), url)
        self.assertEqual(instance.read_running(url_file), url)

        def call(method, path, headers=None):
            conn = http.client.HTTPConnection('127.0.0.1', parts.port, timeout=10)
            conn.request(method, path, '{}' if method == 'POST' else None, headers or {})
            response = conn.getresponse()
            response.read()
            conn.close()
            return response

        # What the launchers open: a new link each time, never the key from the file.
        self.assertEqual(call('GET', parts.path).status, 403)
        links = [subprocess.run(
            [sys.executable, '-m', 'certbot_castle.gui.instance', 'check', url_file],
            cwd=ROOT, capture_output=True, text=True, timeout=60, check=True).stdout.strip()
                 for _ in range(2)]
        self.assertNotEqual(links[0], links[1])
        for link in links:
            self.assertRegex(link, r'^http://127\.0\.0\.1:%d/signin/[A-Za-z0-9_-]+$' % parts.port)
            self.assertNotIn(token, link)
            self.assertEqual(call('GET', urllib.parse.urlsplit(link).path).status, 303)
        self.assertEqual(call('POST', '/api/stop', {'X-ACME-Email': '1'}).status, 403)
        launcher_stop = subprocess.run(
            [sys.executable, '-m', 'certbot_castle.gui.instance', 'stop', url_file],
            cwd=ROOT, capture_output=True, timeout=60, check=False)
        self.assertEqual(launcher_stop.returncode, instance.STOPPED)
        self.assertEqual(proc.wait(timeout=15), 0)
        self.assertFalse(os.path.exists(url_file))
        self.assertIsNone(instance.read_running(url_file))

    def test_launchers_recognise_only_this_interface(self):
        nonce = '0123456789abcdef0123456789abcdef'
        response, data = self.call('GET', '/api/hello/' + nonce, cookie=False)
        self.assertEqual(response.status, 200)
        self.assertEqual(json.loads(data)['proof'], instance.proof(self.app.launcher_key, nonce))
        self.assertNotIn(self.app.launcher_key.encode(), data)
        self.assertEqual(self.call('GET', '/api/hello/../state', cookie=False)[0].status, 400)
        self.assertEqual(self.call('GET', '/api/hello/' + nonce, cookie=False,
                                   headers={'Host': 'evil.example'})[0].status, 403)
        url_file = os.path.join(self.dir, 'url.txt')
        with open(url_file, 'w', encoding='utf-8') as f:
            f.write(self.app.launcher_url)
        self.assertEqual(instance.read_running(url_file), self.app.launcher_url)
        # Any other server on that port, here one that does not know the secret, is ignored.
        with open(url_file, 'w', encoding='utf-8') as f:
            f.write('%slauncher/%s' % (self.app.url, 'x' * 43))
        self.assertIsNone(instance.read_running(url_file))
        self.assertIsNone(instance.sign_in_link(url_file))
        self.assertEqual(instance.stop(url_file), instance.STOPPED)
        self.assertFalse(self.app.stopping.is_set())
        # Something that holds the lock but cannot be verified is never reported as stopped.
        held = instance.lock(url_file)
        self.assertIsNotNone(held)
        self.assertEqual(instance.stop(url_file, timeout=0), instance.NOT_STOPPED)
        held.close()
        self.assertEqual(instance.stop(url_file), instance.STOPPED)

    def test_folder_picker_reports_failure_and_allows_retry(self):
        command = ['powershell.exe']
        with mock.patch.object(folders, 'browse_command', return_value=command), \
                mock.patch.object(subprocess, 'run', side_effect=[
                    subprocess.CompletedProcess(command, 1, '', 'private diagnostic'),
                    subprocess.CompletedProcess(command, 0, '', ''),
                    subprocess.CompletedProcess(command, 0, '\ufeff' + self.dir + '\r\n', '')]):
            response, data = self.call('POST', '/api/folder/browse', {})
            self.assertEqual(response.status, 400)
            self.assertIn('Type the path', json.loads(data)['error'])
            self.assertNotIn(b'private diagnostic', data)
            for expected in (None, self.dir):
                response, data = self.call('POST', '/api/folder/browse', {})
                self.assertEqual(response.status, 200)
                self.assertEqual(json.loads(data), {'path': expected})

    def test_folder_picker_distinguishes_cancellation_from_errors(self):
        for program, code, stderr in (('osascript', 1, 'User canceled. (-128)'),
                                      ('zenity', 1, ''), ('kdialog', 1, '')):
            with self.subTest(program=program), \
                    mock.patch.object(folders, 'browse_command', return_value=[program]), \
                    mock.patch.object(subprocess, 'run') as run:
                run.return_value = subprocess.CompletedProcess([program], code, '', stderr)
                self.assertIsNone(folders.browse(self.dir))
                run.return_value = subprocess.CompletedProcess([program], 2, '', 'failed')
                with self.assertRaises(JobError):
                    folders.browse(self.dir)

    def test_change_folder_copies_certificates(self):
        make_lineage(self.dir, 'me_example.com', 'me@example.com')
        conf = os.path.join(self.dir, 'renewal', 'me_example.com.conf')
        with open(conf, encoding='utf-8') as f:
            params = f.read()
        with open(conf, 'w', encoding='utf-8') as f:
            f.write('cert = %s\narchive_dir = %s\n%sconfig_dir = %s\nwork_dir = %s\n' % (
                os.path.join(self.dir, 'live', 'me_example.com', 'cert.pem'),
                os.path.join(self.dir, 'archive', 'me_example.com'), params, self.dir,
                os.path.join(self.dir, 'work')))
        try:
            os.symlink('cert.pem', os.path.join(self.dir, 'live', 'me_example.com', 'link.pem'))
            # An absolute link must end up pointing into the copy, not at the old folder.
            os.symlink(os.path.join(self.dir, 'live', 'me_example.com', 'privkey.pem'),
                       os.path.join(self.dir, 'live', 'me_example.com', 'absolute.pem'))
            linked = True
        except OSError:
            linked = False  # Windows without administrator rights or developer mode
        elsewhere = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, elsewhere, True)
        new = os.path.realpath(os.path.join(elsewhere, 'certs'))
        self.app.folder_setting = os.path.join(elsewhere, 'storage-dir')

        response, data = self.call('POST', '/api/folder', dict(path=new, copy=True))
        self.assertEqual(response.status, 200, data)
        self.assertEqual(json.loads(data), dict(config_dir=new, copied=True))
        self.assertEqual(json.loads(self.call('GET', '/api/state')[1])['config_dir'], new)
        self.assertEqual(self.app.jobs.dirs['work_dir'], os.path.join(new, 'work'))
        listed = json.loads(self.call('GET', '/api/certificates')[1])['certificates']
        self.assertEqual(listed[0]['emails'], ['me@example.com'])
        self.assertEqual(self.download('/api/certificates/me_example.com/pfx')[1], b'pfx-bytes')
        with open(os.path.join(new, 'renewal', 'me_example.com.conf'), encoding='utf-8') as f:
            rewritten = f.read()
        self.assertNotIn(self.dir, rewritten)
        self.assertIn('config_dir = %s' % new, rewritten)
        self.assertIn('work_dir = %s' % os.path.join(new, 'work'), rewritten)
        self.assertIn('cert = %s' % os.path.join(new, 'live', 'me_example.com', 'cert.pem'), rewritten)
        if linked:
            live = os.path.join(new, 'live', 'me_example.com')
            self.assertEqual(os.readlink(os.path.join(live, 'link.pem')), 'cert.pem')
            self.assertEqual(os.readlink(os.path.join(live, 'absolute.pem')), 'privkey.pem')
        self.assertEqual([n for n in os.listdir(new) if n.startswith('.acme-email-copy')], [])
        with open(self.app.folder_setting, encoding='utf-8') as f:
            self.assertEqual(f.read(), new + '\n')
        self.assertTrue(os.path.isfile(os.path.join(self.dir, 'live', 'me_example.com', 'cert.pem')))

        # Back to the original folder, which already holds the certificates: no copy.
        response, data = self.call('POST', '/api/folder', dict(path=self.dir, copy=True))
        self.assertEqual(response.status, 400)
        self.assertIn('already holds certificates', json.loads(data)['error'])
        response, data = self.call('POST', '/api/folder', dict(path=self.dir, copy=False))
        self.assertEqual(response.status, 200, data)

    def test_copy_through_a_link_rewrites_real_paths(self):
        real, alias, new = (os.path.join(self.dir, name) for name in ('real', 'alias', 'new'))
        os.makedirs(real)
        try:
            os.symlink(real, alias, target_is_directory=True)
        except OSError:
            if os.name != 'nt':
                raise
            import _winapi  # a junction needs no special rights
            _winapi.CreateJunction(real, alias)
        make_lineage(real, 'me_example.com', 'me@example.com')
        # certbot wrote the real path; the interface was then opened through the link.
        with open(os.path.join(real, 'renewal', 'me_example.com.conf'), 'a', encoding='utf-8') as f:
            f.write('archive_dir = %s\n' % os.path.join(os.path.realpath(real), 'archive', 'me_example.com'))

        def dirs(base):
            return dict(config_dir=base, work_dir=os.path.join(base, 'work'),
                        logs_dir=os.path.join(base, 'logs'))
        with folders.prepared(dirs(alias), dirs(new), True):
            pass
        shutil.rmtree(real)
        with open(os.path.join(new, 'renewal', 'me_example.com.conf'), encoding='utf-8') as f:
            self.assertIn('archive_dir = %s' % os.path.join(new, 'archive', 'me_example.com'), f.read())

    def test_change_folder_is_undone_when_it_fails(self):
        make_lineage(self.dir, 'me_example.com', 'me@example.com')
        elsewhere = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, elsewhere, True)
        self.app.folder_setting = os.path.join(elsewhere, 'storage-dir')
        with open(self.app.folder_setting, 'w', encoding='utf-8') as f:
            f.write(self.dir + '\n')
        new = os.path.join(elsewhere, 'certs')

        def broken_log(old, new_dirs):
            raise OSError('the log cannot be moved')
        self.app.on_folder_change = broken_log
        response, data = self.call('POST', '/api/folder', dict(path=new, copy=True))
        self.assertEqual(response.status, 400)
        self.assertIn('the log cannot be moved', json.loads(data)['error'])
        self.assertEqual(self.app.config_dir, self.dir)
        self.assertEqual(self.app.jobs.dirs['config_dir'], self.dir)
        self.assertFalse(os.path.exists(new))
        with open(self.app.folder_setting, encoding='utf-8') as f:
            self.assertEqual(f.read(), self.dir + '\n')

        # Links that lead out of the certificates are refused before anything is copied.
        outside = os.path.join(elsewhere, 'outside.pem')
        with open(outside, 'w', encoding='utf-8') as f:
            f.write('x')
        try:
            os.symlink(outside, os.path.join(self.dir, 'live', 'me_example.com', 'outside.pem'))
        except OSError:
            return  # Windows without administrator rights or developer mode
        self.app.on_folder_change = None
        response, data = self.call('POST', '/api/folder', dict(path=new, copy=True))
        self.assertEqual(response.status, 400)
        self.assertIn('outside your certificates', json.loads(data)['error'])
        self.assertFalse(os.path.exists(new))

    def test_move_development_folder(self):
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, True)
        home = os.path.join(base, 'acme-email-devca')
        self.assertFalse(json.loads(self.call('GET', '/api/dev')[1])['ca']['can_move'])  # --ca-dir
        self.assertEqual(self.call('POST', '/api/dev/folder', dict(path=self.dir + '/x'))[0].status, 400)
        with mock.patch('certbot_castle.devca.default_dir', return_value=home):
            self.app.devca = DevCA()
            cert = json.loads(self.call('POST', '/api/dev/create', dict(names=['localhost']))[1])
            before = json.loads(self.call('GET', '/api/dev')[1])
            for path in ('', 'relative', None, home):
                self.assertEqual(self.call('POST', '/api/dev/folder', dict(path=path))[0].status, 400)
            # The certificate folder itself holds other files, so the CA gets a folder inside it.
            response, data = self.call('POST', '/api/dev/folder', dict(path=self.app.config_dir))
            self.assertEqual(response.status, 200, data)
            new = os.path.join(os.path.realpath(self.app.config_dir), 'acme-email-devca')
            self.assertEqual(json.loads(data), dict(dir=new, problems=[]))
            after = json.loads(self.call('GET', '/api/dev')[1])
            self.assertEqual(after['ca']['dir'], new)
            self.assertEqual(after['ca']['root_fingerprint'], before['ca']['root_fingerprint'])
            self.assertEqual(after['certificates'][0]['fingerprint'], cert['fingerprint'])
            self.assertEqual(self.download('/api/dev/localhost/pfx')[0].status, 200)
            # Another running copy moves it: downloads still work without a reload.
            DevCA().move(os.path.join(base, 'moved'))
            self.assertEqual(self.download('/api/dev/root')[0].status, 200)
            DevCA().move(os.path.join(base, 'again'))
            self.assertEqual(self.download('/api/dev/localhost/pfx')[0].status, 200)
            # So are the checks of either folder, here before anything refreshed the location.
            DevCA().move(os.path.join(base, 'third'))
            response, data = self.call('POST', '/api/folder', dict(path=base + '/third/x', copy=False))
            self.assertEqual(response.status, 400)
            self.assertIn('development certificates', json.loads(data)['error'])
            DevCA().move(os.path.join(base, 'again'))
            response, data = self.call('POST', '/api/dev/folder', dict(path=base + '/again/certs/x'))
            self.assertEqual(response.status, 400)
            self.assertIn('neither inside', json.loads(data)['error'])
            # A link must not lead the key into a protected folder.
            chosen, program = os.path.join(base, 'chosen'), os.path.join(base, 'program')
            os.makedirs(chosen)
            os.makedirs(os.path.join(program, 'empty'))
            with open(os.path.join(chosen, 'file'), 'w'):
                pass
            self.app.protected.append((program, 'Protected.'))
            if os.name != 'nt':
                os.symlink(os.path.join(program, 'empty'), os.path.join(chosen, 'acme-email-devca'))
                response, data = self.call('POST', '/api/dev/folder', dict(path=chosen))
                self.assertEqual((response.status, json.loads(data)['error']), (400, 'Protected.'))
                self.assertEqual(os.listdir(os.path.join(program, 'empty')), [])
            os.makedirs(os.path.join(base, 'unreadable'))
            with mock.patch('os.listdir', side_effect=PermissionError('no access')):
                response, data = self.call('POST', '/api/dev/folder', dict(path=base + '/unreadable'))
            self.assertEqual(response.status, 400)
            self.assertIn('no access', json.loads(data)['error'])
            shutil.rmtree(os.path.join(base, 'again'))  # such as a drive that is not connected
            response, data = self.call('GET', '/api/dev')
            self.assertEqual(response.status, 400)
            self.assertIn('cannot be found', json.loads(data)['error'])

    def test_change_folder_validation(self):
        a_file = os.path.join(self.dir, 'file.txt')
        with open(a_file, 'w', encoding='utf-8') as f:
            f.write('x')
        for path, copy, error in (
                ('', True, 'Enter the folder'),
                ('relative', True, 'full path'),
                (self.dir, True, 'already the certificate folder'),
                (os.path.join(self.dir, 'sub'), True, 'neither inside'),
                (os.path.dirname(self.dir), True, 'neither inside'),
                (a_file, True, 'is a file'),
                (os.path.join(ROOT, 'certs'), True, 'program folder'),
                (os.path.abspath(os.sep), True, 'whole drive'),
                (os.path.join(tempfile.gettempdir(), 'x'), 'yes', 'Malformed')):
            response, data = self.call('POST', '/api/folder', dict(path=path, copy=copy))
            self.assertEqual(response.status, 400, path)
            self.assertIn(error, json.loads(data)['error'], path)
        self.assertEqual(json.loads(self.call('GET', '/api/state')[1])['config_dir'], self.dir)

        elsewhere = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, elsewhere, True)
        body = dict(command='cert', emails=['me@example.com'], agree_tos=True, passphrase='x')
        job_id = json.loads(self.call('POST', '/api/jobs', body)[1])['id']
        self.wait(job_id, lambda s: s['pending_prompt'])
        response, data = self.call('POST', '/api/folder', dict(path=elsewhere, copy=False))
        self.assertEqual(response.status, 400)
        self.assertIn('still running', json.loads(data)['error'])
        # The launchers' stop is refused while a job runs, and the job keeps running.
        response, data = self.call('POST', '/api/stop', dict(idle_only=True))
        self.assertEqual(response.status, 409)
        self.assertFalse(self.app.stopping.is_set())
        self.call('POST', '/api/jobs/%s/cancel' % job_id, {})
        self.wait(job_id, lambda s: s['status'] != 'running')
        self.assertEqual(self.call('POST', '/api/folder', dict(path=elsewhere, copy=False))[0].status, 200)

        # Once stopping, nothing new starts.
        self.assertEqual(self.call('POST', '/api/stop', dict(idle_only=True))[0].status, 200)
        self.assertTrue(self.app.stopping.wait(5))  # set just after the reply is sent
        response, data = self.call('POST', '/api/jobs', body)
        self.assertEqual(response.status, 400)
        self.assertIn('stopping', json.loads(data)['error'])
        response, data = self.call('POST', '/api/folder', dict(path=self.dir, copy=False))
        self.assertIn('stopping', json.loads(data)['error'])

    def test_request_validation(self):
        ok = dict(command='cert', emails=['me@example.com'], agree_tos=True, passphrase='x')
        build_job(ok, self.dir)
        for change in (dict(emails=[]), dict(emails=['*@example.com']), dict(agree_tos=False),
                       dict(passphrase=''), dict(method='imap'), dict(method='nope'),
                       dict(usage=['keyAgreement']), dict(usage=[{}]), dict(usage=[[]]),
                       dict(usage='x'), dict(emails='me@example.com'), dict(emails=[1])):
            with self.assertRaises(JobError):
                build_job(dict(ok, **change), self.dir)
        _, args, _, _ = build_job(dict(ok, passphrase='', no_passphrase=True, method='imap',
                                       login='u', password=' p ', host='h', smtp_host='s',
                                       port='993'), self.dir)
        self.assertTrue(args['imap'] and args['no_passphrase'])
        self.assertEqual((args['password'], args['port']), (' p ', '993'))
        # The password is sent unencrypted only when that was chosen.
        self.assertEqual(args['smtp_method'], 'STARTTLS')
        imap = dict(ok, method='imap', login='u', password='p', host='h', smtp_host='s')
        self.assertEqual(build_job(dict(imap, smtp_method='plain'), self.dir)[1]['smtp_method'], 'plain')
        for change in (dict(smtp_method='none'), dict(port='\u00b2'), dict(smtp_port='\u0665'),
                       dict(port='0'), dict(port='65536'), dict(port='9' * 5000)):
            with self.assertRaises(JobError):
                build_job(dict(imap, **change), self.dir)
        response, data = self.call('POST', '/api/jobs', dict(command='cert', emails=['bad']))
        self.assertEqual(response.status, 400)
        self.assertIn('not a valid email', json.loads(data)['error'])

    def test_job_prompts_are_bridged(self):
        body = dict(command='cert', emails=['me@example.com'], agree_tos=True, passphrase='x')
        response, data = self.call('POST', '/api/jobs', body)
        self.assertEqual(response.status, 201)
        job_id = json.loads(data)['id']
        self.assertEqual(self.call('POST', '/api/jobs', body)[0].status, 400)  # one at a time

        snap = self.wait(job_id, lambda s: s['pending_prompt'])
        prompt = snap['events'][-1]
        self.assertEqual((prompt['kind'], prompt['text']), ('text', 'Subject: '))
        self.call('POST', '/api/jobs/%s/answer' % job_id, dict(id=prompt['id'], value='ACME: abc'))
        snap = self.wait(job_id, lambda s: s['pending_prompt'])
        prompt = snap['events'][-1]
        self.assertEqual(prompt['kind'], 'secret')
        self.assertEqual(self.call('POST', '/api/jobs/%s/answer' % job_id, dict(id=99, value=''))[0].status, 400)
        self.call('POST', '/api/jobs/%s/answer' % job_id, dict(id=prompt['id'], value='pw'))

        snap = self.wait(job_id, lambda s: s['status'] != 'running')
        self.assertEqual(snap['status'], 'succeeded')
        output = '\n'.join(e['text'] for e in snap['events'] if e['type'] == 'output')
        self.assertIn('-----BEGIN ACME RESPONSE-----\nACME: abc|pw\n-----END ACME RESPONSE-----', output)
        self.assertEqual([e['text'] for e in snap['events'] if e['type'] == 'notify'],
                         ['Challenge sent to me@example.com'])
        self.assertFalse(any('"x"' in json.dumps(e) for e in snap['events']))

    def test_cancelled_job_leaves_no_private_files(self):
        make_lineage(self.dir, 'me_example.com', 'me@example.com')
        cert = certs.find_certificate(self.dir, 'me_example.com')
        body = dict(command='revoke', cert_path=cert['cert_path'], reason='keycompromise')
        for stop in (False, True):
            job_id = json.loads(self.call('POST', '/api/jobs', body)[1])['id']
            snap = self.wait(job_id, lambda s: s['pending_prompt'])
            folder = snap['events'][-1]['text']
            self.assertTrue(os.path.isfile(os.path.join(folder, 'key.pem')))
            if stop:
                self.app.jobs.shutdown()
            else:
                self.call('POST', '/api/jobs/%s/cancel' % job_id, {})
                self.wait(job_id, lambda s: s['status'] != 'running')
            self.assertFalse(os.path.exists(folder))

    def test_stop_waits_for_development_changes(self):
        entered, leave = threading.Event(), threading.Event()

        def issue(*_, **__):
            entered.set()
            leave.wait(10)
            return dict(id='x', names=['x.test'])
        with mock.patch.object(self.app.devca, 'issue', issue):
            create = threading.Thread(target=self.call, args=(
                'POST', '/api/dev/create', dict(names=['x.test'])))
            create.start()
            self.assertTrue(entered.wait(10))
            self.assertEqual(self.call('POST', '/api/stop', dict(idle_only=True))[0].status, 409)
            stop = threading.Thread(target=self.app.jobs.shutdown)
            with mock.patch.object(self.app.jobs.actions_done, 'wait_for',
                                   wraps=self.app.jobs.actions_done.wait_for) as wait_for:
                stop.start()
                stop.join(0.3)
            self.assertTrue(stop.is_alive())
            self.assertEqual((len(wait_for.call_args[0]), wait_for.call_args[1]), (1, {}))  # no time limit
            response, data = self.call('POST', '/api/dev/create', dict(names=['y.test']))
            self.assertEqual(response.status, 400)
            self.assertIn('stopping', json.loads(data)['error'])
            leave.set()
            stop.join(10)
            create.join(10)
            self.assertFalse(stop.is_alive())

    def test_dangling_pfx_link_is_ignored(self):
        make_lineage(self.dir, 'me_example.com', 'me@example.com')
        live = os.path.join(self.dir, 'live', 'me_example.com')
        try:
            os.symlink(os.path.join(live, 'missing'), os.path.join(live, 'zzzz_cert.pfx'))
        except OSError:
            self.skipTest('links need special rights here')
        self.assertTrue(certs.latest_pfx(self.dir, 'me_example.com').endswith('0000_cert.pfx'))
        os.remove(os.path.join(live, '0000_cert.pfx'))
        self.assertFalse(certs.list_certificates(self.dir)[0]['has_pfx'])

    def test_copy_waits_for_other_programs(self):
        make_lineage(self.dir, 'me_example.com', 'me@example.com')
        elsewhere = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, elsewhere, True)
        new = os.path.join(os.path.realpath(elsewhere), 'certs')
        code = ('import sys; from certbot._internal import lock; held = lock.lock_dir(sys.argv[1]); '
                'print("ready", flush=True); sys.stdin.read()')
        other = subprocess.Popen([sys.executable, '-W', 'ignore', '-c', code, self.dir],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            other.stdout.readline()
            response, data = self.call('POST', '/api/folder', dict(path=new, copy=True))
            self.assertEqual(response.status, 400)
            self.assertIn('Another program', json.loads(data)['error'])
            self.assertFalse(os.path.exists(new))
        finally:
            other.communicate()
        self.assertEqual(self.call('POST', '/api/folder', dict(path=new, copy=True))[0].status, 200)

    def test_new_folder_is_locked_until_the_switch_is_done(self):
        make_lineage(self.dir, 'me_example.com', 'me@example.com')
        elsewhere = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, elsewhere, True)
        new = os.path.join(os.path.realpath(elsewhere), 'certs')
        code = ('import sys; from certbot import errors; from certbot._internal import lock\n'
                'try: lock.lock_dir(sys.argv[1]).release()\nexcept errors.LockError: sys.exit(7)')
        locked = []

        def switch(old, new_dirs):
            for folder in (self.dir, new):
                locked.append(subprocess.run([sys.executable, '-W', 'ignore', '-c', code, folder],
                                             check=False).returncode)
            with open(os.path.join(new, 'theirs.txt'), 'w', encoding='utf-8') as f:
                f.write('x')
            raise OSError('no')
        self.app.on_folder_change = switch
        self.assertEqual(self.call('POST', '/api/folder', dict(path=new, copy=True))[0].status, 400)
        self.assertEqual(locked, [7, 7])
        self.assertEqual(os.listdir(new), ['theirs.txt'])  # only the copy is removed
        self.app.on_folder_change = None
        self.assertEqual(self.call('POST', '/api/folder', dict(path=new, copy=True))[0].status, 200)
        self.assertNotIn('.certbot.lock', os.listdir(new))

    def test_copy_refuses_junctions(self):
        make_lineage(self.dir, 'me_example.com', 'me@example.com')
        junction = os.path.join(self.dir, 'archive', 'me_example.com', 'elsewhere')
        os.makedirs(junction)
        real = os.lstat

        def lstat(path, **kwargs):
            if path == junction:
                return mock.Mock(st_reparse_tag=0xA0000003, st_mode=real(path).st_mode)
            return real(path, **kwargs)
        with mock.patch.object(folders.os, 'lstat', lstat):
            with self.assertRaisesRegex(JobError, 'junction'):
                folders._refuse_junctions(self.dir, ['live', 'archive'])
        folders._refuse_junctions(self.dir, ['live', 'archive'])

    def test_window_failure_falls_back_to_the_browser(self):
        import gui
        webview = mock.Mock(settings={})
        webview.start.side_effect = RuntimeError('You must have either QT or GTK')
        with mock.patch.dict(sys.modules, webview=webview), mock.patch('builtins.print') as output:
            self.assertFalse(gui.open_window(self.app))
        self.assertIn('QT or GTK', output.call_args[0][0])

    def test_long_jobs_keep_what_the_user_needs(self):
        response = [dict(type='output', text=text) for text in (
            '-----BEGIN ACME RESPONSE-----', 'abc', '-----END ACME RESPONSE-----')]
        for noise in ('log', 'output', 'notify'):
            with self.subTest(noise=noise), mock.patch.object(jobs, 'MAX_EVENTS', 100):
                job = jobs.Job('cert', 'x')
                for number in range(100):  # the history is already full
                    job.add(dict(type=noise, text='old %d' % number))
                job.add(dict(type='prompt', id=1))
                job.add(dict(type='answered', id=1))
                for event in response:
                    job.add(event)
                    job.add(dict(type='log', text='between'))
                job.pending_prompt = 2
                job.add(dict(type='prompt', id=2))
                for number in range(500):
                    job.add(dict(type=noise, text=str(number)))
                    self.assertLessEqual(len(job.events), 100)
                seen = job.snapshot()
                kept = [e for e in seen['events'] if e in response]
                self.assertEqual(kept, response)
                self.assertIn(dict(type='prompt', id=2), seen['events'])
                self.assertEqual(seen['events'][-1]['text'], '499')
                job.add(dict(type='output', text='last'))
                self.assertEqual(job.snapshot(seen['next'])['events'], [dict(type='output', text='last')])
        # Even responses and answered questions cannot grow without limit.
        with mock.patch.object(jobs, 'MAX_EVENTS', 100):
            job = jobs.Job('cert', 'x')
            for number in range(300):
                job.pending_prompt = number
                for event in [dict(type='prompt', id=number)] + response:
                    job.add(event)
                    self.assertLessEqual(len(job.events), 100)
        self.assertEqual(job.snapshot()['events'][-4:], [dict(type='prompt', id=299)] + response)

    def test_development_certificates(self):
        self.assertFalse(json.loads(self.call('GET', '/api/dev')[1])['ca']['exists'])
        self.assertEqual(self.download('/api/dev/root')[0].status, 404)
        response, data = self.call('POST', '/api/dev/create', dict(names=['localhost', '127.0.0.1']))
        self.assertEqual(response.status, 201)
        cert_id = json.loads(data)['id']
        state = json.loads(self.call('GET', '/api/dev')[1])
        self.assertEqual(state['certificates'][0]['names'], ['localhost', '127.0.0.1'])
        self.assertEqual(self.download('/api/dev/%s/pfx' % cert_id)[0].status, 200)
        root = self.download('/api/dev/root')[1]
        self.assertIn(b'BEGIN CERTIFICATE', root)
        self.assertNotIn(b'PRIVATE KEY', root)
        self.assertEqual(self.download('/api/dev/..%2F..%2Fx/pfx')[0].status, 404)
        self.assertEqual(self.call('POST', '/api/dev/delete', dict(id='../..'))[0].status, 400)
        self.assertEqual(self.call('POST', '/api/dev/create', dict(names=['https://x']))[0].status, 400)
        self.assertEqual(self.call('POST', '/api/dev/create', dict(names=['x.test']), cookie=False)[0].status, 403)
        self.assertEqual(self.call('POST', '/api/dev/delete', dict(id=cert_id))[0].status, 200)
        self.assertEqual(json.loads(self.call('GET', '/api/dev')[1])['certificates'], [])

    def test_development_names_in_hosts_file(self):
        original = b'# mine\r\n10.0.0.5 intranet.test\r\n'
        with open(self.app.hosts.path, 'wb') as f:
            f.write(original)

        def read():
            with open(self.app.hosts.path, 'rb') as f:
                return f.read()

        def post(action, status, **body):
            response, data = self.call('POST', '/api/dev/' + action, body)
            self.assertEqual(response.status, status, data)
            return json.loads(data)

        def listed():
            state = json.loads(self.call('GET', '/api/dev')[1])
            self.assertTrue(state['hosts']['writable'])
            return {c['id']: c['hosts'] for c in state['certificates']}
        # Refused before a certificate is created.
        self.assertIn('10.0.0.5', post('create', 400, names=['intranet.test'], hosts=True)['error'])
        self.assertEqual(listed(), {})
        plain = post('create', 201, names=['a.test', 'localhost', '*.b.test', '127.0.0.1'])
        self.assertEqual(read(), original)
        self.assertEqual(listed(), {'a.test': False})
        post('hosts', 200, id=plain['id'], add=True)
        self.assertIn(b'127.0.0.1 a.test\r\n::1 a.test\r\n', read())
        self.assertNotIn(b'b.test', read())
        both = post('create', 201, names=['c.test', 'a.test'], hosts=True)
        self.assertEqual(both['problems'], [])
        self.assertEqual(listed(), {'a.test': True, 'c.test': True})
        # A name stays while another certificate uses it.
        post('delete', 200, id=both['id'])
        self.assertEqual(self.app.hosts.names(), ['a.test'])
        post('hosts', 200, id=plain['id'], add=False)
        self.assertEqual(read(), original)
        post('hosts', 400, id='../x', add=True)
        post('hosts', 400, id=plain['id'], add='yes')
        # Lines the user wrote are shown as theirs, not offered for removal.
        with open(self.app.hosts.path, 'ab') as f:
            f.write(b'127.0.0.1 a.test\r\n')
        entry = json.loads(self.call('GET', '/api/dev')[1])['certificates'][0]
        self.assertEqual((entry['hosts'], entry['hosts_managed']), (True, False))
        # The hosts file and the certificates change together, also for other programs.
        other, held = DevCA(self.app.devca.dir), []

        def remove(names):
            with mock.patch.object(devca, 'LOCK_TIMEOUT', 0.1), self.assertRaises(devca.DevCAError):
                other.issue(['late.test'])
            held.append(names)
        with mock.patch.object(self.app.hosts, 'remove', remove):
            post('delete', 200, id=post('create', 201, names=['late.test'])['id'])
        self.assertEqual(held, [['late.test']])
        # The certificate is kept, and the problem shown, when only the hosts file fails.
        with mock.patch.object(self.app.hosts, '_overwrite', side_effect=PermissionError('denied')):
            made = post('create', 201, names=['d.test'], hosts=True)
        self.assertIn('Antivirus', made['problems'][0])
        self.assertEqual(listed()['d.test'], False)

    def test_damaged_certificates_leave_no_hosts_entries(self):
        def post(action, **body):
            response, data = self.call('POST', '/api/dev/' + action, body)
            self.assertIn(response.status, (200, 201), data)
            self.assertEqual(json.loads(data).get('problems'), [])
            return json.loads(data)

        def damage(cert):
            with open(os.path.join(cert['dir'], 'cert.pem'), 'wb') as f:
                f.write(b'x')
        with open(self.app.hosts.path, 'wb'):
            pass
        post('create', names=['keep.test'], hosts=True)
        first = post('create', names=['a.test', 'b.test', 'keep.test'], hosts=True)
        damage(first)
        post('delete', id=first['id'])
        self.assertEqual(self.app.hosts.names(), ['keep.test'])
        # As made by an earlier version, which did not save the names.
        old = post('create', names=['c.test', 'd.test'])
        with open(os.path.join(old['dir'], 'info.json'), 'w', encoding='utf-8') as f:
            f.write('{"pfx_passphrase": true}')
        post('hosts', id=old['id'], add=True)
        self.assertTrue(self.app.devca.get(old['id'])['pfx_passphrase'])
        damage(old)
        # A new certificate takes the place of the damaged one.
        self.assertEqual(post('create', names=['c.test'], hosts=True)['id'], old['id'])
        self.assertEqual(self.app.hosts.names(), ['keep.test', 'c.test'])

    def test_failure_and_cancel(self):
        body = dict(command='cert', emails=['me@example.com'], agree_tos=True, dry_run=True)
        job_id = json.loads(self.call('POST', '/api/jobs', body)[1])['id']
        for value in ('ACME: abc', 'pw'):
            snap = self.wait(job_id, lambda s: s['pending_prompt'])
            self.call('POST', '/api/jobs/%s/answer' % job_id, dict(id=snap['pending_prompt'], value=value))
        snap = self.wait(job_id, lambda s: s['status'] != 'running')
        self.assertEqual((snap['status'], snap['error']), ('failed', 'Simulated failure'))

        job_id = json.loads(self.call('POST', '/api/jobs', body)[1])['id']
        self.wait(job_id, lambda s: s['pending_prompt'])
        self.call('POST', '/api/jobs/%s/cancel' % job_id, {})
        self.assertEqual(self.wait(job_id, lambda s: s['status'] != 'running')['status'], 'cancelled')

    def test_revoke_marks_certificate(self):
        make_lineage(self.dir, 'me_example.com', 'me@example.com')
        shown = certs.find_certificate(self.dir, 'me_example.com')['fingerprint']
        for command in ('revoke', 'renew'):  # a page that showed another certificate
            for other in (None, '00' * 32):
                response, data = self.call('POST', '/api/jobs', dict(
                    command=command, cert_name='me_example.com', fingerprint=other))
                self.assertEqual(response.status, 400)
                self.assertIn('has changed', json.loads(data)['error'])
        body = dict(command='revoke', cert_name='me_example.com', reason='superseded', fingerprint=shown)
        job_id = json.loads(self.call('POST', '/api/jobs', body)[1])['id']
        snap = self.wait(job_id, lambda s: s['status'] != 'running')
        self.assertEqual(snap['status'], 'succeeded')
        self.assertTrue(any(os.path.join('me_example.com', 'cert.pem') in e['text']
                            for e in snap['events'] if e['type'] == 'notify'))
        self.assertEqual(certs.list_certificates(self.dir)[0]['status'], 'revoked')
        self.assertEqual(self.call('POST', '/api/jobs', dict(command='revoke', cert_name='nope'))[0].status, 400)
        response, data = self.call('POST', '/api/jobs', dict(command='renew', cert_name='me_example.com', force=True))
        self.assertEqual(response.status, 400)
        self.assertIn('revoked', json.loads(data)['error'])


if __name__ == '__main__':
    unittest.main()
