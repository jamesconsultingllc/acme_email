import os
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from certbot_castle import devca  # noqa: E402
from certbot_castle.devca import DevCA, DevCAError, parse_names  # noqa: E402


def handshake(cert, root_path, server_name):
    """TLS handshake in memory; raises ssl.SSLError if the client objects."""
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert['cert_path'], cert['key_path'])
    client_ctx = ssl.create_default_context(cafile=root_path)
    a, b = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = client_ctx.wrap_bio(a, b, server_hostname=server_name)
    server = server_ctx.wrap_bio(b, a, server_side=True)
    done = set()
    for _ in range(10):
        for side in (client, server):
            try:
                side.do_handshake()
                done.add(side)
            except ssl.SSLWantReadError:
                pass
        if len(done) == 2:
            return
    raise AssertionError('handshake did not finish')


class DevCATest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.ca = DevCA(os.path.join(self.dir, 'ca'))

    def test_names(self):
        self.assertEqual(parse_names(['LocalHost', '127.0.0.1', '[::1]', '*.App.test.', 'localhost', 'bücher.test']),
                         ['localhost', '127.0.0.1', '::1', '*.app.test', 'xn--bcher-kva.test'])
        for bad in ([], [' '], ['https://a.test'], ['a.test:443'], ['*.test'], ['*'], ['a.*.test'],
                    ['-a.test'], ['a..test'], ['300.1.1.1'], ['me@a.test'], ['../x']):
            with self.assertRaises(DevCAError, msg=bad):
                parse_names(bad)

    def test_certificates_verify(self):
        cert = self.ca.issue(['localhost', '127.0.0.1', '::1', '*.myapp.test'])
        for name in ('localhost', '127.0.0.1', '::1', 'api.myapp.test'):
            handshake(cert, self.ca.root_path, name)
        with self.assertRaises(ssl.SSLError):
            handshake(cert, self.ca.root_path, 'other.test')
        with open(cert['pfx_path'], 'rb') as f:
            _, leaf, chain = pkcs12.load_key_and_certificates(f.read(), None)
        self.assertEqual(format(leaf.serial_number, 'x'), cert['serial'])
        self.assertEqual(chain, [self.ca.root()])
        self.assertTrue(823 <= cert['days_left'] <= 825)

    @unittest.skipIf(os.name == 'nt', 'POSIX permissions')
    def test_keys_are_private(self):
        cert = self.ca.issue(['localhost'])
        for path in (self.ca.root_key_path, cert['key_path'], cert['pfx_path']):
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.ca.dir).st_mode), 0o700)

    def test_reissue_and_collision(self):
        first = self.ca.issue(['a.test', 'b.test'])
        renewed = self.ca.issue(['a.test', 'b.test'], passphrase='pw')
        self.assertEqual(first['id'], renewed['id'])
        self.assertNotEqual(first['serial'], renewed['serial'])
        self.assertTrue(renewed['pfx_passphrase'])
        with open(renewed['pfx_path'], 'rb') as f:
            pkcs12.load_key_and_certificates(f.read(), b'pw')
        self.assertEqual(self.ca.issue(['b.test', 'a.test'])['id'], first['id'])  # any order
        self.assertEqual(self.ca.issue(['a.test'])['id'], 'a.test-2')
        self.ca.issue(['::1'])
        self.assertEqual(len(self.ca.list()), 3)
        self.ca.delete('a.test')
        self.assertEqual(len(self.ca.list()), 2)
        self.assertEqual(self.ca.issue(['a.test'])['id'], 'a.test-2')  # though a.test is free
        self.assertEqual(len(self.ca.list()), 2)
        for bad in ('..', '../ca', '', 'nope'):
            with self.assertRaises(DevCAError):
                self.ca.delete(bad)

    def test_root_is_created_once(self):
        threads = [threading.Thread(target=self.ca.ensure_root) for _ in range(4)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        root = self.ca.root()
        self.assertEqual(DevCA(self.ca.dir).ensure_root(), root)
        os.unlink(self.ca.root_key_path)
        with self.assertRaises(DevCAError):
            self.ca.issue(['localhost'])
        self.assertEqual(self.ca.root(), root)

    def test_processes_share_one_root(self):
        code = ('import sys; sys.path.insert(0, %r); from certbot_castle.devca import DevCA; '
                'print(DevCA(sys.argv[1]).issue([sys.argv[2]])["id"])' % ROOT)
        procs = [subprocess.Popen([sys.executable, '-c', code, self.ca.dir, 'n%d.test' % n],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) for n in range(6)]
        for proc in procs:
            _, error = proc.communicate(timeout=60)
            self.assertEqual(proc.returncode, 0, error)
        root = self.ca.root()
        with open(self.ca.root_key_path, 'rb') as f:
            key = serialization.load_pem_private_key(f.read(), None)
        self.assertEqual(key.public_key(), root.public_key())
        certificates = self.ca.list()
        self.assertEqual(len(certificates), 6)
        for cert in certificates:
            with open(cert['cert_path'], 'rb') as f:
                x509.load_pem_x509_certificate(f.read()).verify_directly_issued_by(root)

    def test_waits_for_another_process(self):
        with self.ca.exclusive(), mock.patch.object(devca, 'LOCK_TIMEOUT', 0.1):
            with self.assertRaisesRegex(DevCAError, 'Another program'):
                DevCA(self.ca.dir).issue(['localhost'])
        self.ca.issue(['localhost'])

    def test_trust_changes_do_not_mix(self):
        self.ca.ensure_root()
        other = DevCA(self.ca.dir)  # as another process would
        trusted, refused = [False], []

        def run(command, capture=True):
            with mock.patch.object(devca, 'LOCK_TIMEOUT', 0.1):
                try:
                    other.set_trust(False)
                except DevCAError as e:
                    refused.append(str(e))
            trusted[0] = True
            return True, ''
        with mock.patch.object(devca, '_run', run), \
                mock.patch.object(DevCA, 'is_trusted', lambda _: trusted[0]), \
                mock.patch.object(DevCA, 'trust_commands', lambda *_, **__: [['trust']]), \
                mock.patch.object(DevCA, '_set_nss_trust', lambda *_: []):
            self.assertEqual(self.ca.set_trust(True), ([], []))
        self.assertEqual(len(refused), 1)
        self.assertIn('Another program', refused[0])

    @unittest.skipUnless(sys.platform.startswith('linux') and shutil.which('certutil'), 'needs NSS certutil')
    def test_browser_databases(self):
        good, bad = (os.path.join(self.dir, name) for name in ('good', 'bad'))
        for path in (good, bad):
            os.mkdir(path)
        subprocess.run(['certutil', '-N', '-d', 'sql:' + good, '--empty-password'], check=True)
        with open(os.path.join(bad, 'cert9.db'), 'wb') as f:
            f.write(b'not a database' * 100)
        self.ca.ensure_root()
        name = self.ca._anchor_name(self.ca.root())
        with mock.patch.object(devca, 'nss_databases', return_value=[good]):
            self.assertEqual(self.ca._set_nss_trust(False), [])  # already absent
            for _ in range(2):
                self.assertEqual(self.ca._set_nss_trust(True), [])
                self.assertEqual(devca._nss_state(good, name), (True, True, None))
            self.assertEqual(self.ca._set_nss_trust(False), [])
            self.assertEqual(devca._nss_state(good, name), (False, False, None))
        with mock.patch.object(devca, 'nss_databases', return_value=[bad, good]):
            for trusted in (True, False):
                problems = self.ca._set_nss_trust(trusted)
                self.assertEqual(len(problems), 1)
                self.assertIn(bad, problems[0])
                self.assertEqual(devca._nss_state(good, name)[0], trusted)

    def test_trust_commands(self):
        self.ca.ensure_root()
        with mock.patch('sys.platform', 'win32'):
            self.assertEqual(self.ca.trust_commands()[0][:4], ['certutil', '-user', '-addstore', 'Root'])
        with mock.patch('sys.platform', 'darwin'):
            self.assertEqual(self.ca.trust_commands()[0][:2], ['security', 'add-trusted-cert'])


class MoveTest(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base, True)
        self.home = os.path.join(self.base, 'home')
        self.new = os.path.join(self.base, 'new', 'devca')
        patch = mock.patch.object(devca, 'default_dir', return_value=self.home)
        patch.start()
        self.addCleanup(patch.stop)

    def test_move_and_back(self):
        ca, other = DevCA(), DevCA()
        cert = ca.issue(['localhost'])
        fingerprint = ca.state()['root_fingerprint']
        self.assertIsNone(ca.move(self.new))
        for each in (ca, other, DevCA()):
            state = each.state()
            self.assertEqual((state['dir'], state['root_fingerprint']), (self.new, fingerprint))
            self.assertEqual([c['fingerprint'] for c in each.list()], [cert['fingerprint']])
        self.assertTrue(ca.list()[0]['key_path'].startswith(self.new))
        self.assertFalse(os.path.exists(os.path.join(self.home, 'rootCA-key.pem')))
        self.assertFalse(os.path.exists(os.path.join(self.home, 'certs')))
        if os.name != 'nt':
            self.assertEqual(stat.S_IMODE(os.stat(self.new).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.stat(ca.root_key_path).st_mode), 0o600)
        ca.move(self.home)
        self.assertEqual(DevCA().state()['root_fingerprint'], fingerprint)
        self.assertEqual(other.issue(['two.test'])['dir'], os.path.join(self.home, 'certs', 'two.test'))
        self.assertFalse(os.path.exists(self.new))

    def test_move_while_another_waits(self):
        ca, other = DevCA(), DevCA()
        ca.ensure_root()
        real_copy, real_open, issued, ready = devca._copy, devca._lock_dir, [], threading.Event()
        locked = []

        def lock(directory, *args, **kwargs):
            ready.set()
            f = real_open(directory, *args, **kwargs)
            locked.append(directory)
            return f

        def issue():
            issued.append(other.issue(['late.test']))
        thread = threading.Thread(target=issue)

        def copy(source, target):
            if not thread.ident:
                ready.clear()
                thread.start()
                self.assertTrue(ready.wait(10))
            real_copy(source, target)
        with mock.patch.object(devca, '_lock_dir', lock), mock.patch.object(devca, '_copy', copy):
            ca.move(self.new)
            other.list()  # must not redirect the waiting thread to a folder it has not locked
            thread.join(20)
        self.assertEqual(locked[-1], self.new)
        self.assertTrue(issued[0]['dir'].startswith(self.new))
        self.assertEqual(other.root(), ca.root())
        self.assertFalse(os.path.exists(os.path.join(self.home, 'rootCA.pem')))

    def test_reading_does_not_redirect_a_change(self):
        ca, other = DevCA(), DevCA()
        ca.ensure_root()
        ca.move(self.new)
        with other._lock:  # as a thread that waits for the folder does
            thread = threading.Thread(target=other.list)
            thread.start()
            thread.join(10)
            self.assertFalse(thread.is_alive())
            self.assertEqual(other.dir, self.home)
        self.assertEqual(other.state()['dir'], self.new)

    def test_overlapping_folders_are_refused(self):
        ca, other = DevCA(), DevCA()
        ca.ensure_root()
        ca.move(self.new)
        for target in (os.path.join(self.new, 'certs', 'x'), os.path.dirname(self.new)):
            with self.assertRaisesRegex(DevCAError, 'neither inside'):
                other.move(target)
        self.assertTrue(DevCA().exists())

    def test_pinned(self):
        ca, other = DevCA(), DevCA()
        ca.ensure_root()
        ca.move(self.new)
        with other.pinned() as folder:
            self.assertEqual(folder, self.new)
            with mock.patch.object(devca, 'LOCK_TIMEOUT', 0.1), self.assertRaises(DevCAError):
                ca.move(self.home)
        shutil.rmtree(self.new)
        with other.pinned() as folder:  # a missing drive does not get in the way
            self.assertEqual(folder, self.new)

    def test_no_move_inside_exclusive(self):
        ca = DevCA()
        with ca.exclusive(), self.assertRaises(RuntimeError):
            ca.move(self.new)

    def test_failed_move_changes_nothing(self):
        ca = DevCA()
        ca.issue(['localhost'])
        with mock.patch.object(devca, '_write', side_effect=OSError('disk full')):
            with self.assertRaisesRegex(DevCAError, 'disk full'):
                ca.move(self.new)
        self.assertFalse(os.path.exists(self.new))
        self.assertEqual(ca.state()['dir'], self.home)
        self.assertEqual(len(DevCA().list()), 1)

    def test_refused(self):
        ca = DevCA()
        ca.ensure_root()
        os.makedirs(self.new)
        with open(os.path.join(self.new, 'mine'), 'w'):
            pass
        with self.assertRaisesRegex(DevCAError, 'not empty'):
            ca.move(self.new)
        self.assertEqual(os.listdir(self.new), ['mine'])
        with self.assertRaisesRegex(DevCAError, 'already'):
            ca.move(self.home)
        with self.assertRaisesRegex(DevCAError, '--ca-dir'):
            DevCA(self.home).move(self.base + '/x')

    def test_missing_folder_is_not_replaced(self):
        ca = DevCA()
        ca.ensure_root()
        ca.move(self.new)
        shutil.rmtree(self.new)  # such as a drive that is not connected
        for call in (ca.state, ca.list, ca.ensure_root, DevCA().ensure_root):
            with self.assertRaisesRegex(DevCAError, 'cannot be found'):
                call()
        self.assertFalse(os.path.exists(self.new))

    def test_target_is_locked_during_the_move(self):
        ca = DevCA()
        ca.ensure_root()
        real, tried = devca._copy, []

        def copy(source, target):
            with mock.patch.object(devca, 'LOCK_TIMEOUT', 0.1):
                try:
                    DevCA(self.new).ensure_root()
                except DevCAError as e:
                    tried.append(str(e))
            real(source, target)
        with mock.patch.object(devca, '_copy', copy):
            ca.move(self.new)
        self.assertEqual(len(tried), 2)
        self.assertEqual(DevCA(self.new).root(), ca.root())

    def test_target_taken_just_before_the_lock(self):
        ca = DevCA()
        ca.ensure_root()
        real = devca._lock_dir

        def lock(directory, *args, **kwargs):
            if directory == self.new and not os.path.exists(self.new):
                os.makedirs(os.path.join(self.new, 'certs'))
            return real(directory, *args, **kwargs)
        with mock.patch.object(devca, '_lock_dir', lock), self.assertRaisesRegex(DevCAError, 'not empty'):
            ca.move(self.new)
        self.assertTrue(os.path.isdir(os.path.join(self.new, 'certs')))
        self.assertTrue(DevCA().exists())

    def test_delete_after_another_instance_moved_it(self):
        ca, other = DevCA(), DevCA()
        cert_id = ca.issue(['localhost'])['id']
        ca.move(self.new)
        other.delete(cert_id)
        self.assertEqual(ca.list(), [])

    def test_empty_mount_point_gets_no_new_ca(self):
        DevCA().move(self.new)  # even before the first use
        ca = DevCA()
        self.assertTrue(ca.state()['exists'])
        real = devca._lock_dir

        def empty():
            for name in os.listdir(self.new):
                devca._remove(os.path.join(self.new, name))

        def lock(*args, **kwargs):  # unmounted just before the lock
            empty()
            return real(*args, **kwargs)
        with mock.patch.object(devca, '_lock_dir', lock), self.assertRaisesRegex(DevCAError, 'cannot be found'):
            ca.ensure_root()
        empty()
        for call in (ca.ensure_root, DevCA().ensure_root, ca.state):
            with self.assertRaisesRegex(DevCAError, 'cannot be found'):
                call()
        self.assertEqual(os.listdir(self.new), [])

    def test_folder_that_goes_missing_before_the_lock(self):
        ca = DevCA()
        ca.ensure_root()
        ca.move(self.new)
        real = devca._lock_dir

        def lock(*args, **kwargs):
            shutil.rmtree(self.new, ignore_errors=True)
            return real(*args, **kwargs)
        with mock.patch.object(devca, '_lock_dir', lock), self.assertRaisesRegex(DevCAError, 'cannot be found'):
            ca.ensure_root()
        self.assertFalse(os.path.exists(self.new))

    def test_cleanup_keeps_the_lock_of_another_program(self):
        ca = DevCA()
        ca.ensure_root()
        ca.move(self.new)
        real, calls, held = devca._discard, [], []

        def discard(directory, *args, **kwargs):
            calls.append(directory)
            if len(calls) == 2:  # after the move released the folder, another one starts
                held.append(devca._lock_dir(directory, 0))
            real(directory, *args, **kwargs)
        with mock.patch.object(devca, '_discard', discard):
            ca.move(os.path.join(self.base, 'third'))
        self.assertEqual(calls, [self.new, self.new])
        self.addCleanup(held[0].close)
        self.assertTrue(os.path.exists(os.path.join(self.new, '.lock')))
        with self.assertRaisesRegex(DevCAError, 'Another program'):
            devca._lock_dir(self.new, 0)

    def test_leftovers_are_reported(self):
        ca = DevCA()
        ca.issue(['localhost'])
        with mock.patch.object(devca, '_remove', side_effect=OSError('in use')):
            self.assertIn('rootCA-key.pem', ca.move(self.new))
        self.assertEqual(ca.state()['dir'], self.new)


if __name__ == '__main__':
    unittest.main()
