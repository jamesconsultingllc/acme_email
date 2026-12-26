import os
import shutil
import ssl
import stat
import sys
import tempfile
import threading
import unittest
from unittest import mock

from cryptography.hazmat.primitives.serialization import pkcs12

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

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
        self.assertEqual(self.ca.issue(['a.test'])['id'], 'a.test-2')
        self.ca.issue(['::1'])
        self.assertEqual(len(self.ca.list()), 3)
        self.ca.delete('a.test')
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

    def test_trust_commands(self):
        self.ca.ensure_root()
        with mock.patch('sys.platform', 'win32'):
            self.assertEqual(self.ca.trust_commands()[0][:4], ['certutil', '-user', '-addstore', 'Root'])
        with mock.patch('sys.platform', 'darwin'):
            self.assertEqual(self.ca.trust_commands()[0][:2], ['security', 'add-trusted-cert'])


if __name__ == '__main__':
    unittest.main()
