"""Uninstalling with launch-gui.sh, in a home folder made for the test."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@unittest.skipUnless(sys.platform.startswith('linux') and shutil.which('script'), 'needs a Linux terminal')
class UninstallTest(unittest.TestCase):

    def setUp(self):
        self.home = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.home, True)
        self.data = os.path.join(self.home, 'data')
        self.support = os.path.join(self.data, 'acme-email')
        os.makedirs(self.data)

    def uninstall(self):
        env = {k: v for k, v in os.environ.items() if k not in ('DISPLAY', 'WAYLAND_DISPLAY')}
        env.update(HOME=self.home, XDG_DATA_HOME=self.data)
        command = 'bash "%s/launch-gui.sh" --uninstall' % ROOT
        return subprocess.run(['script', '-qec', command, '/dev/null'], input='y\n\n', env=env,
                              capture_output=True, text=True, timeout=60, check=False).stdout

    def test_removes_the_settings_folder(self):
        os.makedirs(self.support)
        with open(os.path.join(self.support, 'storage-dir'), 'w', encoding='utf-8') as f:
            f.write(os.path.join(self.home, 'certs'))
        self.assertIn('was removed', self.uninstall())
        self.assertFalse(os.path.exists(self.support))
        self.assertTrue(os.path.exists(self.support + '.lock'))  # others may be waiting for it
        self.assertIn('was removed', self.uninstall())  # nothing left to remove

    def test_refuses_a_linked_settings_folder(self):
        target = os.path.join(self.home, 'documents')
        os.makedirs(target)
        with open(os.path.join(target, 'letter.txt'), 'w', encoding='utf-8') as f:
            f.write('x')
        os.symlink(target, self.support)
        self.assertIn('is a link', self.uninstall())
        self.assertEqual(os.listdir(target), ['letter.txt'])

    def test_keeps_private_keys(self):
        for name in ('rootCA-key.pem', '0000_key-certbot.pem', 'privkey1.pem', 'cert.pfx'):
            with self.subTest(name=name):
                folder = os.path.join(self.support, 'devca')
                os.makedirs(folder)
                open(os.path.join(folder, name), 'wb').close()
                self.assertIn('private keys', self.uninstall())
                self.assertEqual(os.listdir(folder), [name])
                shutil.rmtree(self.support)


if __name__ == '__main__':
    unittest.main()
