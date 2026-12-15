"""Tests for the installable engine interface (certbot_castle.client).

Run from a checkout with ``python -m unittest tests.test_client`` or against an
installed wheel with ``python tests/test_client.py``. Only synthetic inputs are
used: nothing here touches a real certificate, account or ACME server.
"""
import argparse
import datetime
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import warnings
from unittest import mock

warnings.filterwarnings('ignore', category=DeprecationWarning)

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from certbot._internal.plugins import disco as plugins_disco

from certbot_castle import client

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _self_signed(email):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.EMAIL_ADDRESS, email)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    return key, cert


class TempDirTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='castle-client-test-')
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def renew_args(self, *extra):
        return client.parse_args(['renew',
                                  '--config-dir', os.path.join(self.tmp, 'config'),
                                  '--work-dir', os.path.join(self.tmp, 'work'),
                                  '--logs-dir', os.path.join(self.tmp, 'logs')] + list(extra))


class ParseArgsTest(unittest.TestCase):
    def test_cert_name_is_optional(self):
        self.assertIsNone(client.parse_args(['renew']).cert_name)
        self.assertEqual(client.parse_args(['renew', '--cert-name', 'a_b']).cert_name, 'a_b')

    def test_required_options_follow_the_given_argv(self):
        with mock.patch.object(sys, 'argv', ['cli.py', 'cert', '--imap', 'revoke']):
            self.assertEqual(client.parse_args(['renew']).command, 'renew')
        with self.assertRaises(SystemExit), mock.patch('sys.stderr'):
            client.parse_args(['cert'])
        with self.assertRaises(SystemExit), mock.patch('sys.stderr'):
            client.parse_args(['revoke'])

    def test_process_args_rejects_wildcards(self):
        with self.assertRaises(argparse.ArgumentTypeError):
            client.process_args(argparse.Namespace(email=['*@example.invalid']))
        client.process_args(argparse.Namespace(email=None))


class MainDisplayerTest(TempDirTestCase):
    def run_main(self, **kwargs):
        args = self.renew_args()
        with mock.patch.object(client, 'log'), \
                mock.patch.object(client.certbot_main, 'make_or_verify_needed_dirs'), \
                mock.patch.object(client.misc, 'raise_for_non_administrative_windows_rights'), \
                mock.patch.object(client, 'renew_certs') as renew, \
                mock.patch.object(client.display_obj, 'set_display') as set_display, \
                mock.patch.object(client.certbot_main, 'make_displayer') as make_displayer:
            client.main(args, **kwargs)
        return renew, set_display, make_displayer

    def test_caller_displayer_replaces_the_default(self):
        displayer = object()
        renew, set_display, make_displayer = self.run_main(displayer=displayer)
        set_display.assert_called_once_with(displayer)
        make_displayer.assert_not_called()
        renew.assert_called_once()

    def test_default_displayer_is_still_created(self):
        renew, set_display, make_displayer = self.run_main()
        make_displayer.assert_called_once()
        set_display.assert_called_once_with(make_displayer.return_value.__enter__.return_value)
        renew.assert_called_once()


class RenewCertNameTest(TempDirTestCase):
    def renewed_files(self, args):
        renewal_dir = os.path.join(self.tmp, 'config', 'renewal')
        os.makedirs(renewal_dir)
        for name in ('first', 'second'):
            open(os.path.join(renewal_dir, name + '.conf'), 'w').close()
        config, _ = client.prepare_config(client.prepare_cli_args(args))
        with mock.patch.object(client, 'root_cert_advise'), \
                mock.patch.object(client, 'display_util'), \
                mock.patch.object(client.renewal, 'reconstitute', return_value=None) as reconstitute:
            client.renew_certs(args, config)
        return [os.path.basename(call.args[1]) for call in reconstitute.call_args_list]

    def test_without_cert_name_every_lineage_is_processed(self):
        self.assertEqual(self.renewed_files(self.renew_args()), ['first.conf', 'second.conf'])

    def test_cert_name_limits_renewal_to_that_lineage(self):
        self.assertEqual(self.renewed_files(self.renew_args('--cert-name', 'second')), ['second.conf'])

    def test_namespace_without_cert_name_still_works(self):
        args = self.renew_args()
        del args.cert_name
        self.assertEqual(self.renewed_files(args), ['first.conf', 'second.conf'])

    def test_empty_cert_name_matches_nothing(self):
        self.assertEqual(self.renewed_files(self.renew_args('--cert-name', '')), [])


class TryOpenP12Test(TempDirTestCase):
    def write_p12(self, passphrase=None):
        key, cert = _self_signed('p12@example.invalid')
        encryption = (serialization.BestAvailableEncryption(passphrase)
                      if passphrase else serialization.NoEncryption())
        path = os.path.join(self.tmp, 'synthetic.p12')
        with open(path, 'wb') as f:
            f.write(pkcs12.serialize_key_and_certificates(b'synthetic', key, cert, None, encryption))
        return path, cert

    def test_opens_the_file_it_is_given(self):
        path, cert = self.write_p12()
        key_path, cert_path = client.try_open_p12(path)
        self.addCleanup(os.unlink, key_path)
        self.addCleanup(os.unlink, cert_path)
        with open(cert_path, 'rb') as f:
            self.assertEqual(x509.load_pem_x509_certificate(f.read()), cert)
        with open(key_path, 'rb') as f:
            self.assertIn(b'BEGIN PRIVATE KEY', f.read())

    def test_passphrase_is_honoured(self):
        path, _ = self.write_p12(b'synthetic-pass')
        with self.assertRaises(ValueError):
            client.try_open_p12(path)
        for p in client.try_open_p12(path, passphrase=b'synthetic-pass'):
            self.addCleanup(os.unlink, p)


class EngineBoundaryTest(unittest.TestCase):
    def test_castle_plugins_are_discovered(self):
        found = set(plugins_disco.PluginsRegistry.find_all())
        for name in ('interactive', 'installer', 'imap', 'mapi', 'tb', 'file'):
            self.assertIn('castle-' + name, found)

    def test_cli_py_runs_outside_the_checkout(self):
        shim = tempfile.mkdtemp(prefix='castle-shim-test-')
        self.addCleanup(shutil.rmtree, shim, ignore_errors=True)
        shutil.copy(os.path.join(ROOT, 'cli.py'), shim)
        package_parent = os.path.dirname(os.path.dirname(os.path.abspath(client.__file__)))
        env = dict(os.environ, PYTHONPATH=package_parent)
        result = subprocess.run([sys.executable, '-W', 'ignore', 'cli.py', '--help'],
                                cwd=shim, env=env, capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('--cert-name', result.stdout)


if __name__ == '__main__':
    unittest.main()
