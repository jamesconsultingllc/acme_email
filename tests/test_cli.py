"""Renewal through the real cli.py, with everything that needs a server replaced."""
import argparse
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'tests'))

from certbot import errors  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.serialization import pkcs12  # noqa: E402
from certbot_castle.gui import certs, worker  # noqa: E402
from certbot_castle.plugins import imap  # noqa: E402
from test_gui import make_lineage  # noqa: E402

cli = worker._import_cli()


class RenewTest(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.messages = []
        self.client = mock.Mock()
        self.client.obtain_certificate_from_csr.return_value = (b'cert', b'chain')
        self.unreadable = set()
        self.connect = mock.Mock(return_value=self.client)
        config = argparse.Namespace(config_dir=self.dir, dry_run=False, server='https://given.invalid',
                                    account=None)

        def reconstitute(_, path):
            name = os.path.basename(path)[:-len('.conf')]
            if name in self.unreadable:
                return None
            live = os.path.join(self.dir, 'live', name)
            return mock.Mock(lineagename=name, cert_path=os.path.join(live, 'cert.pem'),
                             key_path=os.path.join(live, 'privkey.pem'), fullchain_path=live,
                             server='https://%s.invalid/directory' % name,
                             configuration=dict(renewalparams=dict(account='account-of-' + name)))
        for target, name, value in (
                (cli, 'root_cert_advise', mock.Mock()),
                (cli, 'prepare_cli_args', mock.Mock(return_value=[])),
                (cli, 'prepare_config', mock.Mock(return_value=(config, None))),
                (cli.storage, 'renewal_conf_files', lambda _: sorted(
                    os.path.join(self.dir, 'renewal', n)
                    for n in os.listdir(os.path.join(self.dir, 'renewal')))),
                (cli.renewal, 'reconstitute', reconstitute),
                (cli.plug_sel, 'choose_configurator_plugins', mock.Mock(return_value=(None, None))),
                (cli.csr_util, 'init_save_csr', mock.Mock(return_value=None)),
                (cli.certbot_main, '_init_le_client', self.connect),
                (cli.certbot_main, '_install_cert', mock.Mock()),
                (cli.display_util, 'notify', self.messages.append),
                (cli.display_util, 'notification', lambda text, **_: self.messages.append(text))):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def renew(self, **changes):
        args = argparse.Namespace(**dict(worker.ARG_DEFAULTS, command='renew', **changes))
        cli.renew_certs(args, mock.Mock())
        return self.client.obtain_certificate_from_csr.call_count

    def test_skips_revoked_certificates(self):
        revoked = make_lineage(self.dir, 'old', 'old@example.com', days_left=5)
        make_lineage(self.dir, 'due', 'due@example.com', days_left=5)
        make_lineage(self.dir, 'fresh', 'fresh@example.com')
        certs.mark_revoked(self.dir, format(revoked.serial_number, 'x'))
        self.assertEqual(self.renew(), 1)
        self.assertIn('Skipping old: it was revoked.', self.messages)
        self.assertEqual(self.renew(force=True), 1 + 2)

    def test_failures_are_reported(self):
        make_lineage(self.dir, 'a', 'a@example.com', days_left=5)
        make_lineage(self.dir, 'b', 'b@example.com', days_left=5)
        self.client.obtain_certificate_from_csr.side_effect = [errors.Error('no reply'), (b'c', b'c')]
        with self.assertRaisesRegex(errors.Error, '1 renew failure.*a: no reply'):
            self.renew()
        self.assertIn('Renewed 1 certificate lineage(s).', self.messages)  # b was still renewed

    def test_setup_problems_are_reported(self):
        make_lineage(self.dir, 'a', 'a@example.com', days_left=5)
        with mock.patch.object(cli.plug_sel, 'choose_configurator_plugins',
                               side_effect=errors.PluginSelectionError('no such plugin')):
            with self.assertRaisesRegex(errors.Error, 'no such plugin'):
                self.renew()
        self.unreadable.add('a')
        with self.assertRaisesRegex(errors.Error, '1 parse failure'):
            self.renew()
        with self.assertRaisesRegex(errors.Error, 'No certificate named nope'):
            self.renew(cert_name='nope')

    def test_nothing_due_is_not_a_failure(self):
        make_lineage(self.dir, 'fresh', 'fresh@example.com')
        self.assertEqual(self.renew(), 0)


    def test_uses_the_server_of_each_certificate(self):
        for name in ('a', 'b'):
            make_lineage(self.dir, name, name + '@example.com', days_left=5)

        def servers(**changes):
            self.connect.reset_mock()
            self.renew(**changes)
            return [(call[0][0].server, call[0][0].account) for call in self.connect.call_args_list]
        self.assertEqual(servers(), [('https://a.invalid/directory', 'account-of-a'),
                                     ('https://b.invalid/directory', 'account-of-b')])
        self.assertEqual(servers(server='https://given.invalid'), [('https://given.invalid', None)] * 2)
        self.assertEqual(servers(test=True), [('https://given.invalid', None)] * 2)

    def test_missing_account_does_not_stop_the_others(self):
        for name in ('a', 'b'):
            make_lineage(self.dir, name, name + '@example.com', days_left=5)
        self.connect.side_effect = [errors.AccountNotFound('no account a'), self.client]
        with self.assertRaisesRegex(errors.Error, '1 renew failure.*a: no account a'):
            self.renew()
        self.assertEqual(self.client.obtain_certificate_from_csr.call_count, 1)


class RevokeTest(unittest.TestCase):

    def test_private_key_is_removed(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        cert = make_lineage(folder, 'a', 'a@example.com')
        with open(os.path.join(folder, 'live', 'a', 'privkey.pem'), 'rb') as f:
            key = serialization.load_pem_private_key(f.read(), None)
        pfx = os.path.join(folder, 'a.pfx')
        with open(pfx, 'wb') as f:
            f.write(pkcs12.serialize_key_and_certificates(
                b'a', key, cert, None, serialization.BestAvailableEncryption(b'pw')))
        private = os.path.join(folder, 'private')
        os.mkdir(private)
        used = []

        def prepare_config(cli_args):
            used.append(cli_args)
            return None, None

        def revoke(*_):
            path = used[-1][used[-1].index('--key-path') + 1]
            self.assertTrue(path.startswith(private))
            with open(path, 'rb') as f:
                self.assertIn(b'PRIVATE KEY', f.read())
            raise errors.Error('refused')
        args = argparse.Namespace(**dict(worker.ARG_DEFAULTS, command='revoke', cert_path=pfx,
                                         passphrase='pw', private_dir=private))
        with mock.patch.object(cli, 'prepare_config', prepare_config), \
                mock.patch.object(cli.certbot_main, 'revoke', revoke):
            with self.assertRaisesRegex(errors.Error, 'refused'):
                cli.revoke_cert(args, None)
            self.assertEqual(os.listdir(private), [])
            args.passphrase = 'wrong'
            with self.assertRaises(ValueError):
                cli.revoke_cert(args, None)
        self.assertEqual(os.listdir(private), [])


class SmtpTest(unittest.TestCase):

    def test_default_port_follows_the_method(self):
        for method, port in (('STARTTLS', 587), ('SSL', 465)):
            settings = {'smtp-method': method, 'smtp-host': 's', 'port': '993', 'login': 'u', 'password': 'p'}
            plugin = mock.Mock(conf=settings.get)
            with mock.patch.object(imap, 'SMTP') as smtp, mock.patch.object(imap, 'SMTP_SSL') as smtp_ssl:
                imap.Authenticator._connect_smtp(plugin, None)
            used = smtp if method == 'STARTTLS' else smtp_ssl
            self.assertEqual(used.call_args[1]['port'], port)
            self.assertEqual(smtp.return_value.starttls.called, method == 'STARTTLS')


if __name__ == '__main__':
    unittest.main()
