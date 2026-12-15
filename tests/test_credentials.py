"""Offline tests: no real vault, ACME server or mail server."""

import logging
import os
from pathlib import Path
import ssl
from types import SimpleNamespace
import tempfile
import unittest
from unittest import mock

import configobj
from certbot._internal import renewal, storage
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12

from certbot_castle import client, credentials
from certbot_castle.plugins import imap, installer
from test_client import _self_signed


def _inbox(next_uid=3, validity=9, messages=None):
    inbox = mock.MagicMock()
    inbox.capabilities.return_value = [b'IDLE']
    inbox.select_folder.return_value = {b'UIDNEXT': next_uid, b'UIDVALIDITY': validity}
    inbox.search.return_value = []
    if messages is not None:
        def fetch(ids, fields):
            if fields == ['BODY.PEEK[HEADER.FIELDS (SUBJECT)]']:
                return {uid: {b'BODY[HEADER.FIELDS (SUBJECT)]': b'Subject: ' + messages[uid][0] + b'\r\n\r\n'}
                        for uid in ids}
            if fields != ['BODY.PEEK[]']:
                raise AssertionError('Unexpected FETCH')
            subject, recipient = messages[ids]
            return {ids: {b'BODY[]': (
                f'From: test@acme.invalid\r\nTo: {recipient}\r\nMessage-ID: <{ids}@acme.invalid>\r\n'
                .encode() + b'Subject: ' + subject + b'\r\n\r\n')}}

        inbox.fetch.side_effect = fetch
    return inbox


class MemoryStore:
    def __init__(self):
        self.entries = {}

    def get_password(self, service, account):
        return self.entries.get((service, account))

    def set_password(self, service, account, value):
        self.entries[service, account] = value

    def delete_password(self, service, account):
        del self.entries[service, account]


class CredentialTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.renewal_dir = self.root / 'renewal'
        self.renewal_dir.mkdir()
        self.path = self.renewal_dir / 'offline.conf'
        self.store = MemoryStore()
        backend = mock.patch.object(credentials, '_backend', return_value=self.store)
        self.backend = backend.start()
        self.addCleanup(backend.stop)
        self.args = client.parse_args([
            'cert', '-c', str(self.root), '-e', 'offline@example.invalid', '--imap',
            '--server', 'https://acme.invalid/', '--login', 'mail-login', '--password', ' imap-secret ',
            '--host', 'mail.invalid', '--ssl', '--smtp-host', 'send.invalid', '--smtp-port', '587',
            '--smtp-method', 'STARTTLS', '--smtp-login', 'send-login', '--smtp-password', 'smtp-secret',
            '--passphrase', 'pfx-secret'])

    def save_params(self, reference):
        options = client.prepare_cli_args(self.args)
        client._append_auth_installer_args(self.args, options, reference)
        config, _ = client.prepare_config(options)
        doc = storage.make_renewal_configobj('archive', dict.fromkeys(storage.ALL_FOUR, 'test'), config)
        with self.path.open('wb') as stream:
            doc.write(stream)
        return configobj.ConfigObj(str(self.path), encoding='utf-8')['renewalparams']

    def restore(self, params):
        config, _ = client.prepare_config(['renew', '--config-dir', str(self.root), '--server', 'https://acme.invalid/'])
        renewal._restore_plugin_configs(config, params)
        return config

    def test_credentials_survive_certbot_serialization_without_plaintext(self):
        with self.assertLogs(level=logging.DEBUG) as logs:
            with credentials.for_request(self.args, self.renewal_dir) as reference:
                params = self.save_params(reference)
            self.assertEqual(params[credentials.MAIL_ID], reference)
            self.assertEqual(params[credentials.PFX_ID], reference)
            config = self.restore(params)
            auth = imap.Authenticator(config, 'castle-imap')
            with mock.patch.object(imap.imapclient, 'IMAPClient', return_value=_inbox()) as conn, \
                    mock.patch.object(imap, 'SMTP') as smtp:
                auth.prepare()
                conn.return_value.login.assert_called_once_with(self.args.login, self.args.password)
                smtp.return_value.login.assert_called_once_with(self.args.smtp_login, self.args.smtp_password)
            deployer = installer.Installer(config, 'castle-installer')
            deployer.prepare()
            self.assertEqual(deployer._passphrase, self.args.passphrase)
            next_params = storage.relevant_values(config)
            self.assertEqual(next_params[credentials.MAIL_ID], reference)
            self.assertEqual(next_params[credentials.PFX_ID], reference)
            storage.update_configuration('offline', 'archive', dict.fromkeys(storage.ALL_FOUR, 'test'), config)
            self.assertEqual(credentials.renewal_params(self.path)[credentials.PFX_ID], reference)
        for value in ('mail-login', 'imap-secret', 'send-login', 'smtp-secret', 'pfx-secret'):
            self.assertNotIn(value, self.path.read_text())
            self.assertNotIn(value, '\n'.join(logs.output))
        config.castle_imap_smtp_host = 'changed.invalid'
        with self.assertRaises(credentials.CredentialError):
            credentials.mailbox(auth.conf)
        self.store.entries.clear()
        with self.assertRaises(credentials.CredentialError):
            deployer.prepare()

    def test_each_renewal_uses_its_own_mailbox_and_passphrase(self):
        (self.renewal_dir / 'earlier.conf').write_text('[renewalparams]\ncastle_imap_password = legacy\n')
        for name in ('first', 'second'):
            self.args.login = name
            self.args.passphrase = name + '-pass'
            self.path = self.renewal_dir / (name + '.conf')
            with credentials.for_request(self.args, self.renewal_dir) as reference:
                self.save_params(reference)

        def restore(config, filename):
            params = credentials.renewal_params(filename)
            config.authenticator = params['authenticator']
            config.installer = params['installer']
            renewal._restore_plugin_configs(config, params)
            return SimpleNamespace(cert_path=filename, lineagename=Path(filename).stem)

        args = client.parse_args(['renew', '-c', str(self.root), '--force', '--server', 'https://acme.invalid/'])
        with mock.patch.object(client, 'root_cert_advise'), mock.patch.object(client, 'display_util'), \
                mock.patch.object(client.renewal, 'reconstitute', side_effect=restore), \
                mock.patch.object(imap.Authenticator, '_connect_imap'), \
                mock.patch.object(imap.Authenticator, '_connect_smtp'), \
                mock.patch.object(client.certbot_main, '_init_le_client') as init, \
                mock.patch.object(client, '_extract_emails_from_cert', return_value=[]), \
                self.assertRaisesRegex(credentials.CredentialError, 'Protect saved credentials'):
            client.renew_certs(args, None)
        self.assertEqual([(call.args[1]._mail['login'], call.args[2]._passphrase)
                          for call in init.call_args_list], [('first', 'first-pass'), ('second', 'second-pass')])

    def test_missing_interactive_passphrase_stops_before_enrollment(self):
        self.args.imap = False
        self.args.passphrase = None
        options = client.prepare_cli_args(self.args)
        client._append_auth_installer_args(self.args, options, None)
        config, _ = client.prepare_config(options)
        deployer = installer.Installer(config, 'castle-installer')
        with mock.patch.object(installer, 'display_util'), \
                mock.patch.object(installer.getpass, 'getpass', return_value='') as ask:
            config.dry_run = True
            deployer.prepare()
            ask.assert_not_called()
            config.dry_run = False
            with self.assertRaises(credentials.CredentialError):
                deployer.prepare()
        self.backend.assert_not_called()

    def test_unselected_plugins_do_not_prompt_or_use_store_during_discovery(self):
        config, _ = client.prepare_config(client.prepare_cli_args(self.args))
        with mock.patch.object(installer.getpass, 'getpass') as ask:
            installer.Installer(config, 'castle-installer').prepare()
            with self.assertRaises(imap.errors.NoInstallationError):
                imap.Authenticator(config, 'castle-imap').prepare()
            ask.assert_not_called()
        self.backend.assert_not_called()

    def test_installer_protects_synthetic_pfx_unless_explicitly_disabled(self):
        key, cert = _self_signed('offline@example.invalid')
        pem = serialization.Encoding.PEM
        key_path, cert_path = self.root / 'key.pem', self.root / 'cert.pem'
        key_path.write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        cert_path.write_bytes(cert.public_bytes(pem))
        self.args.imap = False
        for password in ('  pfx-\u00e9  ', None):
            self.args.no_passphrase = password is None
            self.args.passphrase = password
            with credentials.for_request(self.args, self.renewal_dir) as reference:
                options = client.prepare_cli_args(self.args)
                client._append_auth_installer_args(self.args, options, reference)
                config, _ = client.prepare_config(options)
                deployer = installer.Installer(config, 'castle-installer')
                deployer.prepare()
                with mock.patch.object(installer, 'display_util'), mock.patch.object(installer.getpass, 'getpass') as ask:
                    deployer.deploy_cert('offline@example.invalid', str(cert_path), str(key_path),
                                         str(cert_path), str(cert_path))
                ask.assert_not_called()
            file = next(self.root.glob('*.pfx'))
            data = file.read_bytes()
            if password:
                with self.assertRaises(ValueError):
                    pkcs12.load_key_and_certificates(data, None)
            self.assertEqual(pkcs12.load_key_and_certificates(data, password and password.encode())[1], cert)
            file.unlink()

    def test_invalid_or_unverified_records_never_reach_enrollment(self):
        with self.assertRaises(credentials.CredentialError):
            credentials.passphrase('not-a-reference')
        self.backend.assert_not_called()
        with mock.patch.object(self.store, 'get_password', return_value='{}'), \
                self.assertRaises(credentials.CredentialError):
            with credentials.for_request(self.args, self.renewal_dir):
                self.fail('Entered enrollment despite a failed read-back')
        self.assertFalse(self.store.entries)
        self.path.write_text('[renewalparams]\ncastle_installer_credential_id = None\n')
        with self.assertRaises(credentials.CredentialError):
            credentials.require_protected(self.path)

    def test_failure_after_enrollment_keeps_referenced_credentials(self):
        with self.assertRaisesRegex(RuntimeError, 'deployment'):
            with credentials.for_request(self.args, self.renewal_dir) as reference:
                self.save_params(reference)
                raise RuntimeError('deployment')
        self.assertEqual(credentials.passphrase(reference), self.args.passphrase)

    def test_mail_login_failure_does_not_forward_server_diagnostic(self):
        self.args.dry_run = True
        self.args.smtp_login = None
        with credentials.for_request(self.args, self.renewal_dir) as reference:
            options = client.prepare_cli_args(self.args)
            client._append_auth_installer_args(self.args, options, reference)
            config, _ = client.prepare_config(options)
            auth = imap.Authenticator(config, 'castle-imap')
            with mock.patch.object(auth, '_connect_imap'), mock.patch.object(imap, 'SMTP') as smtp, \
                    self.assertRaises(imap.errors.AuthorizationError) as caught:
                smtp.return_value.login.side_effect = OSError('smtp-secret')
                auth.prepare()
            smtp.return_value.login.assert_called_once_with(self.args.login, self.args.smtp_password)
            self.assertNotIn('smtp-secret', str(caught.exception))
        self.backend.assert_not_called()

    def _mail_authenticator(self):
        with credentials.for_request(self.args, self.renewal_dir) as reference:
            return imap.Authenticator(self.restore(self.save_params(reference)), 'castle-imap')

    def test_challenge_uses_prepared_mail_connections_until_cleanup(self):
        auth = self._mail_authenticator()
        inbox = _inbox(messages={4: (b'ACME: earlier', 'offline@example.invalid'),
                                 5: (b'ACME: test', 'offline@example.invalid')})
        inbox.search.side_effect = [[2], [4, 5]]
        inbox.idle_check.return_value = [(3, b'FETCH', (b'FLAGS', ())), (12, b'EXISTS')]
        challenge = mock.Mock(domain='offline@example.invalid')
        with mock.patch.object(imap.imapclient, 'IMAPClient',
                               side_effect=[inbox, ssl.SSLEOFError('unexpected second handshake')]) as connect, \
                mock.patch.object(imap, 'SMTP') as smtp, mock.patch.object(imap, 'display_util'), \
                mock.patch.object(imap.castle.utils, 'ProcessEmailChallenge', return_value=('answer', 'reply')):
            auth.prepare()
            self.assertEqual(auth.perform([challenge]), ['answer'])
            connect.assert_called_once()
            self.assertTrue(connect.call_args.kwargs['use_uid'])
            self.assertTrue(connect.call_args.kwargs['ssl_context'].check_hostname)
            self.assertEqual(connect.call_args.kwargs['ssl_context'].verify_mode, ssl.CERT_REQUIRED)
            smtp.assert_called_once()
            inbox.fetch.assert_called_with(5, ['BODY.PEEK[]'])
            inbox.idle_done.assert_called_once()
            smtp.return_value.sendmail.assert_called_once()
            inbox.logout.assert_not_called()
            smtp.return_value.quit.assert_not_called()
            auth.cleanup([challenge])
            inbox.logout.assert_called_once()
            smtp.return_value.quit.assert_called_once()

    def test_recovery_keeps_the_original_uid_boundary_for_each_recipient(self):
        auth = self._mail_authenticator()
        recipients = {4: 'one@example.invalid', 5: 'two@example.invalid', 6: 'other@example.invalid'}
        first = _inbox()
        second = _inbox(next_uid=7, messages={uid: (b'ACME: test', to) for uid, to in recipients.items()})
        first.idle_check.side_effect = imap.imaplib.IMAP4.abort('disconnected')
        second.search.side_effect = [[2, 4, 5, 6], [2, 5, 6]]
        challenges = [mock.Mock(domain=recipients[uid]) for uid in (4, 5)]
        for challenge in challenges:
            challenge.challb.chall.from_addr = 'test@acme.invalid'
        with mock.patch.object(imap.imapclient, 'IMAPClient', side_effect=[first, second]), \
                mock.patch.object(imap, 'SMTP') as smtp, mock.patch.object(imap, 'display_util'), \
                mock.patch.object(imap.castle.utils, 'ChallengeFromSubject', return_value=('answer', 'reply')):
            auth.prepare()
            self.assertEqual(auth.perform(challenges), ['answer', 'answer'])
            auth.cleanup(challenges)
        self.assertEqual([call.args[0] for call in smtp.return_value.sendmail.call_args_list],
                         [recipients[4], recipients[5]])
        self.assertEqual([call.args[0] for call in second.add_flags.call_args_list], [4, 4, 5, 5])
        for call in second.search.call_args_list:
            self.assertIn('3:*', call.args[0])

    def test_late_read_challenge_does_not_depend_on_subject_index(self):
        auth = self._mail_authenticator()
        inbox = _inbox(messages={3: (b'Unrelated', 'other@example.invalid'),
                                 4: (b'ACME: test', 'Recipient <offline@example.invalid>')})
        challenge = mock.Mock(domain='offline@example.invalid')
        challenge.challb.chall.from_addr = 'test@acme.invalid'
        with mock.patch.object(imap.imapclient, 'IMAPClient', return_value=inbox), \
                mock.patch.object(imap, 'SMTP') as smtp, mock.patch.object(imap, 'display_util') as display, \
                mock.patch.object(imap.castle.utils, 'ChallengeFromSubject', return_value=('answer', 'reply')), \
                mock.patch.object(imap, 'time') as clock:
            clock.monotonic.return_value = 0

            def search(terms):
                if 'UNSEEN' in terms or 'SUBJECT' in terms:
                    return []
                return [3, 4] if clock.monotonic.return_value >= 595 else [3]

            def wait(timeout):
                clock.monotonic.return_value += timeout

            inbox.search.side_effect = search
            inbox.idle_check.side_effect = wait
            auth.prepare()
            self.assertEqual(auth.perform([challenge]), ['answer'])
            auth.cleanup([challenge])
        self.assertIn('10 minutes', display.notification.call_args_list[0].args[0])
        self.assertEqual([c.args[0] for c in inbox.fetch.call_args_list if c.args[1] == ['BODY.PEEK[]']], [4])
        smtp.return_value.sendmail.assert_called_once()
        self.assertEqual(smtp.return_value.sendmail.call_args.args[0], challenge.domain)

    def test_replaced_inbox_cannot_reuse_the_old_uid_boundary(self):
        auth = self._mail_authenticator()
        first, second = _inbox(), _inbox(next_uid=30, validity=10)
        first.idle_check.side_effect = imap.imaplib.IMAP4.abort('disconnected')
        challenge = mock.Mock(domain='offline@example.invalid')
        with mock.patch.object(imap.imapclient, 'IMAPClient', side_effect=[first, second]), \
                mock.patch.object(imap, 'SMTP') as smtp, mock.patch.object(imap, 'display_util'):
            auth.prepare()
            with self.assertRaisesRegex(imap.errors.AuthorizationError, 'INBOX'):
                auth.perform([challenge])
            auth.cleanup([challenge])
        second.search.assert_not_called()
        smtp.return_value.sendmail.assert_not_called()

    def test_only_historical_mail_times_out_after_ten_minutes_without_a_response(self):
        auth = self._mail_authenticator()
        inbox = _inbox()
        inbox.search.return_value = [2]
        with mock.patch.object(imap.imapclient, 'IMAPClient', return_value=inbox), \
                mock.patch.object(imap, 'SMTP') as smtp, mock.patch.object(imap, 'display_util'), \
                mock.patch.object(imap, 'time') as clock:
            clock.monotonic.return_value = 0

            def wait(timeout):
                clock.monotonic.return_value += timeout

            inbox.idle_check.side_effect = wait
            auth.prepare()
            with self.assertRaisesRegex(imap.errors.AuthorizationError, '10 minutes.*Spam'):
                auth.perform([mock.Mock(domain='offline@example.invalid')])
            auth.cleanup([])
        self.assertEqual(clock.monotonic.return_value, 600)
        inbox.fetch.assert_not_called()
        inbox.add_flags.assert_not_called()
        smtp.return_value.sendmail.assert_not_called()

    def test_recipient_mismatch_is_reported_without_exposing_mail(self):
        auth = self._mail_authenticator()
        inbox = _inbox(messages={3: (b'ACME: private-subject', 'offline@example.invalid, other@example.invalid')})
        inbox.search.return_value = [3]
        challenge = mock.Mock(domain='offline@example.invalid')
        challenge.challb.chall.from_addr = 'test@acme.invalid'
        with mock.patch.object(imap.imapclient, 'IMAPClient', return_value=inbox), \
                mock.patch.object(imap, 'SMTP') as smtp, mock.patch.object(imap, 'display_util'), \
                mock.patch.object(imap, 'time') as clock:
            clock.monotonic.side_effect = [0, 601]
            auth.prepare()
            with self.assertRaisesRegex(imap.errors.AuthorizationError, 'sender or recipient') as caught:
                auth.perform([challenge])
            auth.cleanup([challenge])
        self.assertNotIn('@', str(caught.exception))
        self.assertNotIn('private-subject', str(caught.exception))
        inbox.add_flags.assert_not_called()
        smtp.return_value.sendmail.assert_not_called()

    def test_imap_reconnects_only_after_a_drop_or_cleanup(self):
        auth = self._mail_authenticator()
        first, second, third = _inbox(), _inbox(), _inbox()
        first.idle_check.side_effect = imap.imaplib.IMAP4.abort('disconnected')
        second.idle_check.side_effect = ssl.SSLEOFError('another disconnect')
        challenge = mock.Mock(domain='offline@example.invalid')
        with mock.patch.object(imap.imapclient, 'IMAPClient',
                               side_effect=[first, second, ssl.SSLEOFError('private diagnostic'), third]) as connect, \
                mock.patch.object(imap, 'SMTP') as smtp, mock.patch.object(imap, 'display_util'):
            auth.prepare()
            with self.assertRaisesRegex(imap.errors.AuthorizationError, 'IMAP.*TLS') as caught:
                auth.perform([challenge])
            self.assertNotIn('private diagnostic', str(caught.exception))
            first.idle_check.assert_called_once()
            second.idle_check.assert_called_once()
            self.assertIn('3:*', second.search.call_args.args[0])
            self.assertEqual(connect.call_count, 3)
            smtp.assert_called_once()
            auth.cleanup([challenge])
            smtp.return_value.quit.assert_called_once()
            with mock.patch.object(auth, '_perform_emailreply00', return_value='answer'):
                self.assertEqual(auth.perform([challenge]), ['answer'])
            third.login.assert_called_once()
            self.assertEqual(smtp.call_count, 2)
            auth.cleanup([challenge])

    def test_dry_run_uses_memory_only_and_failed_request_rolls_back(self):
        self.args.dry_run = True
        with credentials.for_request(self.args, self.renewal_dir) as reference:
            self.assertEqual(credentials.passphrase(reference), self.args.passphrase)
        self.backend.assert_not_called()
        self.args.dry_run = False
        with self.assertRaisesRegex(RuntimeError, 'cancelled'):
            with credentials.for_request(self.args, self.renewal_dir):
                raise RuntimeError('cancelled')
        self.assertFalse(self.store.entries)

    def test_unavailable_store_stops_before_issuance_without_native_diagnostics(self):
        self.backend.side_effect = RuntimeError('private diagnostic')
        config = mock.Mock(renewal_configs_dir=str(self.renewal_dir))
        with mock.patch.object(client, '_request_cert') as request, \
                self.assertRaises(credentials.CredentialError) as caught:
            client.request_cert(self.args, config)
        self.assertNotIn('private diagnostic', str(caught.exception))
        request.assert_not_called()

    def test_no_secrets_requires_no_store(self):
        self.args.imap = False
        self.args.no_passphrase = True
        with credentials.for_request(self.args, self.renewal_dir) as reference:
            self.assertIsNone(reference)
        self.backend.assert_not_called()

    def test_opt_in_migration_and_smtp_fallback(self):
        self.path.write_text('[renewalparams]\nauthenticator = castle-imap\ninstaller = castle-installer\n'
                             'castle_imap_host = mail.invalid\ncastle_imap_ssl = True\n'
                             'castle_imap_smtp_host = send.invalid\ncastle_imap_login = mail-login\n'
                             'castle_imap_password = " secret% "\ncastle_installer_passphrase = pfx-secret\n')
        original = self.path.read_bytes()
        with self.assertRaises(credentials.CredentialError):
            credentials.require_protected(self.path)
        self.backend.assert_not_called()
        with mock.patch.object(os, 'replace', side_effect=OSError('private diagnostic')), \
                self.assertRaises(credentials.CredentialError):
            credentials.protect_file(self.root, 'offline')
        self.assertEqual(self.path.read_bytes(), original)
        self.assertFalse(self.store.entries)
        credentials.protect_file(self.root, 'offline')
        credentials.require_protected(self.path)
        self.assertNotIn('secret', self.path.read_text())
        params = configobj.ConfigObj(str(self.path), encoding='utf-8')['renewalparams']
        auth = imap.Authenticator(self.restore(params), 'castle-imap')
        with mock.patch.object(imap.imapclient, 'IMAPClient', return_value=_inbox()) as conn, \
                mock.patch.object(imap, 'SMTP') as smtp:
            auth.prepare()
            smtp.return_value.login.assert_called_once_with('mail-login', ' secret% ')
        with self.assertRaises(credentials.CredentialError):
            credentials.protect_file(self.root, 'offline')
        self.assertEqual(len(self.store.entries), 1)
