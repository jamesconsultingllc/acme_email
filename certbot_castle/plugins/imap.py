import logging
import abc
import time

logging.basicConfig(
    format='%(asctime)s - %(levelname)s: %(message)s',
    level=logging.DEBUG
)

from certbot import interfaces
from certbot import errors
from certbot.plugins import common
from certbot.display import util as display_util

from certbot_castle import challenge, credentials

import imapclient, imaplib
from smtplib import SMTP, SMTP_SSL, SMTPServerDisconnected
import ssl, email


from email.message import EmailMessage
from email import policy

from . import castle

logger = logging.getLogger(__name__)
# IMAPClient debug logs include the authenticated user and wire traffic.
logging.getLogger('imapclient').setLevel(logging.WARNING)

_CHALLENGE_WAIT_MINUTES = 10


class Authenticator(common.Plugin, interfaces.Authenticator, metaclass=abc.ABCMeta):

    description = "Automatic S/MIME challenge by using IMAP integration"

    def _connect_imap(self, context, *, recovering=False):
        try:
            self.imap = imapclient.IMAPClient(
                self.conf('host'),
                port=self.conf('port'),
                use_uid=True,
                ssl=True if self.conf('ssl') else False,
                ssl_context=context
            )
        except ssl.SSLEOFError:
            raise errors.AuthorizationError(
                'The IMAP server closed the TLS connection before sign-in. '
                'Check the IMAP server, port and SSL setting, then try again.') from None
        try:
            self.imap.login(self._mail['login'], self._mail['password'])
        except (imapclient.exceptions.IMAPClientError, imaplib.IMAP4.error, OSError, ValueError):
            raise errors.AuthorizationError('IMAP sign-in failed. Check the mailbox credentials.') from None
        inbox = self.imap.select_folder('INBOX')
        if b'IDLE' not in self.imap.capabilities():
            raise errors.AuthorizationError('IMAP server does not support IDLE. Cannot continue.')
        # SELECT precedes the order. Preserve its boundary across disconnects,
        # even if the challenge arrived before we could enter IDLE.
        if recovering:
            if inbox.get(b'UIDVALIDITY') != self._uid_validity:
                raise errors.AuthorizationError('IMAP INBOX changed during the request. Please try again.')
        else:
            if not inbox.get(b'UIDNEXT') or not inbox.get(b'UIDVALIDITY'):
                raise errors.AuthorizationError('IMAP server did not provide stable INBOX message IDs.')
            self._first_uid = inbox[b'UIDNEXT']
            self._uid_validity = inbox[b'UIDVALIDITY']

    def _connect_smtp(self, context):
        method = self.conf('smtp-method')
        smtp_server = self.conf('smtp-host') if self.conf('smtp-host') else self.conf('host')
        port = self.conf('smtp-port') if self.conf('smtp-port') else self.conf('port')
        login = self._mail['smtp_login'] or self._mail['login']
        password = self._mail['smtp_password'] or self._mail['password']
        if (method == 'STARTTLS'):
            port = port if port else 587
            self.smtp = SMTP(smtp_server,port=port)
            self.smtp.ehlo()
            self.smtp.starttls(context=context) # Secure the connection
            self.smtp.ehlo() # Can be omitted
        elif (method == 'SSL'):
            port = port if port else 465
            self.smtp = SMTP_SSL(smtp_server,port=port,context=context)
        else:
            port = port if port else 25
            self.smtp = SMTP(smtp_server,port=port)
        try:
            self.smtp.login(login, password)
        except (OSError, ValueError):
            raise errors.AuthorizationError('SMTP sign-in failed. Check the mailbox credentials.') from None

    def __init__(self, *args, **kwargs):
        super(Authenticator, self).__init__(*args, **kwargs)
        self.imap = None
        self.smtp = None

    @classmethod
    def add_parser_arguments(cls, add):
        add('credential-id', help='OS credential store reference for the mailbox')
        add('host',help='IMAP server host')
        add('port',help='IMAP server port')
        add('ssl',help='IMAP SSL',action='store_true')
        add('no-verify-ssl',help='skip the SSL/TLS certificate verification',action='store_true')

        add('smtp-method',help='SMTP method {STARTTLS,SSL,plain}',choices= ['STARTTLS','SSL','plain'])
        add('smtp-host',help='IMAP server host')
        add('smtp-port',help='IMAP server port')

    def more_info(self):  # pylint: disable=missing-function-docstring
        return("This authenticator performs an interactive email-reply-00 challenge. "
               "It configures an IMAP and SMTP e-mail clients to receive and answer ACME challenges. ")

    def prepare(self):  # pylint: disable=missing-function-docstring
        if self.conf('credential-id') is None and self.config.authenticator != self.name:
            raise errors.NoInstallationError('No CASTLE mailbox configured.')
        self._mail = credentials.mailbox(self.conf)
        context = ssl.create_default_context()
        if self.conf('no_verify_ssl'):
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        self._imap_ssl_context = context
        try:
            self._connect_imap(context)
            self._connect_smtp(context)
        except (errors.Error, imaplib.IMAP4.error, OSError):
            self.cleanup([])
            raise

    def get_chall_pref(self, domain):
        # pylint: disable=unused-argument,missing-function-docstring
        return [challenge.EmailReply00]

    def perform(self, achalls):  # pylint: disable=missing-function-docstring
        # Each lineage has its own plugin and prepared mail connections.
        if self.imap is None or self.smtp is None:
            self.prepare()
        return [self._perform_emailreply00(achall) for achall in achalls]

    def _wait_for_mail(self, timeout):
        try:
            self.imap.idle()
        except imaplib.IMAP4.abort:
            raise
        except imapclient.exceptions.IMAPClientError:
            # IMAPClient rejects unsolicited FETCH/EXISTS before the IDLE
            # continuation. Drain to the continuation, not past a tagged failure.
            raw = self.imap._imap
            while raw.tagged_commands[self.imap._idle_tag] is None:
                if raw._get_response() is None:
                    break
            else:
                raise
        else:
            self.imap.idle_check(timeout=timeout)
        self.imap.idle_done()

    def _new_challenge_mail(self, examined):
        # A range ending in * can include the last older UID. A mail app may
        # already have marked the new challenge read before we see it.
        uids = self.imap.search(['UID', f'{self._first_uid}:*', 'UNDELETED'])
        pending = [uid for uid in uids if uid >= self._first_uid and uid not in examined]
        if not pending:
            return

        # Avoid relying on the server's subject index or fetching unrelated bodies.
        headers = self.imap.fetch(pending, ['BODY.PEEK[HEADER.FIELDS (SUBJECT)]'])
        for uid in sorted(pending, reverse=True):
            fields = headers.get(uid, {})
            header = fields.get(b'BODY[HEADER.FIELDS (SUBJECT)]', fields.get(b'BODY[HEADER.FIELDS ("SUBJECT")]'))
            if header is None:
                continue
            subject = email.message_from_bytes(header, policy=policy.default).get('Subject', '')
            if not subject.startswith('ACME: '):
                examined.add(uid)
                continue
            body = self.imap.fetch(uid, ['BODY.PEEK[]']).get(uid, {}).get(b'BODY[]')
            if body is not None:
                examined.add(uid)
                yield uid, email.message_from_bytes(body, _class=EmailMessage, policy=policy.default)

    def _challenge_messages(self):
        deadline = time.monotonic() + _CHALLENGE_WAIT_MINUTES * 60
        examined = set()
        reconnects = 0
        while True:
            try:
                # EXISTS is a mailbox count, not a message ID. Use IDLE only
                # to wake up; a UID search also covers arrivals during DONE.
                yield from self._new_challenge_mail(examined)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return
                self._wait_for_mail(min(5, remaining))
            except (imaplib.IMAP4.abort, OSError):
                self._discard_imap()
                if reconnects >= 2 or time.monotonic() >= deadline:
                    raise errors.AuthorizationError('IMAP connection repeatedly dropped. Please try again.') from None
                logger.warning("IMAP connection dropped. Reconnecting...")
                reconnects += 1
                self._connect_imap(self._imap_ssl_context, recovering=True)

    def _perform_emailreply00(self, achall):
        display_util.notification(
            f'Waiting up to {_CHALLENGE_WAIT_MINUTES} minutes for a new ACME challenge email in INBOX. '
            'The app will reply automatically. If the new challenge lands in Spam or Junk, move it to INBOX.',
            pause=False)
        address_mismatch = False
        for uid, msg in self._challenge_messages():
            if not msg.get('Subject'):
                continue
            try:
                response, body = castle.utils.ProcessEmailChallenge(msg, achall)
            except castle.utils.BadSubject:
                continue
            except (castle.utils.FromAddressMismatch, castle.utils.ReceiptAddressMismatch):
                address_mismatch = True
                continue
            except castle.exception.Error as exc:
                raise errors.AuthorizationError(str(exc)) from None
            to = msg.get('Reply-To', msg['From'])
            me = achall.domain
            message = 'From: {}\n'.format(me)
            message += 'To: {}\n'.format(to)
            message += 'In-Reply-To: {}\n'.format(msg['Message-ID'])
            message += 'Subject: Re: {}\n\n'.format(msg['Subject'])
            message += body
            try:
                self.smtp.sendmail(me, to, message)
            except (SMTPServerDisconnected, OSError):
                logger.warning("SMTP connection dropped. Reconnecting...")
                self._connect_smtp(self._imap_ssl_context)
                self.smtp.sendmail(me, to, message)

            self.imap.add_flags(uid, imapclient.SEEN)
            self.imap.add_flags(uid, imapclient.DELETED)
            display_util.notification('The ACME response has been sent successfully!', pause=False)
            return response
        if address_mismatch:
            raise errors.AuthorizationError(
                f'No matching challenge after {_CHALLENGE_WAIT_MINUTES} minutes. A new ACME email had a different '
                'sender or recipient. Check the requested address and IMAP mailbox.')
        raise errors.AuthorizationError(
            f'No matching ACME challenge email found in INBOX after {_CHALLENGE_WAIT_MINUTES} minutes. '
            'Check Spam, Junk and any mail rules that move new messages.')

    def _discard_imap(self):
        try:
            self.imap.shutdown()
        except OSError:
            logger.debug("IMAP connection already closed.")
        self.imap = None

    def cleanup(self, achalls):  # pylint: disable=missing-function-docstring
        if self.imap is not None:
            try:
                self.imap.logout()
            except (imaplib.IMAP4.error, OSError):
                self._discard_imap()
            self.imap = None
        if self.smtp is not None:
            try:
                self.smtp.quit()
            except OSError:
                logger.debug("SMTP connection already closed.")
            self.smtp = None
