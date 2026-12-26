"""Stand-in for cli.py so the GUI can be tested without an ACME server."""
import getpass
import os

from certbot import errors
from certbot._internal.display import obj as display_obj
from certbot.display import util as display_util


def process_args(args):
    pass


def main(args, displayer=None):
    display_obj.set_display(displayer)
    if args.command == 'revoke' and args.reason == 'keycompromise':
        with open(os.path.join(args.private_dir, 'key.pem'), 'w', encoding='utf-8') as f:
            f.write('secret')
        getpass.getpass(args.private_dir)  # waits, until it is cancelled
    if args.command == 'revoke':
        display_util.notify('Revoked %s' % args.cert_path)
        return
    display_util.notification('Challenge sent to %s' % args.email[0], pause=False)
    _, subject = display_util.input_text('Subject: ', force_interactive=True)
    secret = getpass.getpass('Enter passphrase: ')
    print('\n-----BEGIN ACME RESPONSE-----\n'
          '%s|%s\n'
          '-----END ACME RESPONSE-----\n' % (subject, secret))
    if args.dry_run:
        raise errors.Error('Simulated failure')
