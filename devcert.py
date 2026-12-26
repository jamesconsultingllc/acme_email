#!/usr/bin/env python3
"""Trusted TLS certificates for local development, signed by a CA of your own."""

import argparse
import getpass
import shlex
import sys

from certbot_castle.devca import MAX_DAYS, DevCA, DevCAError


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ca-dir', help='Directory of the development CA (default: a per-user directory)')
    commands = parser.add_subparsers(dest='command', metavar='command')
    commands.required = True
    create = commands.add_parser('create', help='Create or renew a certificate')
    create.add_argument('names', nargs='+', metavar='name',
                        help='Host name, wildcard or IP address, such as localhost, *.myapp.test or 127.0.0.1')
    create.add_argument('--days', type=int, default=MAX_DAYS,
                        help='Lifetime in days (default and maximum: %(default)s)')
    create.add_argument('--pfx-passphrase', action='store_true',
                        help='Ask for a passphrase to protect the .pfx with')
    commands.add_parser('list', help='List certificates')
    delete = commands.add_parser('delete', help='Delete a certificate and its key')
    delete.add_argument('id', help='Certificate id, as shown by list')
    commands.add_parser('trust', help='Create the CA if needed and trust it on this computer')
    commands.add_parser('untrust', help='Stop trusting the CA on this computer')
    return parser.parse_args()


def ask_passphrase():
    passphrase = getpass.getpass('Passphrase for the .pfx: ')
    if not passphrase:
        raise DevCAError('The passphrase is empty.')
    if passphrase != getpass.getpass('Repeat passphrase: '):
        raise DevCAError('The passphrases do not match.')
    return passphrase


def run(args):
    ca = DevCA(args.ca_dir)
    if args.command == 'create':
        passphrase = ask_passphrase() if args.pfx_passphrase else None
        cert = ca.issue(args.names, days=args.days, passphrase=passphrase)
        print('Certificate for %s, valid until %s' % (', '.join(cert['names']), cert['not_after'][:10]))
        print('  Certificate: %s' % cert['cert_path'])
        print('  Private key: %s' % cert['key_path'])
        print('  PFX:         %s' % cert['pfx_path'])
        if not ca.is_trusted():
            print('This computer does not trust the development CA yet. Run: devcert.py trust')
    elif args.command == 'list':
        certs = ca.list()
        if not certs:
            print('No development certificates in %s' % ca.dir)
        for cert in certs:
            print('%s  [%s until %s]  %s' % (cert['id'], cert['status'],
                                             (cert.get('not_after') or '?')[:10], ', '.join(cert['names'])))
    elif args.command == 'delete':
        ca.delete(args.id)
        print('Deleted %s' % args.id)
    else:
        trusted = args.command == 'trust'
        if not trusted and not ca.exists():
            raise DevCAError('There is no development CA in %s.' % ca.dir)
        if trusted:
            ca.ensure_root()
        for command in ca.trust_commands(remove=not trusted):
            print('$ ' + ' '.join(shlex.quote(part) for part in command))
        problems = ca.set_trust(trusted)[1]
        print('The development CA is %s on this computer. Restart open browsers.'
              % ('trusted' if trusted else 'no longer trusted'))
        if problems:
            raise DevCAError('\n'.join(problems))


def main():
    try:
        run(parse_args())
    except DevCAError as e:
        print('Error: %s' % e, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
