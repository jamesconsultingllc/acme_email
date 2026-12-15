"""Keep renewal secrets out of Certbot options, files and diagnostics."""

import json
import os
import re
import secrets
import sys
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

import configobj
from certbot import errors, util
from certbot._internal import lock
from certbot.compat import filesystem


class CredentialError(errors.Error):
    """Safe to display; never include provider exceptions or credential values."""


class StoreUnavailable(CredentialError):
    """The OS store, rather than a particular entry, could not be accessed."""


MAIL_ID = 'castle_imap_credential_id'
PFX_ID = 'castle_installer_credential_id'
MAIL_FIELDS = ('login', 'password', 'smtp_login', 'smtp_password')
LEGACY_FIELDS = frozenset('castle_imap_' + name for name in MAIL_FIELDS) | {
    'castle_installer_passphrase'}
_ACCOUNT = 'renewal'
_UNAVAILABLE = ('Cannot access the OS credential store. Unlock Windows Credential Manager, '
                'macOS Keychain or Linux Secret Service and try again.')
_MISSING = ('The saved credentials are missing or invalid. Use the original OS account '
            'and unlock its credential store, or request a certificate with new credentials.')
_temporary = ContextVar('castle_dry_run_credentials', default=None)


def _backend():
    # Never use automatic backend discovery: it may select a file or null backend.
    if sys.platform == 'win32':
        from keyring.backends.Windows import WinVaultKeyring
        store = WinVaultKeyring()
        store.persist = 'local machine'
        return store
    if sys.platform == 'darwin':
        from keyring.backends.macOS import Keyring
    elif sys.platform.startswith('linux'):
        from keyring.backends.SecretService import Keyring
    else:
        raise StoreUnavailable('This platform has no supported OS credential store.')
    return Keyring()


def _service(reference):
    if not isinstance(reference, str) or not re.fullmatch('[0-9a-f]{32}', reference):
        raise CredentialError(_MISSING)
    return 'ACME Email/' + reference


def _access(operation, reference, *values):
    service = _service(reference)
    try:
        return getattr(_backend(), operation)(service, _ACCOUNT, *values)
    except CredentialError:
        raise
    except Exception:
        # Native adapters raise different OS, D-Bus and keychain errors, some containing input.
        raise StoreUnavailable(_UNAVAILABLE) from None


def _load(reference):
    temporary = _temporary.get()
    if temporary and temporary[0] == reference:
        return temporary[1]
    value = _access('get_password', reference)
    try:
        record = json.loads(value)
    except (TypeError, ValueError):
        raise CredentialError(_MISSING) from None
    if not isinstance(record, dict):
        raise CredentialError(_MISSING)
    return record


def _save(record):
    reference = secrets.token_hex(16)
    _access('set_password', reference, json.dumps(record))
    try:
        if _load(reference) != record:
            raise CredentialError(_MISSING)
    except CredentialError:
        _access('delete_password', reference)
        raise
    return reference


def _mail_settings(get):
    # Bind the saved login to its original destinations, including transport settings.
    return {key: get(key) or None for key in (
        'host', 'port', 'smtp_host', 'smtp_port', 'smtp_method')} | {
            'ssl': bool(get('ssl')), 'no_verify_ssl': bool(get('no_verify_ssl'))}


def _valid_mail(mail):
    return (isinstance(mail, dict) and bool(mail.get('login')) and bool(mail.get('password'))
            and all(key in mail and (mail[key] is None or isinstance(mail[key], str)) for key in MAIL_FIELDS))


def _mail_record(get):
    mail = {key: get(key) for key in MAIL_FIELDS}
    if not _valid_mail(mail) or not get('host'):
        raise CredentialError('The mailbox credentials are incomplete. Enter them again.')
    mail['settings'] = _mail_settings(get)
    return mail


def mailbox(conf):
    mail = _load(conf('credential-id')).get('mail')
    if not _valid_mail(mail):
        raise CredentialError(_MISSING)
    if mail.get('settings') != _mail_settings(conf):
        raise CredentialError('The mail server settings changed. Enter your mailbox credentials again.')
    return mail


def passphrase(reference):
    value = _load(reference).get('passphrase')
    if not isinstance(value, str) or not value:
        raise CredentialError(_MISSING)
    return value


@contextmanager
def for_request(args, renewal_dir):
    """Verify storage before contacting the CA. Dry runs need only process memory."""
    record = {}
    if args.imap:
        record['mail'] = _mail_record(vars(args).get)
    if args.passphrase and not args.no_passphrase:
        record['passphrase'] = args.passphrase
    if not record:
        yield None
    elif args.dry_run:
        reference = secrets.token_hex(16)
        token = _temporary.set((reference, record))
        try:
            yield reference
        finally:
            _temporary.reset(token)
    else:
        reference = _save(record)
        try:
            yield reference
        except BaseException:
            # A deployment error can occur after Certbot has already saved the lineage.
            directory = Path(renewal_dir)
            if not directory.exists() or not any(
                    reference.encode('ascii') in path.read_bytes()
                    for path in directory.iterdir() if path.suffix == '.conf'):
                _access('delete_password', reference)
            raise


def _read(path):
    try:
        return configobj.ConfigObj(str(path), encoding='utf-8', interpolation=False, file_error=True)
    except (OSError, ValueError, configobj.ConfigObjError):
        raise CredentialError('Cannot read the renewal settings safely.') from None


def renewal_params(path):
    params = _read(path).get('renewalparams', {})
    if not isinstance(params, dict) or any(not isinstance(params.get(key, ''), str)
                                           for key in ('authenticator', 'installer', 'server')):
        raise CredentialError('Invalid renewal settings.')
    return params


def require_protected(path):
    params = renewal_params(path)
    if LEGACY_FIELDS.intersection(params):
        raise CredentialError('This certificate has plaintext renewal credentials. '
                              'Choose Protect saved credentials in the GUI before renewing or copying it.')
    for key in (MAIL_ID, PFX_ID):
        if key in params:
            _service(params[key])


def protect_file(config_dir, name):
    """Explicit, local-only conversion of one existing renewal file, never on startup."""
    root = Path(config_dir).resolve() / 'renewal'
    if not name or Path(name).name != name or root.resolve() != root:
        raise CredentialError('Invalid certificate folder or name.')
    path = root / (name + '.conf')
    if path.is_symlink() or path.resolve().parent != root or not path.is_file():
        raise CredentialError('Choose a regular renewal file in the certificate folder.')
    try:
        guard = lock.lock_dir(str(root.parent))
    except (OSError, errors.LockError):
        raise CredentialError('Cannot lock the certificate folder. Close other Certbot jobs and retry.') from None
    try:
        _protect(path)
    finally:
        guard.release()


def _protect(path):
    conf = _read(path)
    params = conf.get('renewalparams', {})
    if not isinstance(params, dict):
        raise CredentialError('Invalid renewal settings.')
    if not LEGACY_FIELDS.intersection(params) or MAIL_ID in params or PFX_ID in params:
        raise CredentialError('No unprotected credentials to move, or the file mixes storage formats.')
    record = {}
    if any('castle_imap_' + key in params for key in MAIL_FIELDS):
        def get(key):
            value = params.get('castle_imap_' + key)
            if key in ('ssl', 'no_verify_ssl'):
                return value == 'True'
            return value
        if params.get('authenticator') != 'castle-imap':
            raise CredentialError('Unexpected authenticator in the renewal settings.')
        record['mail'] = _mail_record(get)
    if 'castle_installer_passphrase' in params:
        if (not params['castle_installer_passphrase'] or params.get('installer') != 'castle-installer'
                or params.get('castle_installer_no_passphrase') == 'True'):
            raise CredentialError('Unexpected passphrase settings in the renewal file.')
        record['passphrase'] = params['castle_installer_passphrase']
    if any(not isinstance(params[key], str) for key in LEGACY_FIELDS.intersection(params)):
        raise CredentialError('Unexpected credential format. The renewal file was not changed.')
    for key in LEGACY_FIELDS.intersection(params):
        del params[key]
    reference = _save(record)
    temporary = None
    try:
        if 'mail' in record:
            params[MAIL_ID] = reference
        if 'passphrase' in record:
            params[PFX_ID] = reference
        stream, temporary = util.unique_file(str(path) + '.tmp', 0o600, 'wb')
        with stream:
            conf.write(outfile=stream)
        filesystem.copy_ownership_and_mode(str(path), temporary, copy_user=False, copy_group=False)
        os.replace(temporary, path)
    except (OSError, ValueError, configobj.ConfigObjError):
        _access('delete_password', reference)
        raise CredentialError('Cannot update the renewal file. The original file was kept.') from None
    finally:
        if temporary:
            Path(temporary).unlink(missing_ok=True)
