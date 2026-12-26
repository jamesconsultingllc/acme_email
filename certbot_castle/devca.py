"""Local certificate authority for development TLS certificates.

This is independent of the S/MIME client: nothing here talks to an ACME
server. A root certificate is created once per user and trusted on this
computer; it then signs certificates for any host name, including names no
public CA would accept (localhost, 127.0.0.1, myapp.test).

Whoever holds the root key can impersonate any site to a computer that trusts
the root, so the key is kept in a per-user directory and never leaves it.
"""

import base64
import contextlib
import datetime
import getpass
import glob
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CA_YEARS = 10
# Apple platforms reject TLS certificates valid for longer than this.
MAX_DAYS = 825
RENEW_BEFORE_DAYS = 30
LOCK_TIMEOUT = 30  # seconds to wait for another process using the same CA
# In the default directory: names the directory in use, once the CA was moved.
LOCATION_FILE = 'location'
LOCK_FILE = '.lock'
_CONTENTS = ('rootCA-key.pem', 'rootCA.pem', 'certs')

_LABEL = re.compile(r'^(?!-)[a-z0-9_-]{1,63}(?<!-)$')
_CERT_ID = re.compile(r'^[a-z0-9_][a-z0-9._-]*$')
_LINUX_ANCHORS = [
    # directory for extra roots, file name, refresh command
    ('/usr/local/share/ca-certificates', '%s.crt', ['update-ca-certificates']),
    ('/etc/pki/ca-trust/source/anchors', '%s.pem', ['update-ca-trust', 'extract']),
    ('/etc/ca-certificates/trust-source/anchors', '%s.crt', ['trust', 'extract-compat']),
]
_LINUX_BUNDLES = ['/etc/ssl/certs/ca-certificates.crt', '/etc/pki/tls/certs/ca-bundle.crt',
                  '/etc/ssl/cert.pem']


class DevCAError(Exception):
    """The operation cannot be done; the message is shown to the user."""


class MissingFolderError(DevCAError):
    """The CA was moved to a folder that is not there now."""


def default_dir():
    """Per-user directory, so the root key cannot end up in a project checkout."""
    if sys.platform.startswith('win'):
        base = os.environ.get('LOCALAPPDATA') or os.path.expanduser('~')
    elif sys.platform == 'darwin':
        base = os.path.expanduser('~/Library/Application Support')
    else:
        base = os.environ.get('XDG_DATA_HOME') or os.path.expanduser('~/.local/share')
    return os.path.join(base, 'acme-email-devca')


def _now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)


def _utc(cert, attr):
    value = getattr(cert, attr + '_utc', None)
    if value is None:
        value = getattr(cert, attr).replace(tzinfo=datetime.timezone.utc)
    return value


def _write(path, data, mode=0o600):
    """Replace a file atomically; it never exists with wider permissions."""
    fd, temp = tempfile.mkstemp(dir=os.path.dirname(path))  # created 0600
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
        os.chmod(temp, mode)
        os.replace(temp, path)
    except BaseException:
        os.unlink(temp)
        raise


def _create_private(path):
    """Create a directory that only this user, and administrators, can open."""
    if os.name != 'nt':
        os.makedirs(path, mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)
        return
    os.makedirs(path, exist_ok=True)
    # Not mode 0o700: that grants access to the owner, which is the Administrators group
    # when the interface runs elevated. The user's own programs could not read the keys.
    import ntsecuritycon  # with pywin32, which certbot needs on Windows
    import pywintypes
    import win32api
    import win32security
    try:
        token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
        user = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        system, admins = (win32security.ConvertStringSidToSid(sid)
                          for sid in ('S-1-5-18', 'S-1-5-32-544'))
        dacl = win32security.ACL()
        for sid in (user, system, admins):
            dacl.AddAccessAllowedAceEx(
                win32security.ACL_REVISION,
                win32security.OBJECT_INHERIT_ACE | win32security.CONTAINER_INHERIT_ACE,
                ntsecuritycon.FILE_ALL_ACCESS, sid)
        win32security.SetNamedSecurityInfo(
            path, win32security.SE_FILE_OBJECT,
            win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
            None, None, dacl, None)
    except pywintypes.error as e:
        raise DevCAError('Could not make %s private: %s' % (path, e))


def _copy(source, target):
    """Copy a file or directory and check the result."""
    if not os.path.isdir(source):
        shutil.copy2(source, target)
        if _read(source) != _read(target):
            raise OSError('%s was not copied correctly.' % source)
        return
    shutil.copytree(source, target)
    for folder, _, files in os.walk(source):
        for name in files:
            path = os.path.join(folder, name)
            if _read(path) != _read(os.path.join(target, os.path.relpath(path, source))):
                raise OSError('%s was not copied correctly.' % path)


def _remove(path):
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path)
    else:
        os.remove(path)


def _same_path(a, b):
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


def _is_inside(path, folder):
    path, folder = (os.path.normcase(os.path.realpath(p)) for p in (path, folder))
    return path.startswith(folder.rstrip(os.sep) + os.sep)


def try_lock(f):
    """Lock an open file without waiting. The system releases it if the process dies."""
    try:
        if os.name == 'nt':
            import msvcrt
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


def _lock_dir(directory, deadline, create=True):
    """Lock a CA directory. Closing the returned file unlocks it.

    A directory that does not exist is created, or None is returned.
    """
    path = os.path.join(directory, LOCK_FILE)
    while True:
        if not os.path.isdir(directory):
            if not create:
                return None
            _create_private(directory)
        f = None
        try:
            f = open(path, 'a+b')
            # A lock on a file that a move has deleted meanwhile would protect nothing.
            if try_lock(f) and os.path.samestat(os.fstat(f.fileno()), os.stat(path)):
                return f
        except FileNotFoundError:
            pass
        except BaseException:
            if f:
                f.close()
            raise
        if f:
            f.close()
        if time.monotonic() >= deadline:
            raise DevCAError('Another program is using the development CA in %s. '
                             'Try again when it has finished.' % directory)
        time.sleep(0.05)


def _discard(directory, locked):
    """Remove a CA directory that holds nothing but its lock file.

    locked: whether the caller holds the lock. Without it, the file could be the
    lock of another program by now. Windows refuses to delete it in that case, and
    also while the caller has it open, so there this is called again afterwards.
    """
    with contextlib.suppress(OSError):
        if (locked or os.name == 'nt') and os.listdir(directory) == [LOCK_FILE]:
            os.remove(os.path.join(directory, LOCK_FILE))
        os.rmdir(directory)


def _read(path):
    with open(path, 'rb') as f:
        return f.read()


def _key_pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def _cert_pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def parse_names(values):
    """Validate host names and IP addresses and return them normalised."""
    names = []
    for value in values:
        value = str(value).strip()
        if not value:
            continue
        try:
            names.append(str(ipaddress.ip_address(value.strip('[]'))))
            continue
        except ValueError:
            pass
        if '/' in value or ':' in value or '@' in value:
            raise DevCAError('"%s" is not a host name. Enter only the name, without '
                             'https:// or a port.' % value)
        name = value.rstrip('.').lower()
        wildcard = name.startswith('*.')
        host = name[2:] if wildcard else name
        try:
            host = host.encode('ascii').decode('ascii')
        except UnicodeEncodeError:
            try:
                host = host.encode('idna').decode('ascii')
            except UnicodeError:
                raise DevCAError('"%s" is not a valid host name.' % value)
        labels = host.split('.')
        if len(host) > 253 or not all(_LABEL.match(label) for label in labels):
            raise DevCAError('"%s" is not a valid host name.' % value)
        if labels[-1].isdigit():
            raise DevCAError('"%s" is not a valid IP address.' % value)
        if wildcard and len(labels) < 2:
            raise DevCAError('Browsers reject "%s". Use a wildcard with at least two '
                             'labels after it, such as *.myapp.test.' % value)
        names.append(('*.' if wildcard else '') + host)
    names = list(dict.fromkeys(names))
    if not names:
        raise DevCAError('Enter at least one host name or IP address.')
    return names


def _san(name):
    try:
        return x509.IPAddress(ipaddress.ip_address(name))
    except ValueError:
        return x509.DNSName(name)


def _cert_names(cert):
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    return [str(entry.value) for entry in san]


class DevCA:
    def __init__(self, directory=None):
        # Without a directory, every program uses the one that the CA was last moved to.
        self.home = None if directory else os.path.abspath(default_dir())
        self._lock = threading.RLock()
        self._held = False
        self._use(os.path.abspath(directory) if directory else self.home)
        try:
            self._follow()
        except DevCAError:
            pass  # reported when the CA is used

    def _use(self, directory):
        self.dir = directory
        self.root_path = os.path.join(self.dir, 'rootCA.pem')
        self.root_key_path = os.path.join(self.dir, 'rootCA-key.pem')
        self.certs_dir = os.path.join(self.dir, 'certs')
        self.lock_path = os.path.join(self.dir, LOCK_FILE)

    def _located(self):
        """The directory in use now, which another program may have changed."""
        if self.home is None:
            return self.dir
        path = os.path.join(self.home, LOCATION_FILE)
        try:
            located = _read(path).decode('utf-8').strip()
        except FileNotFoundError:
            return self.home
        except (OSError, ValueError) as e:
            raise DevCAError('Could not read %s: %s' % (path, e))
        if not os.path.isabs(located):
            raise DevCAError('%s does not name a folder.' % path)
        return located

    def refresh(self):
        """Follow a move before reading, without waiting for a change in progress.

        Another thread that is changing the CA must keep the folder it has locked.
        """
        if self._lock.acquire(blocking=False):
            try:
                if not self._held:
                    self._follow()
            finally:
                self._lock.release()

    def _follow(self):
        """Call with self._lock held."""
        located = self._located()
        if located != self.dir:
            self._use(located)
        # Every move takes a CA along. The folder alone proves nothing: the place where
        # a drive was mounted can stay behind, empty.
        if self.home not in (None, located) and not self.exists():
            # Never replaced silently: this computer trusts the CA that was there.
            raise MissingFolderError(
                'The development CA was moved to %s, but it cannot be found there now. Connect the '
                'drive it is on. If it is gone, delete %s to start with a new CA.'
                % (located, os.path.join(self.home, LOCATION_FILE)))

    @contextlib.contextmanager
    def exclusive(self):
        """Keep other threads, and other processes such as devcert.py, from changing the CA.

        May be held around several calls that also take it.
        """
        with self._lock:
            if self._held:
                yield
                return
            with self._locked_file():
                self._held = True
                try:
                    yield  # closing the file releases the lock
                finally:
                    self._held = False

    @contextlib.contextmanager
    def pinned(self):
        """Yield the folder of the CA, which stays there during the block."""
        with contextlib.ExitStack() as stack:
            stack.enter_context(self._lock)
            # A folder that is missing cannot be moved, so it needs no lock.
            with contextlib.suppress(MissingFolderError):
                stack.enter_context(self.exclusive())
            yield self.dir

    def _locked_file(self):
        deadline = time.monotonic() + LOCK_TIMEOUT
        while True:
            self._follow()
            # A folder that the CA was moved to is not created again: if it has gone
            # since the line above, a new CA would replace the one that was there.
            f = _lock_dir(self.dir, deadline, create=self.home in (None, self.dir))
            if f is None:
                continue
            locked = self.dir
            try:
                self._follow()
                if self.dir == locked:
                    return f
            except BaseException:
                f.close()
                raise
            f.close()  # it was moved while this waited

    # -- location ------------------------------------------------------
    def move(self, target):
        """Move the CA and its certificates to a new or empty folder.

        Every program that uses the default CA finds it there from then on.
        Returns a message when the old copy could not be deleted.
        """
        if self.home is None:
            raise DevCAError('The folder was chosen with --ca-dir, so it cannot be changed here.')
        target = self.home if _same_path(target, self.home) else os.path.abspath(target)
        with self._lock:
            if self._held:
                # The caller would go on with only the old folder locked.
                raise RuntimeError('move() cannot be called inside exclusive().')
            return self._move(target)

    def _move(self, target):
        """Call with self._lock held."""
        with self.exclusive():
            old = self.dir
            if _same_path(target, old):
                raise DevCAError('The development certificates are already in %s.' % old)
            if _is_inside(target, old) or _is_inside(old, target):
                raise DevCAError('Choose a folder that is neither inside %s nor contains it.' % old)
            self._check_empty(target)
            self._ensure_root()  # see _follow()
            existed = os.path.isdir(target)
            try:
                # Locked until the move is done or undone, so that no other program can
                # create a CA there meanwhile, and only files made here are removed.
                with _lock_dir(target, time.monotonic() + LOCK_TIMEOUT):
                    try:
                        self._check_empty(target)
                        _create_private(target)
                        left = self._move_contents(old, target)
                    except BaseException:
                        if not existed:
                            _discard(target, locked=True)
                        raise
                    self._use(target)
            except (OSError, DevCAError) as e:
                if not existed:
                    _discard(target, locked=False)
                if isinstance(e, DevCAError):
                    raise
                raise DevCAError('Could not move the development certificates to %s: %s' % (target, e))
            if old != self.home:
                _discard(old, locked=True)
        if old != self.home:
            _discard(old, locked=False)
        if left:
            return ('The development certificates were moved, but the old copy in %s could not be '
                    'deleted completely. Delete these yourself: %s.' % (old, ', '.join(left)))
        return None

    def _check_empty(self, target):
        taken = os.listdir(target) if os.path.isdir(target) else []
        if target == self.home:  # the location file stays there
            taken = [name for name in taken if name in _CONTENTS]
        if any(name != LOCK_FILE for name in taken):
            raise DevCAError('%s is not empty. Choose another folder.' % target)

    def _move_contents(self, old, target):
        """Call with both folders locked. Returns the names that are still in the old one."""
        location = os.path.join(self.home, LOCATION_FILE)
        names = [name for name in _CONTENTS if os.path.lexists(os.path.join(old, name))]
        copied = []
        try:
            for name in names:
                copied.append(os.path.join(target, name))
                _copy(os.path.join(old, name), copied[-1])
            if target == self.home:
                os.remove(location)
            else:
                os.makedirs(self.home, exist_ok=True)
                _write(location, target.encode('utf-8'))
        except BaseException:
            for path in copied:
                with contextlib.suppress(OSError):
                    _remove(path)
            raise
        left = []
        for name in names:
            try:
                _remove(os.path.join(old, name))
            except OSError:
                left.append(name)
        return left

    # -- root ----------------------------------------------------------
    def exists(self):
        return os.path.isfile(self.root_path)

    def root(self):
        """The root certificate, or None before the first use."""
        if not self.exists():
            return None
        return x509.load_pem_x509_certificate(_read(self.root_path))

    def ensure_root(self):
        with self.exclusive():
            return self._ensure_root()

    def _ensure_root(self):
        """Call inside exclusive()."""
        has_cert, has_key = self.exists(), os.path.isfile(self.root_key_path)
        if has_cert != has_key:
            # Silently replacing half a CA would orphan the trusted root.
            raise DevCAError('The development CA in %s is incomplete: %s is missing.' % (
                self.dir, os.path.basename(self.root_key_path if has_cert else self.root_path)))
        if has_cert:
            return self.root()

        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        owner = '%s@%s' % (getpass.getuser(), socket.gethostname())
        name = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'ACME Email development CA'),
            x509.NameAttribute(NameOID.COMMON_NAME, ('Development CA %s' % owner)[:64]),
        ])
        now = _now()
        ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
        cert = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=365 * CA_YEARS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(ski, critical=False)
            .sign(key, hashes.SHA256()))
        _write(self.root_key_path, _key_pem(key))
        _write(self.root_path, _cert_pem(cert), 0o644)
        return cert

    # -- certificates --------------------------------------------------
    def _path(self, cert_id, *parts):
        # Ids arrive from the browser; only plain directory names are allowed.
        if not _CERT_ID.match(cert_id or '') or '..' in cert_id:
            raise DevCAError('No such certificate.')
        return os.path.join(self.certs_dir, cert_id, *parts)

    def _load(self, cert_id):
        try:
            return x509.load_pem_x509_certificate(_read(self._path(cert_id, 'cert.pem')))
        except (OSError, ValueError):
            return None

    def _ids(self):
        if not os.path.isdir(self.certs_dir):
            return []
        return [cert_id for cert_id in sorted(os.listdir(self.certs_dir))
                if _CERT_ID.match(cert_id) and os.path.isdir(os.path.join(self.certs_dir, cert_id))]

    def _pick_id(self, names):
        """Reuse the directory of a certificate for the same names, else a new one."""
        for cert_id in self._ids():
            # The names may be in another order than when the directory was named.
            cert = self._load(cert_id)
            if cert is not None and set(_cert_names(cert)) == set(names):
                return cert_id
        base = re.sub(r'[^a-z0-9._-]', '-', names[0].replace('*', '_wildcard')).lstrip('.-')
        base = base or 'ipv6'
        cert_id, number = base, 1
        while os.path.exists(self._path(cert_id)):
            if self._load(cert_id) is None:  # damaged, so there is nothing to keep
                return cert_id
            number += 1
            cert_id = '%s-%d' % (base, number)
        return cert_id

    def issue(self, names, days=MAX_DAYS, passphrase=None):
        """Create a certificate, or replace the one for the same names."""
        names = parse_names(names)
        if not 1 <= days <= MAX_DAYS:
            raise DevCAError('The lifetime must be between 1 and %d days.' % MAX_DAYS)
        with self.exclusive():
            root = self._ensure_root()
            root_key = serialization.load_pem_private_key(_read(self.root_key_path), password=None)
            now = _now()
            root_end = _utc(root, 'not_valid_after')
            if root_end <= now:
                raise DevCAError('The development CA has expired. Untrust it, delete %s and '
                                 'start again.' % self.dir)
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            cert = (
                x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0][:64])]))
                .issuer_name(root.subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                # A little in the past, for containers and VMs whose clock lags.
                .not_valid_before(now - datetime.timedelta(hours=1))
                .not_valid_after(min(root_end, now + datetime.timedelta(days=days, hours=-1)))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(
                    digital_signature=True, content_commitment=False, key_encipherment=True,
                    data_encipherment=False, key_agreement=False, key_cert_sign=False,
                    crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                               critical=False)
                .add_extension(x509.SubjectAlternativeName([_san(n) for n in names]),
                               critical=False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                               critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    root.public_key()), critical=False)
                .sign(root_key, hashes.SHA256()))

            cert_id = self._pick_id(names)
            # On Windows it takes the permissions of the CA folder; see _create_private.
            os.makedirs(self._path(cert_id), mode=0o777 if os.name == 'nt' else 0o700, exist_ok=True)
            algorithm = (serialization.BestAvailableEncryption(passphrase.encode('utf-8'))
                         if passphrase else serialization.NoEncryption())
            pfx = pkcs12.serialize_key_and_certificates(
                names[0].encode('utf-8'), key, cert, [root], algorithm)
            _write(self._path(cert_id, 'key.pem'), _key_pem(key))
            _write(self._path(cert_id, 'fullchain.pem'), _cert_pem(cert) + _cert_pem(root), 0o644)
            _write(self._path(cert_id, 'cert.pfx'), pfx)
            _write(self._path(cert_id, 'info.json'), json.dumps(
                dict(pfx_passphrase=bool(passphrase), names=names)).encode('utf-8'), 0o644)
            _write(self._path(cert_id, 'cert.pem'), _cert_pem(cert), 0o644)
        return self.get(cert_id)

    def get(self, cert_id):
        path = self._path(cert_id)
        if not os.path.isdir(path):
            raise DevCAError('No such certificate.')
        entry = dict(id=cert_id, dir=path)
        for key, name in (('cert_path', 'fullchain.pem'), ('key_path', 'key.pem'),
                          ('pfx_path', 'cert.pfx')):
            entry[key] = os.path.join(path, name)
        cert = self._load(cert_id)
        if cert is None:
            entry.update(status='unreadable', names=self._saved_names(cert_id) or [cert_id])
            return entry
        info = self._info(cert_id)
        now, end = _now(), _utc(cert, 'not_valid_after')
        status = 'valid'
        if end <= now:
            status = 'expired'
        elif end <= now + datetime.timedelta(days=RENEW_BEFORE_DAYS):
            status = 'expiring'
        entry.update(
            status=status, names=_cert_names(cert),
            pfx_passphrase=bool(info.get('pfx_passphrase')),
            not_before=_utc(cert, 'not_valid_before').isoformat(),
            not_after=end.isoformat(), days_left=(end - now).days,
            serial=format(cert.serial_number, 'x'),
            fingerprint=cert.fingerprint(hashes.SHA256()).hex())
        return entry

    def _info(self, cert_id):
        try:
            info = json.loads(_read(self._path(cert_id, 'info.json')).decode('utf-8'))
        except (OSError, ValueError):
            return {}
        return info if isinstance(info, dict) else {}

    def _saved_names(self, cert_id):
        names = self._info(cert_id).get('names')
        if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
            return None
        try:
            return parse_names(names)
        except DevCAError:
            return None

    def save_names(self, cert_id):
        """Keep the names apart from the certificate, in case it cannot be read later.

        issue() does this too; certificates from earlier versions lack it.
        """
        with self.exclusive():
            entry = self.get(cert_id)
            if entry['status'] != 'unreadable' and self._saved_names(cert_id) != entry['names']:
                _write(self._path(cert_id, 'info.json'), json.dumps(
                    dict(self._info(cert_id), names=entry['names'])).encode('utf-8'), 0o644)

    def list(self):
        self.refresh()
        entries = [self.get(cert_id) for cert_id in self._ids()]
        return sorted(entries, key=lambda e: e.get('not_after') or '')

    def delete(self, cert_id):
        with self.exclusive():
            path = self._path(cert_id)
            if not os.path.isdir(path):
                raise DevCAError('No such certificate.')
            shutil.rmtree(path)

    # -- trust ---------------------------------------------------------
    def _anchor_name(self, root):
        return 'acme-email-devca-%s' % root.fingerprint(hashes.SHA256()).hex()[:12]

    def is_trusted(self):
        """Whether this computer's own trust store accepts the root."""
        root = self.root()
        if root is None:
            return False
        if sys.platform.startswith('win'):
            import ssl
            der = root.public_bytes(serialization.Encoding.DER)
            return any(item[0] == der for item in ssl.enum_certificates('ROOT'))
        if sys.platform == 'darwin':
            return _run(['security', 'verify-cert', '-c', self.root_path])[0]
        body = base64.b64encode(root.public_bytes(serialization.Encoding.DER))
        for bundle in _LINUX_BUNDLES:
            try:
                if body in _read(bundle).replace(b'\r', b'').replace(b'\n', b''):
                    return True
            except OSError:
                continue
        return False

    def trust_commands(self, remove=False):
        """Commands that change the system trust store, as argument lists."""
        root = self.root()
        if root is None:
            raise DevCAError('There is no development CA yet.')
        if sys.platform.startswith('win'):
            if remove:
                return [['certutil', '-user', '-delstore', 'Root', format(root.serial_number, 'x')]]
            return [['certutil', '-user', '-addstore', 'Root', self.root_path]]
        if sys.platform == 'darwin':
            if remove:
                return [['security', 'remove-trusted-cert', self.root_path]]
            keychain = os.path.expanduser('~/Library/Keychains/login.keychain-db')
            return [['security', 'add-trusted-cert', '-r', 'trustRoot', '-k', keychain,
                     self.root_path]]
        for directory, pattern, refresh in _LINUX_ANCHORS:
            if os.path.isdir(directory) and shutil.which(refresh[0], path=_admin_path()):
                target = os.path.join(directory, pattern % self._anchor_name(root))
                change = (['rm', '-f', target] if remove else
                          ['install', '-m', '644', self.root_path, target])
                sudo = [] if os.geteuid() == 0 else ['sudo']
                return [sudo + change, sudo + refresh]
        raise DevCAError('Unknown trust store on this %s system. Add %s to it by hand.'
                         % (platform.system(), self.root_path))

    def set_trust(self, trusted=True, interactive=True):
        """Add the root to the trust stores, or remove it.

        Returns ``(commands, problems)``: the commands left for the user to run,
        which happens on Linux when sudo is needed and there is no terminal to
        ask on, and a message for each browser database that was not changed.
        """
        # One change at a time, or the system and the browsers could end up different.
        with self.exclusive():
            return self._set_trust(trusted, interactive)

    def _set_trust(self, trusted, interactive):
        """Call inside exclusive()."""
        if trusted:
            self._ensure_root()
        commands = self.trust_commands(remove=not trusted)
        if commands[0][0] == 'sudo' and not interactive:
            problems = self._set_nss_trust(trusted)
            return (commands if self.is_trusted() != trusted else []), problems
        if self.is_trusted() != trusted:
            for command in commands:
                ok, output = _run(command, capture=not interactive)
                if not ok:
                    raise DevCAError('The trust store was not changed: %s'
                                     % (output or '%s failed.' % command[0]))
        return [], self._set_nss_trust(trusted)

    def _set_nss_trust(self, trusted):
        """Chrome and Firefox on Linux keep their own list of roots.

        Returns a message for each database that is not in the wanted state afterwards.
        """
        if not sys.platform.startswith('linux') or not shutil.which('certutil'):
            return []
        name = self._anchor_name(self.root())
        problems = []
        for database in nss_databases():
            output = ''
            present, trusts, error = _nss_state(database, name)
            if error is None and (trusts if trusted else not present):
                continue
            if present:
                output = _run(['certutil', '-D', '-d', 'sql:' + database, '-n', name])[1]
            if trusted and error is None:
                output = _run(['certutil', '-A', '-d', 'sql:' + database, '-t', 'C,,', '-n', name,
                               '-i', self.root_path])[1]
            if error is None:
                present, trusts, error = _nss_state(database, name)
            if error is not None or (not trusts if trusted else present):
                problems.append('The browser database in %s was not changed: %s' % (
                    database, error or output or 'certutil failed.'))
        return problems

    def state(self):
        self.refresh()
        root = self.root()
        return dict(exists=root is not None, trusted=self.is_trusted(), dir=self.dir,
                    can_move=self.home is not None,
                    root_path=self.root_path,
                    root_not_after=_utc(root, 'not_valid_after').isoformat() if root else None,
                    root_fingerprint=root.fingerprint(hashes.SHA256()).hex() if root else None)


def _nss_state(database, name):
    """Return (present, trusted for sites, error) for a certificate in a browser database."""
    ok, output = _run(['certutil', '-L', '-d', 'sql:' + database])
    if not ok:
        return False, False, output or 'certutil failed.'
    for line in output.splitlines():
        # "<name>    <trust flags>", with flags such as "C,,"
        parts = line.rsplit(None, 1)
        if len(parts) == 2 and parts[0].strip() == name:
            return True, 'C' in parts[1].split(',')[0], None
    return False, False, None


def nss_databases():
    home = os.path.expanduser('~')
    found = []
    for pattern in ('.pki/nssdb', '.mozilla/firefox/*',
                    'snap/firefox/common/.mozilla/firefox/*', 'snap/chromium/current/.pki/nssdb'):
        for path in glob.glob(os.path.join(glob.escape(home), pattern)):
            if os.path.isfile(os.path.join(path, 'cert9.db')):
                found.append(path)
    return found


def _admin_path():
    return os.pathsep.join([os.environ.get('PATH', ''), '/usr/sbin', '/sbin'])


def _run(command, capture=True):
    """Run a command and return (succeeded, output)."""
    env = dict(os.environ, PATH=_admin_path()) if os.name == 'posix' else None
    try:
        done = subprocess.run(
            command, env=env, check=False, universal_newlines=True,
            stdin=subprocess.DEVNULL if capture else None,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.STDOUT if capture else None)
    except OSError as e:
        return False, str(e)
    return done.returncode == 0, (done.stdout or '').strip()
