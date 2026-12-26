"""Points the names of development certificates to this computer in the hosts file.

Only the lines between two markers are ever changed; everything else in the
file is kept byte for byte. The previous version is saved beside the file.
"""

import contextlib
import ipaddress
import os
import sys
import threading
import time

from certbot_castle.devca import LOCK_TIMEOUT, try_lock

START = '# ACME Email start (changed by ACME Email; edit outside these lines)'
END = '# ACME Email end'
ADDRESSES = ('127.0.0.1', '::1')


class HostsError(Exception):
    """The hosts file cannot be changed; the message is shown to the user."""


def default_path():
    if sys.platform.startswith('win'):
        return os.path.join(os.environ.get('SystemRoot') or r'C:\Windows',
                            'System32', 'drivers', 'etc', 'hosts')
    return '/etc/hosts'


def usable_names(names):
    """The names that a hosts file can hold and that need it."""
    result = []
    for name in names:
        try:
            ipaddress.ip_address(name)
        except ValueError:
            if not name.startswith('*.') and name != 'localhost':
                result.append(name)
    return result


def _entries(lines):
    """(address, lower-case names) for each line that maps something."""
    for line in lines:
        parts = line.split('#', 1)[0].split()
        if len(parts) > 1:
            yield parts[0], [name.lower() for name in parts[1:]]


def _is_loopback(address):
    try:
        return ipaddress.ip_address(address.split('%')[0]).is_loopback
    except ValueError:
        return False


class HostsFile:
    def __init__(self, path=None):
        self.path = path or default_path()
        self.backup_path = self.path + '.acme-email.bak'
        self.lock_path = self.path + '.acme-email.lock'
        self._lock = threading.Lock()

    def writable(self):
        """Whether this program has the rights to change the file."""
        if sys.platform.startswith('win') and self.path == default_path():
            try:
                import ctypes
                return bool(ctypes.windll.shell32.IsUserAnAdmin())
            except (AttributeError, OSError):
                return False
        return os.path.isfile(self.path) and os.access(self.path, os.W_OK)

    def _read(self):
        """The file as bytes, and split into lines before, inside and after the block.

        The lines inside are None when there is no block yet.
        """
        try:
            with open(self.path, 'rb') as f:
                raw = f.read()
        except FileNotFoundError:
            raw = b''
        except OSError as e:
            raise HostsError('Could not read %s: %s' % (self.path, e))
        if b'\0' in raw:
            raise HostsError('%s is not saved as plain text, so it was not changed.' % self.path)
        # latin-1 maps every byte to one character and back, whatever the real encoding is.
        lines = raw.decode('latin-1').split('\n')
        marks = [line.strip() for line in lines]
        starts = [i for i, mark in enumerate(marks) if mark == START]
        ends = [i for i, mark in enumerate(marks) if mark == END]
        if not starts and not ends:
            return raw, lines, None, []
        if len(starts) != 1 or len(ends) != 1 or starts[0] > ends[0]:
            raise HostsError('The ACME Email lines in %s are damaged, so it was not changed. Delete '
                             'everything from "# ACME Email start" to "# ACME Email end".' % self.path)
        return raw, lines[:starts[0]], lines[starts[0] + 1:ends[0]], lines[ends[0] + 1:]

    def names(self):
        """The names this program has added."""
        return self._names(self._read()[2])

    @staticmethod
    def _names(block):
        return list(dict.fromkeys(name for _, names in _entries(block or ()) for name in names))

    @staticmethod
    def _outside(lines, names):
        """Names that other lines already point to this computer. Refuses other addresses."""
        # Windows uses the first line for a name, so a second one would not help.
        here = set()
        for address, listed in _entries(lines):
            for name in names:
                if name in listed:
                    if not _is_loopback(address):
                        raise HostsError('Your hosts file already points %s to %s. Remove that line '
                                         'first, then try again.' % (name, address))
                    here.add(name)
        return here

    def state(self, names):
        """Whether all the names point here, for display; None when there are none to add."""
        usable = usable_names(names)
        if not usable:
            return None
        _, before, block, after = self._read()
        try:
            covered = self._outside(before + after, usable)
        except HostsError:  # add() refuses these too, and says why
            return False
        return set(usable) <= covered.union(self._names(block))

    def check(self, names):
        """Raise HostsError when add() would refuse the names."""
        _, before, _, after = self._read()
        self._outside(before + after, usable_names(names))

    def add(self, names):
        names = usable_names(names)
        with self._changing() as (before, after, current):
            covered = self._outside(before + after, names)
            current += [name for name in names if name not in current and name not in covered]

    def remove(self, names):
        if set(names).isdisjoint(self.names()):
            return  # nothing to change, so no rights are needed either
        with self._changing() as (_, _, current):
            current[:] = [name for name in current if name not in names]

    @contextlib.contextmanager
    def _changing(self):
        """Yield (lines before, lines after, names); the changed names are then written."""
        with self._exclusive():
            raw, before, block, after = self._read()
            names = self._names(block)
            previous = list(names)
            yield before, after, names
            if names != previous:
                self._write(raw, self._build(before, names, after, raw, first=block is None))

    @contextlib.contextmanager
    def _exclusive(self):
        """Keep other threads and other copies of this program from changing the file."""
        with self._lock:
            try:
                f = open(self.lock_path, 'a+b')
            except OSError as e:
                raise HostsError('%s could not be changed: %s' % (self.path, e))
            with f:
                deadline = time.monotonic() + LOCK_TIMEOUT
                while not try_lock(f):
                    if time.monotonic() >= deadline:
                        raise HostsError('Another copy of ACME Email is changing %s. Try again when '
                                         'it has finished.' % self.path)
                    time.sleep(0.05)
                yield  # closing the file releases the lock

    @staticmethod
    def _build(before, names, after, raw, first):
        # Lines keep their own "\r"; new ones follow the rest of the file.
        if raw:
            ending = '\r' if b'\r\n' in raw else ''
        else:
            ending = '\r' if os.name == 'nt' else ''
        before = list(before)
        if first and before:
            if before[-1] == '':
                before.pop()  # what follows the last line break, not a line
            else:
                before[-1] += ending  # the last line had no line break
        block = []
        if names:
            block = [START + ending]
            block += ['%s %s%s' % (address, name, ending) for name in names for address in ADDRESSES]
            block += [END + ending]
        return '\n'.join(before + block + (after or [''])).encode('latin-1')

    def _write(self, old, new):
        # Written in place: replacing the file would lose its permissions.
        try:
            with open(self.backup_path, 'wb') as f:
                f.write(old)
            self._overwrite(new)
        except OSError as e:
            try:
                self._overwrite(old)
            except OSError:
                pass
            raise HostsError('%s could not be changed: %s. Antivirus software may protect it. The '
                             'previous version is in %s.' % (self.path, e, self.backup_path))
        try:
            with open(self.path, 'rb') as f:
                kept = f.read() == new
        except OSError:
            kept = False
        if not kept:
            raise HostsError('%s was changed back by another program, probably antivirus software. '
                             'Allow the change there, then try again.' % self.path)

    def _overwrite(self, data):
        with open(self.path, 'r+b' if os.path.exists(self.path) else 'wb') as f:
            f.write(data)
            f.truncate()
            f.flush()
            os.fsync(f.fileno())
