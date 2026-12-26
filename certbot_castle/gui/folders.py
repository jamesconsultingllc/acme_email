"""Changing the folder that holds certificates, private keys and the ACME account."""

import contextlib
import glob
import os
import secrets
import shutil
import stat
import subprocess
import sys
import threading

import configobj
from certbot import errors
from certbot._internal import lock
from certbot.compat import filesystem

from certbot_castle.gui.jobs import JobError

# What certbot keeps in its configuration directory, plus the interface's own file.
DATA_ENTRIES = ('accounts', 'archive', 'csr', 'keys', 'live', 'renewal', 'renewal-hooks',
                'gui-revoked.json')
MAX_PATH = 1024
PROMPT = 'Choose the folder for your S/MIME certificates and private keys'
DEV_PROMPT = 'Choose the folder for your development certificates and their CA'

_browse_lock = threading.Lock()


def _norm(path):
    return os.path.normcase(os.path.abspath(path))


def is_inside(path, folder):
    """True when path is folder itself or anything below it."""
    path, folder = _norm(path), _norm(folder)
    return path == folder or path.startswith(folder.rstrip(os.sep) + os.sep)


def rebase(path, old, new):
    """Where path ends up when old moves to new; path itself when it is not under old."""
    if not is_inside(path, old):
        return path
    rest = os.path.relpath(os.path.abspath(path), os.path.abspath(old))
    return new if rest == os.curdir else os.path.join(new, rest)


def has_data(folder):
    return any(os.path.lexists(os.path.join(folder, name)) for name in DATA_ENTRIES)


def check_new_folder(raw, current, protected, what='certificate folder'):
    """The absolute path of the folder the user asked for, or JobError explaining why not.

    protected: (folder, reason) pairs that the new folder must stay out of.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise JobError('Enter the folder to use.')
    if len(raw) > MAX_PATH or '\0' in raw:
        raise JobError('That folder name is not valid.')
    path = os.path.expanduser(raw.strip())
    if not os.path.isabs(path) or (os.name == 'nt' and not os.path.splitdrive(path)[0]):
        raise JobError('Enter the full path of the folder, starting with the drive or /.')
    path = os.path.realpath(path)
    if os.path.dirname(path) == path:
        raise JobError('Choose a folder, not a whole drive.')
    if os.path.lexists(path) and not os.path.isdir(path):
        raise JobError('%s is a file, not a folder.' % path)
    current = os.path.realpath(current)
    if _norm(path) == _norm(current):
        raise JobError('That is already the %s.' % what)
    if is_inside(path, current) or is_inside(current, path):
        raise JobError('Choose a folder that is neither inside the current one nor contains it.')
    for folder, reason in protected:
        if is_inside(path, os.path.realpath(folder)):
            raise JobError(reason)
    return path


@contextlib.contextmanager
def _locked(folder):
    """Hold certbot's own lock, so cli.py and certbot cannot change the folder meanwhile."""
    try:
        held = lock.lock_dir(folder)
    except errors.LockError:
        raise JobError('Another program, such as cli.py, is using the certificates in %s. '
                       'Try again when it has finished.' % folder)
    except OSError as e:
        raise JobError('Could not lock %s: %s' % (folder, e))
    try:
        yield
    finally:
        held.release()


@contextlib.contextmanager
def _created(folder):
    """Create folder if needed. When the block fails it is removed again, unless it is in use."""
    existed = os.path.isdir(folder)
    if not existed:
        try:
            filesystem.makedirs(folder, 0o700)
        except OSError as e:
            raise JobError('Could not create %s: %s' % (folder, e))
    try:
        yield
    except BaseException:
        if not existed:
            with contextlib.suppress(OSError):
                os.rmdir(folder)  # keeps anything that another program put there
        raise


@contextlib.contextmanager
def prepared(old_dirs, new_dirs, copy):
    """Create the new folder and, when asked, copy certbot's data into it.

    The block then does the rest of the switch. When it fails, everything that
    was created here is removed. While copying, both folders stay locked until
    the block ends, so nothing but this can have written what is removed.
    """
    src, dst = old_dirs['config_dir'], new_dirs['config_dir']
    copy = copy and os.path.isdir(src)
    with contextlib.ExitStack() as stack:
        if copy:
            stack.enter_context(_locked(src))
        stack.enter_context(_created(dst))
        if copy:
            stack.enter_context(_locked(dst))
            stack.enter_context(_copied(old_dirs, new_dirs))
        yield


@contextlib.contextmanager
def _copied(old_dirs, new_dirs):
    """Copy certbot's data, and remove the copy when the block fails.

    The copy does not depend on the old folder: links are rebuilt to point
    inside the copy, and renewal settings are rewritten to name the new folder.
    """
    src, dst = old_dirs['config_dir'], new_dirs['config_dir']
    if has_data(dst):
        raise JobError('%s already holds certificates. Choose an empty folder, or untick copying '
                       'to use the certificates that are there.' % dst)
    entries = [name for name in DATA_ENTRIES if os.path.lexists(os.path.join(src, name))]
    _refuse_junctions(src, entries)
    links = _links(src, entries)
    created = []

    def undo():
        for path in reversed(created):
            _remove(path)

    try:
        if entries:
            # Copied into a folder only this user can open, so no one else can read a
            # private key before its own permissions are restored.
            staging = os.path.join(dst, '.acme-email-copy-%s' % secrets.token_hex(8))
            filesystem.mkdir(staging, 0o700)
            created.append(staging)
            for name in entries:
                source, target = os.path.join(src, name), os.path.join(staging, name)
                if os.path.isdir(source) and not os.path.islink(source):
                    shutil.copytree(source, target, symlinks=True)
                else:
                    shutil.copy2(source, target, follow_symlinks=False)
                _copy_permissions(source, target)
            for rel_link, rel_target in links:
                staged = os.path.join(staging, rel_link)
                final = os.path.join(dst, rel_link)
                os.remove(staged)
                os.symlink(os.path.relpath(os.path.join(dst, rel_target), os.path.dirname(final)),
                           staged, target_is_directory=os.path.isdir(os.path.join(src, rel_target)))
            _rebase_renewal_files(staging, old_dirs, new_dirs)
            for name in entries:
                os.rename(os.path.join(staging, name), os.path.join(dst, name))
                created.append(os.path.join(dst, name))
            os.rmdir(staging)
            created.remove(staging)
            _check_independent(dst, entries)
    except Exception as e:  # pylint: disable=broad-except
        undo()
        raise JobError('Could not copy the certificates to %s: %s' % (dst, e))
    try:
        yield
    except BaseException:
        undo()
        raise


def _remove(path):
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path, ignore_errors=True)
    else:
        try:
            os.remove(path)
        except OSError:
            pass


def _walk_links(folder, entries):
    """Every symbolic link in the entries of folder, without following any."""
    for name in entries:
        top = os.path.join(folder, name)
        if os.path.islink(top):
            yield top
            continue
        for root, dirs, files in os.walk(top):
            for item in dirs + files:
                if os.path.islink(os.path.join(root, item)):
                    yield os.path.join(root, item)


def _is_junction(path):
    """A Windows folder junction, which islink() does not report."""
    if os.path.islink(path):
        return False
    try:
        tag = getattr(os.lstat(path), 'st_reparse_tag', 0)
    except OSError:
        return False
    return tag == getattr(stat, 'IO_REPARSE_TAG_MOUNT_POINT', 0xA0000003)


def _refuse_junctions(src, entries):
    """certbot makes none, and a copy would silently take in what they point to."""
    def check(path):
        if _is_junction(path):
            raise JobError('%s is a junction to another folder. Copy the folder yourself, or '
                           'untick copying.' % path)
    for name in entries:
        top = os.path.join(src, name)
        check(top)
        if not os.path.islink(top):
            for root, dirs, _ in os.walk(top):
                for item in dirs:
                    check(os.path.join(root, item))


def _links(src, entries):
    """(link, its target) for each link to copy, both relative to the folder.

    Refuses links that lead out of the copied data: deleting the old folder
    would break the copy, or the copy would share files with the original.
    """
    real_src = os.path.realpath(src)
    result = []
    for link in _walk_links(src, entries):
        target = os.path.realpath(link)
        if not any(is_inside(target, os.path.join(real_src, name)) for name in entries):
            raise JobError('%s is a link to %s, outside your certificates. Copy the folder '
                           'yourself, or untick copying.' % (link, target))
        result.append((os.path.relpath(link, src), os.path.relpath(target, real_src)))
    return result


def _check_independent(folder, entries):
    real = os.path.realpath(folder)
    for link in _walk_links(folder, entries):
        if not is_inside(os.path.realpath(link), real):
            raise JobError('The copy of %s still depends on the old folder.' % link)


def _copy_permissions(source, target):
    """Give the copies the same protection as the originals (the DACL on Windows)."""
    pairs = [(source, target)]
    if os.path.isdir(source) and not os.path.islink(source):
        for root, dirs, files in os.walk(source):
            rest = os.path.relpath(root, source)
            pairs += [(os.path.join(root, name), os.path.join(target, rest, name))
                      for name in dirs + files]
    for src, dst in pairs:
        if not os.path.islink(src):
            filesystem.copy_ownership_and_mode(src, dst, copy_user=False, copy_group=False)


def _rebase_renewal_files(folder, old_dirs, new_dirs):
    # Settings may name a folder by any path that leads to it, such as through a link.
    moves = sorted({(old, new_dirs[key]) for key in old_dirs
                    for old in (old_dirs[key], os.path.realpath(old_dirs[key]))},
                   key=lambda move: len(move[0]), reverse=True)
    for path in glob.glob(os.path.join(glob.escape(os.path.join(folder, 'renewal')), '*.conf')):
        conf = configobj.ConfigObj(path, encoding='utf-8', default_encoding='utf-8')
        if _rebase_section(conf, moves):
            conf.write()


def _rebase_section(section, moves):
    changed = False
    for key, value in list(section.items()):
        if isinstance(value, configobj.Section):
            changed = _rebase_section(value, moves) or changed
        elif isinstance(value, str) and os.path.isabs(value):
            for old, new in moves:
                moved = rebase(value, old, new)
                if moved != value:
                    section[key] = moved
                    changed = True
                    break
    return changed


def browse_command(start, prompt=PROMPT):
    """The command that shows a folder dialog on this desktop, or None."""
    if sys.platform.startswith('win'):
        # A hidden tray process has no foreground window. Show a transparent
        # owner so the picker stays on top and can be found on the taskbar.
        script = (
            "$ErrorActionPreference = 'Stop';"
            'Add-Type -AssemblyName System.Windows.Forms;'
            '[Console]::OutputEncoding = [Text.Encoding]::UTF8;'
            '$d = New-Object System.Windows.Forms.FolderBrowserDialog;'
            "$d.Description = '%s. Keep it private and backed up.';"
            '$d.ShowNewFolderButton = $true;'
            '$d.SelectedPath = $env:ACME_EMAIL_START;'
            '$o = New-Object System.Windows.Forms.Form -Property @{'
            "Text = 'ACME Email - Choose a folder'; StartPosition = 'CenterScreen';"
            'TopMost = $true; ShowInTaskbar = $true; Opacity = 0};'
            'try { $o.Show(); $o.Activate();'
            'if ($d.ShowDialog($o) -eq [System.Windows.Forms.DialogResult]::OK) { $d.SelectedPath }'
            '} finally { $d.Dispose(); $o.Dispose() }' % prompt)
        return ['powershell.exe', '-NoProfile', '-NonInteractive', '-STA', '-Command', script]
    if sys.platform == 'darwin':
        return ['osascript', '-e', 'on run argv',
                '-e', 'POSIX path of (choose folder with prompt (item 1 of argv) '
                      'default location (path to home folder))',
                '-e', 'end run', prompt]
    if os.environ.get('DISPLAY') or os.environ.get('WAYLAND_DISPLAY'):
        if shutil.which('zenity'):
            return ['zenity', '--file-selection', '--directory', '--title=' + prompt,
                    '--filename=' + os.path.join(start, '')]
        if shutil.which('kdialog'):
            return ['kdialog', '--title', prompt, '--getexistingdirectory', start]
    return None


def browse(start, prompt=PROMPT):
    """Show a folder dialog; returns the chosen folder, or None when cancelled."""
    command = browse_command(start, prompt)
    if not command:
        raise JobError('No folder dialog is available here. Type the path of the folder instead.')
    if not _browse_lock.acquire(blocking=False):
        raise JobError('A folder dialog is already open. It may be behind this window.')
    try:
        result = subprocess.run(
            command, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding='utf-8', errors='replace',
            env=dict(os.environ, ACME_EMAIL_START=start), timeout=900, check=False,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        if result.returncode:
            # Windows returns success with no output on Cancel. Other pickers
            # return 1; AppleScript identifies user cancellation as error -128.
            if result.returncode == 1 and (command[0] in ('zenity', 'kdialog') or
                                           (command[0] == 'osascript' and '(-128)' in result.stderr)):
                return None
            result.check_returncode()
    except subprocess.TimeoutExpired:
        raise JobError('The folder dialog timed out. Choose Browse again or type the folder path.')
    except (OSError, subprocess.CalledProcessError):
        raise JobError('The folder dialog could not be shown. Type the path of the folder instead.')
    finally:
        _browse_lock.release()
    path = result.stdout.strip().lstrip('\ufeff')
    return path or None
