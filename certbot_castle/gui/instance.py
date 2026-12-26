"""Keeps one interface running per link file, and lets the launchers find and stop it.

The interface writes its address and a launcher key to a file that only the
user can read, and holds a lock beside it for as long as it runs. Before a
launcher uses that key, it checks that the server on that port really is the
interface that wrote the file: the server answers a fresh challenge with an
HMAC keyed with the key, so the key is never sent to a server that might be
someone else's. The key opens nothing in a browser; it gets a new sign-in link,
which works once, or stops the interface.

Used by the launchers as ``python -m certbot_castle.gui.instance check|stop URL_FILE``.
``check`` prints a new sign-in link when the interface runs.
"""

import hashlib
import hmac
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import uuid

COOKIE = 'acme_email_session'
KEY_HEADER = 'X-ACME-Email-Key'
LAUNCHER_HEADER = 'X-ACME-Email-Launcher'
# An interface from before an update, still running, wrote a /signin/ link that is
# also its session cookie.
URL_RE = re.compile(r'http://127\.0\.0\.1:(\d+)/(launcher|signin)/([A-Za-z0-9_-]+)')
NONCE_RE = re.compile(r'[0-9a-f]{32}')

STOPPED, BUSY, NOT_STOPPED = 0, 2, 3


def proof(token, nonce):
    """The answer to a launcher's challenge; only the holder of the token can give it."""
    message = ('acme-email-gui:hello:%s' % nonce).encode('ascii')
    return hmac.new(token.encode('ascii'), message, hashlib.sha256).hexdigest()


def write_private_file(path, text):
    """Write the file in one step so a reader never sees a partial file."""
    tmp = '%s.%d.tmp' % (path, os.getpid())
    try:
        os.remove(tmp)
    except FileNotFoundError:
        pass
    # O_EXCL: never write through a link planted at the temporary name.
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(text)
    os.replace(tmp, path)


def remove_url_file(path, url):
    """Remove the link file if it still holds this interface's link."""
    try:
        with open(path, encoding='utf-8') as f:
            if f.read() != url:
                return
        os.remove(path)
    except OSError:
        pass


def lock(url_file):
    """Lock the file beside the link file until this process ends.

    Returns the open lock file, which must be kept open, or None when another
    interface holds the lock.
    """
    f = open(url_file + '.lock', 'a+b')  # pylint: disable=consider-using-with
    try:
        if os.name == 'nt':
            import msvcrt
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return None
    return f


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def _call(url, path, body=None):
    """Call the interface that wrote url, with its key only when there is a body."""
    port, kind, key = URL_RE.fullmatch(url).groups()
    headers = {}
    if body is not None:
        headers.update({'Content-Type': 'application/json', 'X-ACME-Email': '1'})
        if kind == 'signin':
            headers['Cookie'] = '%s=%s' % (COOKIE, key)
        else:
            headers[LAUNCHER_HEADER] = key
        body = json.dumps(body).encode('utf-8')
    request = urllib.request.Request('http://127.0.0.1:%s%s' % (port, path), data=body, headers=headers)
    with _OPENER.open(request, timeout=5) as response:
        return json.loads(response.read().decode('utf-8'))


def read_running(url_file):
    """The contents of url_file when the interface that wrote it answers; otherwise None."""
    try:
        with open(url_file, encoding='utf-8') as f:
            url = f.read().strip()
    except OSError:
        return None
    match = URL_RE.fullmatch(url)
    if not match:
        return None
    nonce = uuid.uuid4().hex
    try:
        answer = _call(url, '/api/hello/' + nonce).get('proof')
    except Exception:  # pylint: disable=broad-except
        return None  # nothing there, or not this interface
    if not isinstance(answer, str) or not hmac.compare_digest(answer, proof(match.group(3), nonce)):
        return None
    return url


def sign_in_link(url_file):
    """A new sign-in link from the interface that wrote url_file, or None."""
    url = read_running(url_file)
    if not url or URL_RE.fullmatch(url).group(2) == 'signin':
        return url
    try:
        link = _call(url, '/api/link', {}).get('url')
    except Exception:  # pylint: disable=broad-except
        return None
    return link if isinstance(link, str) else None


def stop(url_file, timeout=30):
    """Stop the interface that wrote url_file, unless it is busy, and wait until it has exited.

    Returns STOPPED (also when none is running), BUSY when a certificate job is
    running, or NOT_STOPPED, also when something holds the lock but cannot be
    verified as this interface.
    """
    url = read_running(url_file)
    if not url:
        return STOPPED if lock_free(url_file) else NOT_STOPPED
    try:
        # Refused, atomically with starting jobs, while one runs.
        _call(url, '/api/stop', dict(idle_only=True))
    except urllib.error.HTTPError as e:
        return BUSY if e.code == 409 else NOT_STOPPED
    except Exception:  # pylint: disable=broad-except
        return NOT_STOPPED
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if lock_free(url_file):
            return STOPPED
        time.sleep(0.2)
    return NOT_STOPPED


def lock_free(url_file):
    """True when no interface holds the lock beside url_file."""
    if not os.path.lexists(url_file + '.lock'):
        return True
    try:
        held = lock(url_file)
    except OSError:
        return False
    if held is None:
        return False
    held.close()
    return True


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2 or args[0] not in ('check', 'stop'):
        print('usage: python -m certbot_castle.gui.instance check|stop URL_FILE', file=sys.stderr)
        return 64
    if args[0] == 'stop':
        return stop(args[1])
    link = sign_in_link(args[1])
    if not link:
        return 1
    print(link)
    return 0


if __name__ == '__main__':
    sys.exit(main())
