"""Worker process that runs one ``cli.py`` command on behalf of the GUI.

Protocol (JSON, one object per line):

* stdin, first line: the job, ``{"command": "cert", "args": {...}}``.
* stdout: events, ``{"type": "notify" | "output" | "prompt" | "done", ...}``.
* stdin, later lines: answers to prompts, ``{"id": 3, "value": ...}``.

The job arrives on stdin rather than on the command line so that passwords
and passphrases are not visible in the process list.
"""

import argparse
import getpass
import io
import json
import os
import sys
import threading
import traceback

ARG_DEFAULTS = dict(
    command=None, email=None, test=False, dry_run=False, force=False,
    cert_name=None, non_interactive=False, config_dir=None, work_dir=None,
    logs_dir=None, server=None, no_verify_ssl=False, agree_tos=False,
    contact=None, imap=False, login=None, password=None, host=None, port=None,
    ssl=False, smtp_method=None, smtp_login=None, smtp_password=None,
    smtp_host=None, smtp_port=None, no_passphrase=False, passphrase=None,
    usage=None, cert_path=None, reason=None, key_path=None, outlook=False,
    outlook_account=None, tb=False, tb_unsafe=False, tb_profile=None,
    tb_bin=None, file_validate=False, private_dir=None,
)


class Cancelled(Exception):
    """The GUI went away or cancelled a prompt."""


class Channel:
    """Sends events to the GUI server and reads answers to prompts."""

    def __init__(self, out, inp):
        self._out = out
        self._in = inp
        self._lock = threading.Lock()
        self._next_id = 0

    def emit(self, event):
        with self._lock:
            self._out.write(json.dumps(event) + '\n')
            self._out.flush()

    def ask(self, kind, text, **extra):
        self._next_id += 1
        event = dict(type='prompt', id=self._next_id, kind=kind, text=text)
        event.update(extra)
        self.emit(event)
        while True:
            line = self._in.readline()
            if not line:
                raise Cancelled('The interface closed before answering.')
            try:
                answer = json.loads(line)
            except ValueError:
                continue
            if answer.get('id') == self._next_id:
                if answer.get('cancel'):
                    raise Cancelled('Cancelled.')
                return answer.get('value')


class EventWriter(io.TextIOBase):
    """Stands in for sys.stdout: turns printed lines into ``output`` events."""

    def __init__(self, channel):
        super().__init__()
        self._channel = channel
        self._buffer = ''

    def writable(self):
        return True

    def write(self, text):
        self._buffer += text
        while '\n' in self._buffer:
            line, self._buffer = self._buffer.split('\n', 1)
            self._channel.emit(dict(type='output', text=line))
        return len(text)

    def flush(self):
        if self._buffer:
            self._channel.emit(dict(type='output', text=self._buffer))
            self._buffer = ''


class BridgeDisplay:
    """Certbot display object that forwards every interaction to the GUI."""

    def __init__(self, channel):
        self._channel = channel

    def notification(self, message, pause=True, wrap=True,
                     force_interactive=False, decorate=True):
        self._channel.emit(dict(type='notify', text=str(message)))

    def input(self, message, default=None, cli_flag=None,
              force_interactive=False, **unused_kwargs):
        from certbot.display import util as display_util
        value = self._channel.ask('text', str(message), default=default)
        return display_util.OK, ('' if value is None else str(value))

    directory_select = input

    def yesno(self, message, yes_label='Yes', no_label='No', default=None,
              cli_flag=None, force_interactive=False, **unused_kwargs):
        return bool(self._channel.ask('yesno', str(message),
                                      yes_label=yes_label, no_label=no_label))

    def menu(self, message, choices, ok_label=None, cancel_label=None,
             help_label=None, default=None, cli_flag=None,
             force_interactive=False, **unused_kwargs):
        from certbot.display import util as display_util
        labels = [c if isinstance(c, str) else ' - '.join(c) for c in choices]
        value = self._channel.ask('menu', str(message), choices=labels)
        return display_util.OK, int(value)

    def checklist(self, message, tags, default=None, cli_flag=None,
                  force_interactive=False, **unused_kwargs):
        from certbot.display import util as display_util
        value = self._channel.ask('checklist', str(message), choices=list(tags))
        return display_util.OK, [t for t in tags if t in (value or [])]


def _import_cli():
    """Load cli.py, which lives next to the certbot_castle package in the checkout."""
    import importlib.util
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    path = os.path.join(root, 'cli.py')
    if not os.path.isfile(path):
        import cli
        return cli
    spec = importlib.util.spec_from_file_location('acme_email_cli', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main(cli=None):
    channel = Channel(sys.stdout, sys.stdin)
    job = json.loads(sys.stdin.readline())

    sys.stdout = EventWriter(channel)
    getpass.getpass = lambda prompt='Password: ', stream=None: (
        channel.ask('secret', str(prompt)) or '')

    values = dict(ARG_DEFAULTS)
    values.update(job.get('args') or {})
    values['command'] = job['command']
    args = argparse.Namespace(**values)

    ok, error = True, None
    try:
        cli = cli or _import_cli()
        cli.process_args(args)
        cli.main(args, displayer=BridgeDisplay(channel))
    except SystemExit as e:
        if e.code not in (None, 0):
            ok, error = False, str(e.code)
    except Cancelled as e:
        ok, error = False, str(e)
    except Exception as e:  # pylint: disable=broad-except
        traceback.print_exc(file=sys.stderr)
        ok, error = False, (str(e) or e.__class__.__name__)
    try:
        sys.stdout.flush()
    finally:
        channel.emit(dict(type='done', ok=ok, error=error))


if __name__ == '__main__':
    main()
