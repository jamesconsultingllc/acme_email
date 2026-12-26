"""Turns requests from the interface into worker processes and tracks them."""

import json
import os
import re
import subprocess
import sys
import threading
import time
import uuid

from certbot_castle.gui import certs

EMAIL_RE = re.compile(r'^[^@\s*]+@[^@\s*]+\.[^@\s*]+$')
USAGES = ('digitalSignature', 'contentCommitment', 'keyEncipherment')
REASONS = ('unspecified', 'keycompromise', 'affiliationchanged', 'superseded',
           'cessationofoperation')
SMTP_METHODS = ('STARTTLS', 'SSL', 'plain')
MAX_EVENTS = 5000  # kept per job; the oldest log and output lines go first


class JobError(Exception):
    """The request cannot be run; the message is shown to the user."""


def _text(payload, key):
    value = payload.get(key)
    if value is None:
        return None
    value = str(value).strip()
    return value or None


def _secret(payload, key):
    value = payload.get(key)
    return str(value) if value else None


def _port(payload, key, label):
    value = _text(payload, key)
    if value is None:
        return None
    if not value.isdigit() or not 0 < int(value) < 65536:
        raise JobError('%s must be a number between 1 and 65535.' % label)
    return value


def build_job(payload, config_dir):
    """Validate a request and return ``(command, args, title, on_success)``."""
    command = payload.get('command')
    args = dict(test=bool(payload.get('test')),
                no_verify_ssl=bool(payload.get('no_verify_ssl')))
    on_success = None

    if command == 'cert':
        emails = [str(e).strip() for e in (payload.get('emails') or []) if str(e).strip()]
        if not emails:
            raise JobError('Enter at least one email address to certify.')
        for email in emails:
            if not EMAIL_RE.match(email):
                raise JobError('"%s" is not a valid email address.' % email)
        args['email'] = list(dict.fromkeys(emails))
        args['dry_run'] = bool(payload.get('dry_run'))
        args['agree_tos'] = bool(payload.get('agree_tos'))
        if not args['agree_tos']:
            raise JobError('Agree to the terms of service to request a certificate.')
        contact = _text(payload, 'contact')
        if contact and not EMAIL_RE.match(contact):
            raise JobError('The contact address is not a valid email address.')
        args['contact'] = contact
        usage = list(dict.fromkeys(payload.get('usage') or []))
        if any(u not in USAGES for u in usage):
            raise JobError('Unknown certificate usage.')
        args['usage'] = usage or None
        args['key_path'] = _text(payload, 'key_path')
        if args['key_path'] and not os.path.isfile(args['key_path']):
            raise JobError('No private key file at %s.' % args['key_path'])

        if payload.get('no_passphrase'):
            args['no_passphrase'] = True
        else:
            args['passphrase'] = _secret(payload, 'passphrase')
            if not args['passphrase'] and not args['dry_run']:
                raise JobError('Enter a passphrase for the .pfx file, or choose '
                               'to store it without one.')

        method = payload.get('method') or 'interactive'
        if method == 'imap':
            args.update(imap=True, login=_text(payload, 'login'),
                        password=_secret(payload, 'password'),
                        host=_text(payload, 'host'),
                        port=_port(payload, 'port', 'IMAP port'),
                        ssl=bool(payload.get('ssl')),
                        smtp_host=_text(payload, 'smtp_host'),
                        smtp_port=_port(payload, 'smtp_port', 'SMTP port'),
                        smtp_login=_text(payload, 'smtp_login'),
                        smtp_password=_secret(payload, 'smtp_password'))
            # Never fall back to an unencrypted login: it has to be chosen.
            smtp_method = _text(payload, 'smtp_method') or 'STARTTLS'
            if smtp_method not in SMTP_METHODS:
                raise JobError('Unknown SMTP method.')
            args['smtp_method'] = smtp_method
            for key, label in (('login', 'IMAP login'), ('password', 'IMAP password'),
                               ('host', 'IMAP server'), ('smtp_host', 'SMTP server')):
                if not args[key]:
                    raise JobError('%s is required.' % label)
        elif method == 'outlook':
            if not sys.platform.startswith('win'):
                raise JobError('Outlook can only answer the challenge on Windows.')
            args.update(outlook=True, outlook_account=_text(payload, 'outlook_account'))
            if not args['outlook_account']:
                raise JobError('Enter the name of the Outlook account.')
        elif method == 'thunderbird':
            args.update(tb=True, tb_unsafe=bool(payload.get('tb_unsafe')),
                        tb_profile=_text(payload, 'tb_profile'),
                        tb_bin=_text(payload, 'tb_bin'))
        elif method != 'interactive':
            raise JobError('Unknown way to answer the challenge.')
        title = 'Request certificate for %s' % ', '.join(args['email'])

    elif command == 'renew':
        args['dry_run'] = bool(payload.get('dry_run'))
        args['force'] = bool(payload.get('force'))
        name = _text(payload, 'cert_name')
        if name:
            cert = certs.find_certificate(config_dir, name)
            if not cert:
                raise JobError('No certificate named %s.' % name)
            if cert['status'] == 'revoked':
                raise JobError('%s was revoked, so it cannot be renewed. Request a new '
                               'certificate instead.' % ', '.join(cert['emails']))
            args['cert_name'] = name
            title = 'Renew %s' % name
        else:
            title = 'Renew certificates that are due'

    elif command == 'revoke':
        reason = _text(payload, 'reason')
        if reason and reason not in REASONS:
            raise JobError('Unknown revocation reason.')
        args['reason'] = reason
        name = _text(payload, 'cert_name')
        if name:
            cert = certs.find_certificate(config_dir, name)
            if not cert or not cert.get('serial'):
                raise JobError('No readable certificate named %s.' % name)
            args.update(cert_path=cert['cert_path'], key_path=cert['key_path'])
            if cert.get('server'):
                args['server'] = cert['server']
            serial = cert['serial']
            on_success = lambda: certs.mark_revoked(config_dir, serial)
            title = 'Revoke %s' % ', '.join(cert['emails'])
        else:
            args['cert_path'] = _text(payload, 'cert_path')
            if not args['cert_path'] or not os.path.isfile(args['cert_path']):
                raise JobError('Enter the path of an existing .pfx or .pem certificate file.')
            args['key_path'] = _text(payload, 'key_path')
            args['passphrase'] = _secret(payload, 'passphrase')
            title = 'Revoke %s' % os.path.basename(args['cert_path'])
    else:
        raise JobError('Unknown command.')

    return command, args, title, on_success


class Job:
    def __init__(self, command, title):
        self.id = uuid.uuid4().hex
        self.command = command
        self.title = title
        self.status = 'running'
        self.error = None
        self.events = []  # (number, event); numbers only grow, so pages can resume
        self.next_event = 0
        self.pending_prompt = None
        self.started = time.time()
        self.finished = None
        self.proc = None
        self.lock = threading.Lock()
        self._cancelled = False

    def add(self, event):
        with self.lock:
            self.events.append((self.next_event, event))
            self.next_event += 1
            if len(self.events) > MAX_EVENTS:
                self._drop_old_lines()

    def _drop_old_lines(self):
        """Make room, but never drop a question or its answer."""
        excess = len(self.events) - MAX_EVENTS + MAX_EVENTS // 10
        kept = []
        for number, event in self.events:
            if excess > 0 and event.get('type') in ('log', 'output'):
                excess -= 1
            else:
                kept.append((number, event))
        self.events = kept

    def snapshot(self, since=0):
        with self.lock:
            return dict(id=self.id, command=self.command, title=self.title,
                        status=self.status, error=self.error,
                        pending_prompt=self.pending_prompt,
                        started=self.started, finished=self.finished,
                        next=self.next_event,
                        events=[event for number, event in self.events if number >= since])

    def summary(self):
        data = self.snapshot(since=self.next_event)
        del data['events']
        return data


class JobManager:
    """Runs one worker at a time; certbot locks its directories anyway."""

    def __init__(self, dirs, worker_cmd=None):
        self.dirs = dirs
        self.worker_cmd = worker_cmd or [sys.executable, '-m', 'certbot_castle.gui.worker']
        self.jobs = {}
        self.current = None
        self.closed = False  # set once the interface stops; nothing new may start
        self.lock = threading.Lock()

    def _check_idle(self):
        """Call with self.lock held."""
        if self.closed:
            raise JobError('ACME Email is stopping.')
        if self.current and self.current.status == 'running':
            raise JobError('"%s" is still running. Wait for it to finish or cancel it.'
                           % self.current.title)

    def start(self, command, args, title, on_success=None):
        with self.lock:
            self._check_idle()
            job = Job(command, title)
            args = dict(args, **self.dirs)
            env = dict(os.environ, PYTHONUNBUFFERED='1', PYTHONIOENCODING='utf-8')
            env.setdefault('PYTHONWARNINGS', 'ignore')
            job.proc = subprocess.Popen(
                self.worker_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True, encoding='utf-8',
                errors='replace', bufsize=1, env=env)
            job.proc.stdin.write(json.dumps(dict(command=command, args=args)) + '\n')
            job.proc.stdin.flush()
            self.jobs[job.id] = job
            self.current = job
            for old in sorted(self.jobs.values(), key=lambda j: j.started)[:-20]:
                del self.jobs[old.id]
        threading.Thread(target=self._read_stderr, args=(job,), daemon=True).start()
        threading.Thread(target=self._read_stdout, args=(job, on_success), daemon=True).start()
        return job

    @staticmethod
    def _read_stderr(job):
        for line in job.proc.stderr:
            line = line.rstrip()
            if line:
                job.add(dict(type='log', text=line))

    @staticmethod
    def _read_stdout(job, on_success):
        done = None
        for line in job.proc.stdout:
            try:
                event = json.loads(line)
            except ValueError:
                job.add(dict(type='output', text=line.rstrip()))
                continue
            if event.get('type') == 'done':
                done = event
                continue
            if event.get('type') == 'prompt':
                with job.lock:
                    job.pending_prompt = event.get('id')
            job.add(event)
        job.proc.wait()
        callback_error = None
        if done and done.get('ok') and on_success and not job._cancelled:
            try:
                on_success()
            except Exception as e:  # pylint: disable=broad-except
                callback_error = str(e)
        with job.lock:
            job.pending_prompt = None
            job.finished = time.time()
            if job._cancelled:
                job.status, job.error = 'cancelled', None
            elif done and done.get('ok'):
                job.status, job.error = 'succeeded', callback_error
            else:
                job.status = 'failed'
                job.error = (done or {}).get('error') or \
                    'The worker stopped unexpectedly. See the log lines above.'

    def get(self, job_id):
        return self.jobs.get(job_id)

    def answer(self, job, prompt_id, value):
        with job.lock:
            if job.status != 'running' or job.pending_prompt != prompt_id:
                raise JobError('This question is no longer waiting for an answer.')
            job.pending_prompt = None
        job.add(dict(type='answered', id=prompt_id))
        try:
            job.proc.stdin.write(json.dumps(dict(id=prompt_id, value=value)) + '\n')
            job.proc.stdin.flush()
        except OSError:
            raise JobError('The worker is no longer running.')

    def cancel(self, job):
        with job.lock:
            if job.status != 'running':
                return
            job._cancelled = True
        job.proc.terminate()

    def shutdown(self):
        """Refuse new work and cancel the running job.

        Waits for an action running under while_idle, such as a folder change,
        so that it is never cut short.
        """
        with self.lock:
            self.closed = True
            job = self.current
        if job and job.status == 'running':
            self.cancel(job)

    def close_if_idle(self):
        """Refuse new work from now on, unless a job is running (then JobError)."""
        with self.lock:
            self._check_idle()
            self.closed = True

    def while_idle(self, action):
        """Run action while no job runs, and keep new jobs from starting meanwhile."""
        with self.lock:
            self._check_idle()
            return action()
