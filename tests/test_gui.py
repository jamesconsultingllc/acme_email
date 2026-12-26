import datetime
import http.client
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAKE_CLI = os.path.join(ROOT, 'tests', 'fake_cli')
sys.path.insert(0, ROOT)

# The worker is started with the stand-in module passed in explicitly, so the
# tests can never reach the real cli.py or an ACME server.
WORKER = [sys.executable, '-c',
          'import sys; sys.path[:0] = [%r, %r]; import cli; assert cli.__file__.startswith(%r); '
          'from certbot_castle.gui import worker; worker.main(cli)' % (FAKE_CLI, ROOT, FAKE_CLI)]

from certbot_castle.gui import certs  # noqa: E402
from certbot_castle.gui.jobs import JobError, build_job  # noqa: E402
from certbot_castle.gui.server import COOKIE, App  # noqa: E402


def make_lineage(config_dir, name, email, days_left=200, server='https://acme.invalid/directory'):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, email)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=365 - days_left))
            .not_valid_after(now + datetime.timedelta(days=days_left))
            .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(email)]), critical=False)
            .sign(key, hashes.SHA256()))
    live = os.path.join(config_dir, 'live', name)
    os.makedirs(live)
    os.makedirs(os.path.join(config_dir, 'renewal'), exist_ok=True)
    with open(os.path.join(live, 'cert.pem'), 'wb') as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(os.path.join(live, 'privkey.pem'), 'wb') as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    with open(os.path.join(live, '0000_cert.pfx'), 'wb') as f:
        f.write(b'pfx-bytes')
    with open(os.path.join(config_dir, 'renewal', name + '.conf'), 'w') as f:
        f.write('[renewalparams]\nauthenticator = castle-imap\nserver = %s\n' % server)
    return cert


class GuiTest(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.app = App(config_dir=self.dir, work_dir=os.path.join(self.dir, 'work'),
                       logs_dir=os.path.join(self.dir, 'logs'), worker_cmd=WORKER,
                       ca_dir=os.path.join(self.dir, 'devca'))
        self.app.serve_in_thread()
        self.addCleanup(self.app.close)
        self.cookie = '%s=%s' % (COOKIE, self.app.token)

    def call(self, method, path, body=None, headers=None, cookie=True):
        conn = http.client.HTTPConnection('127.0.0.1', self.app.port, timeout=10)
        send = {'X-ACME-Email': '1', 'Content-Type': 'application/json'} if method == 'POST' else {}
        if cookie:
            send['Cookie'] = self.cookie
        send.update(headers or {})
        conn.request(method, path, json.dumps(body) if body is not None else None, send)
        response = conn.getresponse()
        data = response.read()
        conn.close()
        return response, data

    def wait(self, job_id, until):
        for _ in range(200):
            _, data = self.call('GET', '/api/jobs/%s' % job_id)
            snapshot = json.loads(data)
            if until(snapshot):
                return snapshot
            time.sleep(0.05)
        self.fail('timed out: %s' % snapshot)

    def test_access_is_restricted(self):
        self.assertEqual(self.call('GET', '/api/state', cookie=False)[0].status, 403)
        self.assertEqual(self.call('GET', '/?token=wrong', cookie=False)[0].status, 403)
        response, _ = self.call('GET', '/?token=%s' % self.app.token, cookie=False)
        self.assertEqual(response.status, 303)
        self.assertIn(self.app.token, response.getheader('Set-Cookie'))
        self.assertEqual(self.call('GET', '/api/state')[0].status, 200)
        self.assertEqual(self.call('GET', '/api/state', headers={'Host': 'evil.example'})[0].status, 403)
        self.assertEqual(self.call('POST', '/api/jobs', {}, headers={'X-ACME-Email': '0'})[0].status, 403)
        self.assertEqual(self.call('POST', '/api/jobs', {}, headers={'Origin': 'http://evil.example'})[0].status, 403)

    def test_lists_certificates_and_serves_pfx(self):
        make_lineage(self.dir, 'me_example.com', 'me@example.com')
        make_lineage(self.dir, 'old_example.com', 'old@example.com', days_left=5,
                     server='https://acme-staging.invalid/directory')
        _, data = self.call('GET', '/api/certificates')
        listed = json.loads(data)['certificates']
        self.assertEqual([c['status'] for c in listed], ['expiring', 'valid'])
        self.assertEqual(listed[1]['emails'], ['me@example.com'])
        self.assertTrue(listed[0]['staging'])
        self.assertEqual(listed[1]['renews_with'], 'IMAP mailbox')
        response, data = self.call('GET', '/api/certificates/me_example.com/pfx')
        self.assertEqual((response.status, data), (200, b'pfx-bytes'))
        self.assertEqual(self.call('GET', '/api/certificates/..%2F..%2Fetc/pfx')[0].status, 404)

    def test_request_validation(self):
        ok = dict(command='cert', emails=['me@example.com'], agree_tos=True, passphrase='x')
        build_job(ok, self.dir)
        for change in (dict(emails=[]), dict(emails=['*@example.com']), dict(agree_tos=False),
                       dict(passphrase=''), dict(method='imap'), dict(method='nope')):
            with self.assertRaises(JobError):
                build_job(dict(ok, **change), self.dir)
        _, args, _, _ = build_job(dict(ok, passphrase='', no_passphrase=True, method='imap',
                                       login='u', password=' p ', host='h', smtp_host='s',
                                       port='993'), self.dir)
        self.assertTrue(args['imap'] and args['no_passphrase'])
        self.assertEqual((args['password'], args['port']), (' p ', '993'))
        response, data = self.call('POST', '/api/jobs', dict(command='cert', emails=['bad']))
        self.assertEqual(response.status, 400)
        self.assertIn('not a valid email', json.loads(data)['error'])

    def test_job_prompts_are_bridged(self):
        body = dict(command='cert', emails=['me@example.com'], agree_tos=True, passphrase='x')
        response, data = self.call('POST', '/api/jobs', body)
        self.assertEqual(response.status, 201)
        job_id = json.loads(data)['id']
        self.assertEqual(self.call('POST', '/api/jobs', body)[0].status, 400)  # one at a time

        snap = self.wait(job_id, lambda s: s['pending_prompt'])
        prompt = snap['events'][-1]
        self.assertEqual((prompt['kind'], prompt['text']), ('text', 'Subject: '))
        self.call('POST', '/api/jobs/%s/answer' % job_id, dict(id=prompt['id'], value='ACME: abc'))
        snap = self.wait(job_id, lambda s: s['pending_prompt'])
        prompt = snap['events'][-1]
        self.assertEqual(prompt['kind'], 'secret')
        self.assertEqual(self.call('POST', '/api/jobs/%s/answer' % job_id, dict(id=99, value=''))[0].status, 400)
        self.call('POST', '/api/jobs/%s/answer' % job_id, dict(id=prompt['id'], value='pw'))

        snap = self.wait(job_id, lambda s: s['status'] != 'running')
        self.assertEqual(snap['status'], 'succeeded')
        output = '\n'.join(e['text'] for e in snap['events'] if e['type'] == 'output')
        self.assertIn('-----BEGIN ACME RESPONSE-----\nACME: abc|pw\n-----END ACME RESPONSE-----', output)
        self.assertEqual([e['text'] for e in snap['events'] if e['type'] == 'notify'],
                         ['Challenge sent to me@example.com'])
        self.assertFalse(any('"x"' in json.dumps(e) for e in snap['events']))

    def test_development_certificates(self):
        self.assertFalse(json.loads(self.call('GET', '/api/dev')[1])['ca']['exists'])
        self.assertEqual(self.call('GET', '/api/dev/root')[0].status, 404)
        response, data = self.call('POST', '/api/dev/create', dict(names=['localhost', '127.0.0.1']))
        self.assertEqual(response.status, 201)
        cert_id = json.loads(data)['id']
        state = json.loads(self.call('GET', '/api/dev')[1])
        self.assertEqual(state['certificates'][0]['names'], ['localhost', '127.0.0.1'])
        self.assertEqual(self.call('GET', '/api/dev/%s/pfx' % cert_id)[0].status, 200)
        root = self.call('GET', '/api/dev/root')[1]
        self.assertIn(b'BEGIN CERTIFICATE', root)
        self.assertNotIn(b'PRIVATE KEY', root)
        self.assertEqual(self.call('GET', '/api/dev/..%2F..%2Fx/pfx')[0].status, 404)
        self.assertEqual(self.call('POST', '/api/dev/delete', dict(id='../..'))[0].status, 400)
        self.assertEqual(self.call('POST', '/api/dev/create', dict(names=['https://x']))[0].status, 400)
        self.assertEqual(self.call('POST', '/api/dev/create', dict(names=['x.test']), cookie=False)[0].status, 403)
        self.assertEqual(self.call('POST', '/api/dev/delete', dict(id=cert_id))[0].status, 200)
        self.assertEqual(json.loads(self.call('GET', '/api/dev')[1])['certificates'], [])

    def test_failure_and_cancel(self):
        body = dict(command='cert', emails=['me@example.com'], agree_tos=True, dry_run=True)
        job_id = json.loads(self.call('POST', '/api/jobs', body)[1])['id']
        for value in ('ACME: abc', 'pw'):
            snap = self.wait(job_id, lambda s: s['pending_prompt'])
            self.call('POST', '/api/jobs/%s/answer' % job_id, dict(id=snap['pending_prompt'], value=value))
        snap = self.wait(job_id, lambda s: s['status'] != 'running')
        self.assertEqual((snap['status'], snap['error']), ('failed', 'Simulated failure'))

        job_id = json.loads(self.call('POST', '/api/jobs', body)[1])['id']
        self.wait(job_id, lambda s: s['pending_prompt'])
        self.call('POST', '/api/jobs/%s/cancel' % job_id, {})
        self.assertEqual(self.wait(job_id, lambda s: s['status'] != 'running')['status'], 'cancelled')

    def test_revoke_marks_certificate(self):
        make_lineage(self.dir, 'me_example.com', 'me@example.com')
        body = dict(command='revoke', cert_name='me_example.com', reason='superseded')
        job_id = json.loads(self.call('POST', '/api/jobs', body)[1])['id']
        snap = self.wait(job_id, lambda s: s['status'] != 'running')
        self.assertEqual(snap['status'], 'succeeded')
        self.assertTrue(any(os.path.join('me_example.com', 'cert.pem') in e['text']
                            for e in snap['events'] if e['type'] == 'notify'))
        self.assertEqual(certs.list_certificates(self.dir)[0]['status'], 'revoked')
        self.assertEqual(self.call('POST', '/api/jobs', dict(command='revoke', cert_name='nope'))[0].status, 400)


if __name__ == '__main__':
    unittest.main()
