"""Reads the certificates stored in a configuration directory."""

import datetime
import glob
import json
import os
import re

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID

REVOKED_FILE = 'gui-revoked.json'
RENEW_BEFORE_DAYS = 30

_AUTHENTICATORS = {
    'castle-interactive': 'Reply by hand',
    'castle-imap': 'IMAP mailbox',
    'castle-mapi': 'Outlook',
    'castle-tb': 'Thunderbird',
    'castle-file': 'Files',
}


def _renewal_params(path):
    """Minimal reader for the keys we need from a renewal .conf file."""
    params = {}
    try:
        with open(path, 'r', encoding='utf-8') as f:
            for line in f:
                m = re.match(r'^\s*([\w\-]+)\s*=\s*(.*?)\s*$', line)
                if m:
                    params[m.group(1)] = m.group(2)
    except OSError:
        pass
    return params


def _utc(cert, attr):
    value = getattr(cert, attr + '_utc', None)
    if value is None:
        value = getattr(cert, attr).replace(tzinfo=datetime.timezone.utc)
    return value


def _emails(cert):
    found = []
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        for name in san:
            if isinstance(name, x509.RFC822Name):
                found.append(name.value)
            elif isinstance(name, x509.DNSName) and '@' in name.value:
                found.append(name.value)
    except x509.ExtensionNotFound:
        pass
    if not found:
        found = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.EMAIL_ADDRESS)]
    return list(dict.fromkeys(found))


def _key_usage(cert):
    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return []
    names = [('digital_signature', 'digitalSignature'),
             ('content_commitment', 'contentCommitment'),
             ('key_encipherment', 'keyEncipherment'),
             ('key_agreement', 'keyAgreement')]
    return [label for attr, label in names if getattr(ku, attr)]


def _common_name(name):
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else name.rfc4514_string()


def latest_pfx(config_dir, name):
    """Newest PKCS12 container the installer wrote for a lineage, or None."""
    files = glob.glob(os.path.join(glob.escape(os.path.join(config_dir, 'live', name)), '*.pfx'))
    # isfile is false for a link to a missing file, which would have no date either.
    return max(filter(os.path.isfile, files), key=os.path.getmtime, default=None)


def revoked_serials(config_dir):
    try:
        with open(os.path.join(config_dir, REVOKED_FILE), 'r', encoding='utf-8') as f:
            return set(json.load(f))
    except (OSError, ValueError):
        return set()


def mark_revoked(config_dir, serial):
    serials = revoked_serials(config_dir)
    serials.add(serial)
    path = os.path.join(config_dir, REVOKED_FILE)
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(sorted(serials), f)


def list_certificates(config_dir):
    revoked = revoked_serials(config_dir)
    now = datetime.datetime.now(datetime.timezone.utc)
    result = []
    for conf in sorted(glob.glob(os.path.join(glob.escape(os.path.join(config_dir, 'renewal')), '*.conf'))):
        name = os.path.basename(conf)[:-len('.conf')]
        params = _renewal_params(conf)
        cert_path = os.path.join(config_dir, 'live', name, 'cert.pem')
        key_path = os.path.join(config_dir, 'live', name, 'privkey.pem')
        entry = dict(name=name, cert_path=cert_path, key_path=key_path,
                     server=params.get('server'),
                     staging='staging' in (params.get('server') or ''),
                     renews_with=_AUTHENTICATORS.get(params.get('authenticator'),
                                                     params.get('authenticator')),
                     has_pfx=latest_pfx(config_dir, name) is not None)
        try:
            with open(cert_path, 'rb') as f:
                cert = x509.load_pem_x509_certificate(f.read())
        except (OSError, ValueError) as e:
            entry.update(status='unreadable', error=str(e), emails=[name])
            result.append(entry)
            continue
        not_before, not_after = _utc(cert, 'not_valid_before'), _utc(cert, 'not_valid_after')
        serial = format(cert.serial_number, 'x')
        if serial in revoked:
            status = 'revoked'
        elif not_after <= now:
            status = 'expired'
        elif not_after <= now + datetime.timedelta(days=RENEW_BEFORE_DAYS):
            status = 'expiring'
        else:
            status = 'valid'
        entry.update(
            status=status,
            emails=_emails(cert) or [name],
            not_before=not_before.isoformat(),
            not_after=not_after.isoformat(),
            days_left=(not_after - now).days,
            serial=serial,
            issuer=_common_name(cert.issuer),
            key_usage=_key_usage(cert),
            fingerprint=cert.fingerprint(hashes.SHA256()).hex(),
        )
        result.append(entry)
    order = {'expired': 0, 'expiring': 1, 'unreadable': 2, 'valid': 3, 'revoked': 4}
    result.sort(key=lambda c: (order.get(c['status'], 9), c.get('not_after') or ''))
    return result


def find_certificate(config_dir, name):
    for cert in list_certificates(config_dir):
        if cert['name'] == name:
            return cert
    return None


def public_certificate_der(config_dir, name):
    """DER bytes of a known lineage's certificate (no private key), or None."""
    cert = find_certificate(config_dir, name)
    if not cert or cert.get('status') == 'unreadable':
        return None
    try:
        with open(cert['cert_path'], 'rb') as f:
            parsed = x509.load_pem_x509_certificate(f.read())
    except (OSError, ValueError):
        return None
    return parsed.public_bytes(serialization.Encoding.DER)
