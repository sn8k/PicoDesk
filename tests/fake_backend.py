"""Remplace www.picokeys.com pendant les tests : signe les demandes avec une autorité de test."""
import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, x448
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID, ObjectIdentifier

from picodesk.authority import Authority

CA_KEY = ec.derive_private_key(0xC0FFEE, ec.SECP256R1())
NAME = Authority.load(Path(__file__).parent / "data/test.authority").certificate.subject


def _build(subject, public, days, start=-1):
    now = datetime.now(timezone.utc)
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(NAME).public_key(public).serial_number(x509.random_serial_number())
            .not_valid_before(now + timedelta(days=start)).not_valid_after(now + timedelta(days=days)))


def issue(public: x448.X448PublicKey, serials=("0000",), days=365, start=-1) -> x509.Certificate:
    return (_build(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PicoKeys Vault")]), public, days, start)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in serials]), False).sign(CA_KEY, hashes.SHA256()))


class Backend:
    """À brancher à la place de urllib.request.urlopen."""

    def __init__(self, serials=("0000",)):
        self.serials, self.requests, self.answer = serials, [], None

    def __call__(self, request, timeout):
        self.requests.append(request)
        body = json.loads(request.data)
        self.license = base64.b64decode(body["license"])
        csr = x509.load_pem_x509_csr(body["csr"].encode())
        assert csr.is_signature_valid
        ext = csr.extensions.get_extension_for_oid(ObjectIdentifier("1.3.6.1.4.1.55555.1.2"))
        public = x448.X448PublicKey.from_public_bytes(ext.value.value)
        out = self.answer or {"certificate": issue(public, self.serials).public_bytes(Encoding.PEM).decode(), "reused": False}

        class Response:
            __enter__ = lambda s: s
            __exit__ = lambda s, *a: False
            read = lambda s, *a: json.dumps(out).encode()
        return Response()
