"""Rattachement à un coffre : enveloppe, certificat, puis échange complet avec les firmwares émulés (autorité de test)."""
import json
import os
import urllib.error
from pathlib import Path

import pytest
from conftest import open_card
from fake_backend import Backend, issue

from picodesk import enroll
from picodesk.appvault import AppVault
from picodesk.enroll import Envelope
from picodesk.session import Device
from picodesk.transport import DeviceError

OFFICIAL = Path(__file__).parent / "data/enrollment-official.json"  # écrite par pico-vault-enroller 2.0.1


@pytest.fixture
def backend(monkeypatch):
    b = Backend()
    monkeypatch.setattr(enroll.urllib.request, "urlopen", b)
    return b


@pytest.fixture
def licence(tmp_path):
    p = tmp_path / "licence.bin"
    p.write_bytes(b"licence\x00\xff")
    return p


def test_official_envelope():
    e = Envelope.open(OFFICIAL, "phrase de test")
    assert e.label == "Bureau" and e.kvault == bytes(range(32)) and e.boards() == ["0000", "E6605481DB318236"]
    assert enroll.describe(OFFICIAL).id == e.id
    e.check_board("E6605481DB318236")
    with pytest.raises(DeviceError, match="Phrase secrète"):
        Envelope.open(OFFICIAL, "autre phrase")


def test_envelope_and_certificate(tmp_path, backend, licence):
    e = Envelope.create("une bonne phrase", " Maison / été ", tmp_path)
    assert e.path.name == f"enrollment-{e.id[:12]}-Maison_t.json" and "kvault" not in e.path.read_text()
    with pytest.raises(DeviceError, match="pas encore"):
        e.check_board("0000")
    first = e.private
    e.request_certificate(licence)
    assert backend.license == b"licence\x00\xff" and backend.requests[0].full_url == enroll.BACKEND
    assert "une bonne phrase" not in backend.requests[0].data.decode()
    assert enroll._raw(e.private.public_key()) == enroll._raw(first.public_key())
    vault, first_key = e.kvault, enroll._raw(e.private.public_key())
    e = Envelope.open(e.path, "une bonne phrase")
    e.request_certificate(licence)  # renouvellement : autre paire de clés, même coffre
    e = Envelope.open(e.path, "une bonne phrase")
    assert e.kvault == vault and enroll._raw(e.private.public_key()) != first_key
    assert e.certificate_pem().startswith(b"-----BEGIN CERTIFICATE-----")
    with pytest.raises(DeviceError, match="ne couvre pas"):
        e.check_board("1234")
    e.certificate = issue(e.private.public_key(), days=-1, start=-9)
    with pytest.raises(DeviceError, match="expiré"):
        e.check_board("0000")


def test_backend_failures_leave_the_envelope_alone(tmp_path, backend, licence, monkeypatch):
    import io

    from cryptography.hazmat.primitives.asymmetric import x448
    from cryptography.hazmat.primitives.serialization import Encoding
    e = Envelope.create("une bonne phrase", "", tmp_path)
    before = e.path.read_bytes()
    other = issue(x448.X448PrivateKey.generate().public_key()).public_bytes(Encoding.PEM).decode()
    for answer, why in (({"certificate": other}, "ne correspond pas"), ({"error": "invalid license"}, "invalid license"), ({"certificate": "x"}, "pas rendu")):
        backend.answer = answer
        with pytest.raises(DeviceError, match=why):
            e.request_certificate(licence)

    def refuse(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 403, "no", {}, io.BytesIO(b"license expired"))
    monkeypatch.setattr(enroll.urllib.request, "urlopen", refuse)
    with pytest.raises(DeviceError, match="403.*license expired"):
        e.request_certificate(licence)
    with pytest.raises(DeviceError, match="licence illisible"):
        e.request_certificate(tmp_path / "absent")
    assert e.path.read_bytes() == before and e.certificate is None


def test_listing_ignores_other_files(tmp_path, monkeypatch):
    monkeypatch.setenv("APPDATA", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    assert enroll.listing() == []
    e = Envelope.create("une bonne phrase", "Maison")
    (enroll.folder() / "autre.json").write_text(json.dumps({"a": 1}))
    (enroll.folder() / "casse.json").write_text("[")
    assert [(x.path, x.label, x.id) for x in enroll.listing()] == [(e.path, "Maison", e.id)]


@pytest.fixture
def envelope(tmp_path, backend, licence):
    e = Envelope.create("une bonne phrase", "Maison", tmp_path)
    e.request_certificate(licence)
    return e


@pytest.fixture
def device(request):
    c = open_card(request.param)
    yield Device(c, None)
    c.close()


@pytest.mark.parametrize("device", ["fido"], indirect=True)
def test_attach_fido(device, envelope):
    from fido2.ctap2.pin import ClientPin
    d = device
    with pytest.raises(DeviceError, match="Définissez d'abord"):
        enroll.unlock(d, "fido", "123456")
    d.fido.set_pin("123456")
    st = enroll.unlock(d, "fido", "123456")
    assert st["id"] is None and st["ready"] and st["protocol"] == 2
    assert enroll.attach(d, "fido", "123456", envelope) == envelope.id
    st = d.fido.vault_status()
    assert (st["id"], st["label"], st["stored"]) == (envelope.id, "Maison", True)

    # copie d'une passkey, suppression, puis restauration
    h, rp = os.urandom(32), "example.org"
    cp = ClientPin(d.fido.ctap)
    tok = cp.get_pin_token("123456", ClientPin.PERMISSION.MAKE_CREDENTIAL, rp)
    d.fido.ctap.make_credential(h, {"id": rp, "name": rp}, {"id": b"u", "name": "alice"}, [{"type": "public-key", "alg": -7}], options={"rk": True},
                                pin_uv_param=cp.protocol.authenticate(tok, h), pin_uv_protocol=cp.protocol.VERSION)
    cred = d.fido.passkeys("123456")[0][0]
    copy = d.fido.vault_export("123456", cred, 1, envelope.id, "0000")
    d.fido.delete_passkeys("123456", [cred])
    assert not d.fido.passkeys("123456")[0]
    d.fido.vault_import("123456", copy)
    assert [c.user_name for c in d.fido.passkeys("123456")[0]] == ["alice"]

    d.fido.vault_unenroll("123456")
    assert d.fido.vault_status()["id"] is None


@pytest.mark.parametrize("device", ["fido"], indirect=True)
def test_foreign_certificate_is_refused(device, envelope):
    """Un certificat signé par une autre autorité : le firmware refuse, PicoDesk l'explique."""
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ed448
    c = envelope.certificate
    envelope.certificate = (x509.CertificateBuilder().subject_name(c.subject).issuer_name(c.issuer).public_key(c.public_key()).serial_number(1)
                            .not_valid_before(c.not_valid_before_utc).not_valid_after(c.not_valid_after_utc).sign(ed448.Ed448PrivateKey.generate(), None))
    device.fido.set_pin("123456")
    with pytest.raises(DeviceError, match="refusé le certificat"):
        enroll.attach(device, "fido", "123456", envelope)
    assert device.fido.vault_status()["id"] is None


@pytest.mark.parametrize("app,secret,bad", [("pgp", "12345678", "87654321"), ("piv", "123456", "654321")])
@pytest.mark.parametrize("device", ["pgp"], indirect=True)
def test_attach_ccid(device, envelope, app, secret, bad):
    d = device
    with pytest.raises(Exception):
        enroll.unlock(d, app, bad)
    assert enroll.attach(d, app, secret, envelope) == envelope.id
    st = enroll.unlock(d, app, secret)
    assert (st["id"], st["label"]) == (envelope.id, "Maison")
    other = "piv" if app == "pgp" else "pgp"  # chaque application se rattache séparément
    assert enroll.unlock(d, other, {"pgp": "12345678", "piv": "123456"}[other])["id"] is None
    enroll.unlock(d, app, secret)
    AppVault(d.card).leave()
    assert AppVault(d.card).status()["id"] is None


@pytest.mark.parametrize("device", ["pgp"], indirect=True)
def test_openpgp_key_copy(device, envelope):
    from yubikit.openpgp import KEY_REF, OID
    d = device
    enroll.attach(d, "pgp", "12345678", envelope)
    d.pgp.s.generate_ec_key(KEY_REF.SIG, OID.SECP256R1)
    before = d.pgp.s.get_public_key(KEY_REF.SIG).public_numbers()
    enroll.unlock(d, "pgp", "12345678")
    copy = AppVault(d.card).export("openpgp", {1: "Signature"}, "0000")[0]
    d.pgp.s.generate_ec_key(KEY_REF.SIG, OID.SECP256R1)
    assert d.pgp.s.get_public_key(KEY_REF.SIG).public_numbers() != before
    enroll.unlock(d, "pgp", "12345678")
    AppVault(d.card).restore(copy)
    assert d.app("pgp", fresh=True).s.get_public_key(KEY_REF.SIG).public_numbers() == before
