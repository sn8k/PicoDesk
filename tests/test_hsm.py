import hashlib
import os

import pytest
from cryptography.hazmat.primitives import cmac, hashes, hmac
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.x963kdf import X963KDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from picodesk import hsm
from picodesk.hsm import OPT_RRC, OPT_RRC_ONLY, Hsm, combine_shares, decode_xpub
from picodesk.transport import DeviceError, SwError

FIRMWARE = "hsm"
PIN, SO = "648219", "57621880aabbccdd"
SHARES = [bytes(range(32)), os.urandom(32)]


@pytest.fixture(scope="module")
def h(card):
    h = Hsm(card)
    h.initialize(PIN, SO, 3, OPT_RRC | OPT_RRC_ONLY, domains=3)
    h = Hsm(card)
    h.verify(PIN)
    h.setup_domain(0, 2)
    d = h.domains()
    assert len(d) == 3 and d[0].missing == 2 and not d[1].exists
    for s in SHARES:
        h.import_share(0, s)
    d = h.domains()[0]
    assert d.missing == 0 and d.kcv == hsm.dkek_kcv(combine_shares(SHARES)).hex().upper()
    return h


def test_pins(h):
    h.change_pin(PIN, "123456")
    h.change_pin("123456", PIN)
    with pytest.raises(SwError) as e:
        h.verify("000000")
    assert e.value.sw == 0x63C2
    h.unblock_pin(SO, None)
    h.unblock_pin(SO, PIN)
    h.verify(PIN)


@pytest.mark.parametrize("curve", ["secp256r1", "secp384r1", "secp521r1", "secp256k1", "brainpoolP256r1"])
def test_ec(h, curve):
    kid = h.generate("EC", curve, f"EC {curve}")
    k = h.key(kid)
    assert k.kind == "EC" and k.curve == curve and k.label == f"EC {curve}"
    msg = b"m" * 100
    k.public_key.verify(h.sign(k, "EC-SHA256", msg), msg, ec.ECDSA(hashes.SHA256()))
    big = b"z" * 9000
    k.public_key.verify(h.sign(k, "EC-SHA512", big), big, ec.ECDSA(hashes.SHA512()))
    if curve == "secp256r1":
        peer = ec.generate_private_key(ec.SECP256R1())
        z = h.ecdh(k, peer.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))
        assert peer.exchange(ec.ECDH(), k.public_key) in z
    h.delete_key(kid)


def test_edwards(h):
    k = h.key(h.generate("EC", "ed25519", "ed"))
    assert isinstance(k.public_key, ed25519.Ed25519PublicKey)
    k.public_key.verify(h.sign(k, "EDDSA", b"salut"), b"salut")
    k = h.key(h.generate("EC", "x25519", "x"))
    assert k.curve == "x25519" and isinstance(k.public_key, x25519.X25519PublicKey)


def test_rsa(h):
    k = h.key(h.generate("RSA", 2048, "rsa"))
    pub = k.public_key
    assert k.bits == 2048
    for name, pad in (("RSA-PKCS1-SHA256", padding.PKCS1v15()), ("RSA-PSS-SHA256", padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.AUTO))):
        for msg in (b"court", b"long" * 2000):
            pub.verify(h.sign(k, name, msg), msg, pad, hashes.SHA256())
    assert h.decrypt_rsa(k, "RSA-PKCS1", pub.encrypt(b"secret", padding.PKCS1v15())) == b"secret"
    oaep = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)
    assert h.decrypt_rsa(k, "RSA-OAEP", pub.encrypt(b"secret", oaep)) == b"secret"


def test_aes(h):
    raw = os.urandom(32)
    k = h.key(h.import_plain(raw, combine_shares(SHARES), h.domains()[0], "aes"))
    assert k.kind == "AES" and k.bits == 256 and k.label == "aes"
    iv, n12, aad = os.urandom(16), os.urandom(12), b"aad"
    data = os.urandom(3000)
    pad = data + bytes(-len(data) % 16)
    for name, mode, d in (("AES-CBC", modes.CBC(iv), pad), ("AES-ECB", modes.ECB(), pad[:64]), ("AES-CTR", modes.CTR(iv), data)):
        e = Cipher(algorithms.AES(raw), mode).encryptor()
        ct = e.update(d) + e.finalize()
        assert h.cipher(k, name, d, iv, b"", True) == ct, name
        assert h.cipher(k, name, ct, iv, b"", False) == d, name
    for name in ("AES-CFB", "AES-OFB"):
        assert h.cipher(k, name, h.cipher(k, name, data, iv, b"", True), iv, b"", False) == data
    short = data[:500]
    for name, a in (("AES-GCM", AESGCM(raw)), ("AES-CCM", AESCCM(raw)), ("CHACHAPOLY", ChaCha20Poly1305(raw))):
        ct = h.cipher(k, name, short, n12, aad, True)
        assert ct == a.encrypt(n12, short, aad), name
        assert h.cipher(k, name, ct, n12, aad, False) == short
    ct = h.cipher(k, "AES-XTS", short, iv, b"", True)
    assert h.cipher(k, "AES-XTS", ct, iv, b"", False) == short

    c = cmac.CMAC(algorithms.AES(raw)); c.update(short)
    assert h.mac(k, "CMAC", short) == c.finalize()
    m = hmac.HMAC(raw, hashes.SHA384()); m.update(short)
    assert h.mac(k, "HMAC-SHA384", short) == m.finalize()
    assert h.kdf(k, "HKDF-SHA256", b"info", b"sel", 77) == HKDF(hashes.SHA256(), 77, b"sel", b"info").derive(raw)
    assert h.kdf(k, "PBKDF2-SHA512", b"", b"selsel", 40, 1000) == hashlib.pbkdf2_hmac("sha512", raw, b"selsel", 1000, 40)
    assert h.kdf(k, "X963-SHA256", b"info", b"", 50) == X963KDF(hashes.SHA256(), 50, b"info").derive(raw)


def test_generate_aes_policy(h):
    k = h.key(h.generate("AES", 128, "limité", counter=2, allowed=[0x18]))
    assert k.bits == 128 and k.counter == 2 and k.allowed == b"\x18"
    h.mac(k, "CMAC", b"a")
    assert h.key(k.id).counter == 1
    with pytest.raises(SwError):
        h.cipher(k, "AES-CBC", bytes(16), b"", b"", True)


def test_import_private(h):
    dkek, dom = combine_shares(SHARES), h.domains()[0]
    key = ec.generate_private_key(ec.SECP256R1())
    k = h.key(h.import_plain(key, dkek, dom, "importée"))
    assert k.public_key == key.public_key() and k.domain == 0
    key = rsa.generate_private_key(65537, 2048)
    k = h.key(h.import_plain(key, dkek, dom, "rsa importée"))
    assert k.public_key.public_numbers() == key.public_key().public_numbers()
    key.public_key().verify(h.sign(k, "RSA-PKCS1-SHA256", b"m"), b"m", padding.PKCS1v15(), hashes.SHA256())
    with pytest.raises(DeviceError):
        h.import_plain(key, bytes(32), dom, "x")


def test_wrap_unwrap(h):
    kid = h.generate("EC", "secp256r1", "voyage")
    pub = h.key(kid).public_key
    blob = h.wrap(kid)
    h.delete_key(kid)
    k = h.key(h.unwrap(blob))
    assert k.public_key == pub and k.label == "voyage"
    pub.verify(h.sign(k, "EC-SHA256", b"m"), b"m", ec.ECDSA(hashes.SHA256()))


def test_domains(h):
    h.setup_domain(1, 1)
    h.import_share(1, bytes(32))
    kid = h.generate("AES", 256, "domaine 1", domain=1)
    assert h.key(kid).domain == 1
    with pytest.raises(SwError):
        h.delete_domain(1)
    h.delete_key(kid)
    h.delete_domain(1)
    assert not h.domains()[1].exists


def test_objects(h):
    big = os.urandom(2500)
    h.import_data(big, "Objet public", False)
    h.import_data(b"prive", "Objet privé", True)
    from datetime import datetime
    from cryptography import x509
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "AC test")])
    crt = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
           .not_valid_before(datetime(2026, 1, 1)).not_valid_after(datetime(2030, 1, 1)).sign(key, hashes.SHA256()))
    h.import_certificate(crt.public_bytes(Encoding.PEM), "Racine")
    inv = h.inventory()
    got = {(o.label, o.private): h.read_data(o) for o in inv.data}
    assert got == {("Objet public", False): big, ("Objet privé", True): b"prive"}
    root = next(c for c in inv.certs if c.label == "Racine")
    assert root.x509 == crt and inv.certs[0].cvc.chr
    for o in inv.data:
        h.delete_data(o)
    h.delete_certificate(root.fid)
    inv = h.inventory()
    assert not inv.data and all(c.label != "Racine" for c in inv.certs)


def test_label(h):
    kid = h.generate("AES", 256, "avant")
    h.set_label(kid, "après é")
    assert h.key(kid).label == "après é"


def test_bip32(h):
    # Vecteur de test n°1 de BIP32
    h.hd_init(0, "secp256k1", bytes.fromhex("000102030405060708090a0b0c0d0e0f"))
    assert h.hd_derive(0, "m") == ("xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8")
    x = h.hd_derive(0, "m/0h/1")
    assert x == "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ"
    d = decode_xpub(x)
    assert d["depth"] == 2 and d["child"] == "1"
    digest = hashlib.sha256(b"tx").digest()
    pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), bytes.fromhex(d["public"]))
    pub.verify(h.hd_sign(0, "m/0h/1", digest), digest, ec.ECDSA(Prehashed(hashes.SHA256())))


def test_dkek_file():
    blob = hsm.create_dkek_share("mot de passe", SHARES[0])
    assert len(blob) == 64 and hsm.open_dkek_share(blob, "mot de passe") == SHARES[0]


@pytest.mark.parametrize("kind, param", [("EC", "secp256r1"), ("EC", "secp384r1"), ("EC", "ed25519"), ("RSA", 2048)])
def test_x509(h, kind, param):
    from cryptography import x509
    k = h.key(h.generate(kind, param, "tls"))
    req = x509.load_der_x509_csr(h.csr(k, hsm.common_name("CN=Alice,O=Exemple")))
    assert req.is_signature_valid and req.subject.rfc4514_string() == "CN=Alice,O=Exemple"
    crt = h.self_signed(k, hsm.common_name("Alice"), 30)
    h.attach_certificate(k, crt)
    again = h.key(k.id)
    assert again.x509 == crt and again.type_name == k.type_name
    other = h.key(h.generate("EC", "secp256r1", "autre"))
    with pytest.raises(DeviceError):
        h.attach_certificate(other, crt)
    for x in (k, other):
        h.delete_key(x.id)


def test_vault_absent(card):
    from picodesk.appvault import AppVault
    Hsm(card)
    assert AppVault(card).status() is None


def test_public_key_login(card):  # en dernier : réinitialise le HSM
    h = Hsm(card)
    h.initialize(PIN, SO, 3, OPT_RRC | hsm.OPT_COMBINED, domains=1, puk=(3, 2))
    h = Hsm(card)
    h.verify(PIN)
    keys = [ec.generate_private_key(c()) for c in (ec.SECP256R1, ec.SECP384R1)]
    for i, k in enumerate(keys):
        h.register_puk(k.public_key(), f"ADMIN{i}")
    with pytest.raises(DeviceError):
        h.register_puk(keys[0].public_key(), "ADMIN")
    st = h.puk_status()
    assert (st.total, st.missing, st.needed, st.done) == (3, 1, 2, 0)
    h = Hsm(card)
    h.verify(PIN)
    with pytest.raises(SwError):
        h.generate("AES", 256, "refusée")
    message = h.puk_challenge()
    with pytest.raises(SwError):
        h.puk_authenticate("ADMIN0", hsm.sign_challenge(keys[1], message))
    for i, k in enumerate(keys):
        h.puk_authenticate(f"ADMIN{i}", hsm.sign_challenge(k, message))
    assert h.puk_status().done == 2
    h.generate("AES", 256, "permise")
