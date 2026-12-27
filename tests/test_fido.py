import hashlib
import hmac
import os
from datetime import datetime, timezone

import pytest
from fido2.ctap import CtapError
from yubikit.oath import OATH_TYPE, CredentialData, HASH_ALGORITHM, OathSession

from picodesk import otp
from picodesk.fido import Fido, VaultStore
from picodesk.rescue import Phy, Rescue
from picodesk.transport import DeviceError, SwError

FIRMWARE = "fido"
PIN = "1234"


def make_credential(f: Fido, rp: str, user: str, pin: str):
    from fido2.ctap2.pin import ClientPin
    proto, token = f._token(pin, ClientPin.PERMISSION.MAKE_CREDENTIAL, rp)
    cdh = os.urandom(32)
    return f.ctap.make_credential(
        cdh, {"id": rp, "name": rp.title()}, {"id": user.encode(), "name": user, "displayName": user.upper()},
        [{"type": "public-key", "alg": -7}], extensions={"credProtect": 2, "largeBlobKey": True}, options={"rk": True},
        pin_uv_param=proto.authenticate(token, cdh), pin_uv_protocol=proto.VERSION)


def test_rescue(card):
    r = Rescue(card)
    assert r.info.mcu_name == "Émulation" and r.info.product_name == "Pico FIDO"
    assert r.flash().total > 0
    r.set_time()
    # L.émulateur suit l.horloge de l.hôte : seul le format est vérifiable ici.
    assert abs((r.time() - datetime.now(timezone.utc).replace(tzinfo=None)).total_seconds()) < 60


def test_pin_and_passkeys(card):
    f = Fido(card)
    assert not f.has_pin
    f.set_pin(PIN)
    assert f.has_pin
    with pytest.raises(DeviceError, match="restants avant blocage définitif : 7"):
        f.check_pin("9999")
    f.check_pin(PIN)
    f.set_pin("123456", PIN)
    f.set_pin(PIN, "123456")

    assert f.passkeys(PIN)[0] == []
    for rp, user in (("a.example", "alice"), ("a.example", "bob"), ("b.example", "carol")):
        make_credential(f, rp, user, PIN)
    creds, used, free = f.passkeys(PIN)
    assert used == 3 and free > 0
    assert {(c.rp_id, c.user_name) for c in creds} == {("a.example", "alice"), ("a.example", "bob"), ("b.example", "carol")}
    assert creds[0].algorithm == "ES256" and creds[0].curve == "P-256" and creds[0].protect == 2

    alice = next(c for c in creds if c.user_name == "alice")
    f.rename_user(PIN, alice, "alice2", "Alice Deux")
    alice = next(c for c in f.passkeys(PIN)[0] if c.cred_id == alice.cred_id)
    assert (alice.user_name, alice.display_name) == ("alice2", "Alice Deux")

    assert alice.large_blob_key
    f.write_blob(PIN, alice, b"bonjour")
    assert f.read_blob(alice) == b"bonjour" and f.blob_usage()[0] == 1
    f.write_blob(PIN, alice, None)
    assert f.read_blob(alice) is None

    f.delete_passkeys(PIN, [alice])
    assert f.passkeys(PIN)[1] == 2


def test_config(card):
    f = Fido(card)
    before = f.info.options.get("alwaysUv")
    f.toggle_always_uv(PIN)
    assert f.info.options.get("alwaysUv") != before
    f.toggle_always_uv(PIN)
    before = f.info.options.get("makeCredUvNotRqd")
    f.toggle_make_cred_uv(PIN)
    assert f.info.options.get("makeCredUvNotRqd") != before
    f.toggle_make_cred_uv(PIN)
    before = f.info.options.get("rk")
    f.toggle_resident_keys(PIN)
    assert f.info.options.get("rk") != before
    f.toggle_resident_keys(PIN)
    f.set_min_pin(PIN, 6, ["a.example"])
    assert f.info.min_pin_length == 6
    # Le PIN actuel (4) est devenu trop court : la clé exige d'en changer.
    f.set_pin("12345678", PIN)
    f.check_pin("12345678")


def test_vendor_credential(card):
    f = Fido(card)
    pin = "12345678"
    cred = f.passkeys(pin)[0][0]
    f.expire(pin, cred, datetime(2035, 1, 1))
    f.revoke(pin, cred)
    assert len(f.attestation_csr()) > 100
    f.set_pin_policy(pin, 4)
    with pytest.raises(CtapError):
        f.set_pin("abcdefgh", pin)
    st = f.vault_status()
    assert st is None or st["id"] is None  # carte non enrôlée


def test_otp(card):
    o = otp.Otp(card)
    assert all(not s.kind for s in o.slots())
    o.write(0, otp.challenge_response(b"k" * 20, False))
    o.write(1, otp.hotp(b"12345678901234567890", 8, True))
    o.write(2, otp.static_password("Bonjour1", "Français (AZERTY)", True))
    # Le firmware de développement testé n'accepte que trois emplacements distincts, même après suppression.
    with pytest.raises(DeviceError, match="trois emplacements"):
        o.write(3, otp.yubico_otp("cccccccccccc", b"123456", b"k" * 16, False))
    s = o.slots()[:3]
    o.delete(1)
    o.write(1, otp.yubico_otp("cccccccccccc", b"123456", b"k" * 16, False))
    s.append(o.slots()[1])
    assert [x.kind for x in s] == ["Challenge-réponse", "HOTP", "Mot de passe statique", "Yubico OTP"]
    assert "sans appui" in s[0].detail and "8 chiffres" in s[1].detail and "Entrée" in s[2].detail and "cccccccccccc" in s[3].detail
    for chal in (b"defi", b"x\0"):
        assert o.calculate(0, chal) == hmac.new(b"k" * 20, chal, hashlib.sha1).digest()
    o.swap(0, 1)
    assert o.slots()[1].kind == "Challenge-réponse"
    with pytest.raises(SwError):  # code d'accès faux
        o.delete(0, b"\1" * 6)
    for i in range(3):
        o.delete(i)
    assert all(not s.kind for s in o.slots())


def test_oath(card):
    s = OathSession(card)
    s.put_credential(CredentialData("moi", OATH_TYPE.TOTP, HASH_ALGORITHM.SHA1, b"12345678901234567890", digits=8, issuer="ACME"))
    s.put_credential(CredentialData("compteur", OATH_TYPE.HOTP, HASH_ALGORITHM.SHA1, b"12345678901234567890", digits=6))
    creds = {c.name: c for c in s.list_credentials()}
    assert s.calculate_code(creds["moi"], 59).value == "94287082"
    assert s.calculate_code(creds["compteur"]).value == "755224"
    assert len(s.calculate_all(59)) == 2
    s.rename_credential(creds["moi"].id, "autre", "ACME")
    s.set_key(s.derive_key("secret"))
    s2 = OathSession(card)
    assert s2.locked
    s2.validate(s2.derive_key("secret"))
    s2.unset_key()
    for c in s2.list_credentials():
        s2.delete_credential(c.id)
    assert not s2.list_credentials()


def test_reset(card):
    f = Fido(card)
    f.reset()
    assert not f.has_pin


def test_phy_roundtrip():
    raw = bytes.fromhex("00042e8a10fe0401300602000 00c0105".replace(" ", "")) + bytes.fromhex("7E02ABCD")
    p = Phy.parse(raw)
    assert p.vidpid == 0x2E8A10FE and p.led_gpio == 0x30 and p.led_driver == 5 and p.opts == 0
    p.brightness, p.usb_product = 7, "Ma clé"
    q = Phy.parse(p.encode())
    assert q.brightness == 7 and q.usb_product == "Ma clé" and q.fields[0x7E] == b"\xab\xcd" and q.led_gpio == 0x30
    with pytest.raises(ValueError):
        p.interfaces = 4


def test_vault_store(tmp_path):
    s = VaultStore(tmp_path / "v" / "vault.json")
    r = {"vault": "aa", "cred_id": "01", "package": "ff"}
    assert s.add(r) and not s.add(r) and len(s.load()) == 1
    s.remove({"ff"})
    assert s.load() == []


def test_seed_backup_and_lock(card, tmp_path):
    from picodesk import mnemonic
    f = Fido(card)
    f.reset()
    recovery = tmp_path / "x" / "verrou.txt"
    with pytest.raises(DeviceError, match="PIN"):
        f.backup_seed(None, recovery)
    f.set_pin(PIN)
    make_credential(f, "a.example", "alice", PIN)
    with pytest.raises(DeviceError, match="PIN incorrect"):
        f.backup_seed("9999", recovery)
    f.check_pin(PIN)
    assert not recovery.exists() and f.lock_state() == "off"
    words = f.backup_seed(PIN, recovery)
    assert len(words.split()) == 24 and not recovery.exists() and f.lock_state() == "off"
    f.restore_seed(PIN, words)
    assert f.backup_seed(PIN, recovery) == words
    recovery.write_text("code d'une autre clé", "utf-8")
    with pytest.raises(FileExistsError):
        f.backup_seed(PIN, recovery)
    assert recovery.read_text("utf-8") == "code d'une autre clé" and f.lock_state() == "off"
    recovery.unlink()
    assert [c.rp_id for c in f.passkeys(PIN)[0]] == ["a.example"]

    key = os.urandom(32)
    f.lock(PIN, key)
    assert f.lock_state() == "locked"
    with pytest.raises(CtapError):
        f.unlock(os.urandom(32))
    f.unlock(key)
    assert f.lock_state() == "open" and f.lock_state() == "open"
    assert f.passkeys(PIN)[1] == 1
    f.remove_lock(PIN)
    assert f.lock_state() == "off"

    other = mnemonic.encode(os.urandom(32))
    f.reset()
    f.set_pin(PIN)
    f.restore_seed(PIN, other)
    assert f.backup_seed(PIN, recovery) == other
    f.reset()
