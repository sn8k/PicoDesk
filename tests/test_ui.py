"""Pilote la vraie interface contre les émulateurs : chaque dialogue est rempli puis validé."""
import os
import time
from pathlib import Path

import pytest
from conftest import PORTS, open_card
from PySide6.QtCore import QCoreApplication, QEvent, QSettings, Qt
from PySide6.QtWidgets import QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QLineEdit, QPlainTextEdit, QSpinBox

from picodesk.otp import LAYOUTS
from picodesk.ui.widgets import selected

SHOTS = os.environ.get("PICODESK_SHOTS")


class Ui:
    def __init__(self, tmp):
        self.tmp, self.answers, self.seen, self.n = tmp, [], [], 0
        self.ceremony = None

    def fill(self, form):
        if hasattr(form, "steps"):  # rattachement guidé : se déroule tout seul, ou suivant self.ceremony
            script = iter(self.ceremony(form)) if self.ceremony else None
            end = time.time() + 30
            while not form.result() and form.step != "over":
                QApplication.processEvents()
                if script:
                    next(script, None)
                assert time.time() < end, (form.step, form.note.text())
                time.sleep(0.01)
            self.seen.append(form.windowTitle())
            return form.result()
        if not hasattr(form, "widgets"):  # simple affichage
            self.seen.append(form.windowTitle())
            self.text = form.findChild(QPlainTextEdit).toPlainText()
            self.shot("txt", form)
            return QDialog.Accepted
        assert self.answers, f"dialogue inattendu : {form.windowTitle()}"
        values = self.answers.pop(0)
        for k, v in (values(form) if callable(values) else values).items():
            w = form.widgets[k][1]
            if isinstance(w, QLineEdit):
                w.setText(v)
            elif isinstance(w, QSpinBox):
                w.setValue(v)
            elif isinstance(w, QCheckBox):
                w.setChecked(v)
            elif isinstance(w, QPlainTextEdit):
                w.setPlainText(v)
            elif isinstance(w, QComboBox):
                assert w.findText(v) >= 0, (v, [w.itemText(i) for i in range(w.count())])
                w.setCurrentText(v)
            else:
                w.edit.setText(v)
        if form.typed:
            assert not form.ok.isEnabled()
            form.confirm.setText(form.typed)
        self.shot("dlg", form)
        assert form.ok.isEnabled()
        form._submit()
        assert form.result() == QDialog.Accepted, (form.windowTitle(), form.error.text())
        self.seen.append(form.windowTitle())
        return QDialog.Accepted

    def do(self, fn, *answers, error=None, timeout=60):
        self.answers = list(answers)
        self.win.toast.hide()
        self.win.toast_text.setText("")
        fn()
        self.settle(timeout)
        assert not self.answers, f"dialogues non affichés : {self.answers}"
        bad = self.win.toast_text.text() if self.win.toast.objectName() == "toastError" and self.win.toast_text.text() else ""
        if error:
            assert error in bad, bad
        else:
            assert not bad, bad

    def settle(self, timeout=60):
        end, quiet = time.time() + timeout, 0
        while quiet < 3:
            QApplication.processEvents()
            QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)
            quiet = quiet + 1 if not self.win.busy and self.win.worker.jobs.empty() else 0
            assert time.time() < end, "délai dépassé"
            time.sleep(0.01)

    def page(self, key):
        self.do(lambda: self.win.show_page(key))
        self.shot(key)
        return self.win.pages[key]

    def shot(self, name, w=None):
        if SHOTS:
            self.n += 1
            QApplication.processEvents()
            (w or self.win).grab().save(f"{SHOTS}/{self.kind}-{self.n:02d}-{name}.png")


@pytest.fixture
def ui(request, tmp_path, monkeypatch):
    from picodesk.ui import theme, widgets, window
    kind = request.param
    open_card(kind).close()  # mémoire vierge
    monkeypatch.setenv("PICODESK_EMU", f"127.0.0.1:{PORTS[kind]}")
    monkeypatch.setenv("PICODESK_DATA", str(tmp_path))
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))  # jamais le vrai dossier d'enveloppes
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "roaming"))
    monkeypatch.setenv("PICODESK_SSH_DIR", str(tmp_path / "ssh"))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "gitconfig"))
    app = QApplication.instance() or QApplication([])
    app.setStyle("Fusion")
    app.setPalette(theme.palette())
    app.setStyleSheet(theme.QSS)
    u = Ui(tmp_path)
    u.kind = kind
    monkeypatch.setattr(QDialog, "exec", lambda d: u.fill(d))
    monkeypatch.setattr(widgets.Form, "exec", lambda d: u.fill(d), raising=False)
    monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(lambda p, t, name="", pat="": (str(tmp_path / name), pat)))
    u.win = window.Window(QSettings(str(tmp_path / "s.ini"), QSettings.IniFormat))
    u.win.setAttribute(Qt.WA_DontShowOnScreen)
    u.win.show()
    end = time.time() + 20
    while not u.win.state:
        app.processEvents()
        assert time.time() < end, u.win.toast_text.text()
        time.sleep(0.01)
    u.settle()
    yield u
    u.win.close()


@pytest.mark.parametrize("ui", ["fido"], indirect=True)
def test_fido(ui):
    w = ui.win
    ui.shot("home")
    for k in ("config", "security", "firmware", "app", "help", "about"):
        if not w.buttons[k].isHidden():
            ui.page(k)
    assert w.buttons["hsm"].isHidden() and w.buttons["pgp"].isHidden()
    d = ui.page("dash")
    ui.do(d.change_pin, {"new": "123456", "again": "123456"})
    ui.shot("dash-pin")
    p = ui.page("fidoinit")
    ui.do(p.always.click, {"pin": "123456"})
    assert p.always.isChecked()
    ui.do(p.always.click)
    assert not p.always.isChecked()
    ui.do(p.min_pin, {"len": 6, "rps": "example.org"})
    assert "6" in p.minlen.text()

    from fido2.ctap2.pin import ClientPin

    def make(dev):
        ctap = dev.fido.ctap
        cp = ClientPin(ctap)
        for i, (rp, user) in enumerate((("github.com", "alice"), ("google.com", "alice@example.org"), ("example.org", "bob"))):
            h = os.urandom(32)
            tok = cp.get_pin_token("123456", ClientPin.PERMISSION.MAKE_CREDENTIAL, rp)
            ctap.make_credential(h, {"id": rp, "name": rp}, {"id": bytes([i + 1]) * 8, "name": user, "displayName": user.title()},
                                 [{"type": "public-key", "alg": -7}], options={"rk": True},
                                 extensions={"credProtect": 2} | ({"largeBlobKey": True} if i == 0 else {}),
                                 pin_uv_param=cp.protocol.authenticate(tok, h), pin_uv_protocol=cp.protocol.VERSION)
    ui.do(lambda: w.run(make))
    p = ui.page("passkeys")
    assert p.table.rowCount() == 3
    p.search.setText("alice")
    p.table.selectAll()
    assert sorted(c.rp_id for c in p.creds if c in selected(p.table)) == ["github.com", "google.com"]
    p.search.setText("github")
    p.table.selectAll()
    ui.do(p.details)
    ui.do(p.rename, {"n": "carol", "d": "Carol"})
    assert "carol" in {c.user_name for c in p.creds}
    p.table.selectAll()
    ui.do(p.blob, {"t": "bonjour"})
    p.table.selectAll()
    ui.do(p.blob, {})
    ui.do(p.export)
    assert (ui.tmp / "passkeys.json").read_text("utf-8").count("cred") > 0
    p.search.setText("example.org")
    p.table.clearSelection()
    p.table.selectRow([c.rp_id for c in p.creds].index("example.org"))
    ui.shot("passkeys-sel")
    ui.do(p.delete, {})
    assert len(p.creds) == 2
    ui.page("vault")

    p = ui.page("backup")
    ui.do(p.backup, {})
    from picodesk import mnemonic, pending
    import re
    words = " ".join(w for _, w in sorted((int(n), w) for n, w in re.findall(r"(\d+)\. (\w+)", ui.text)))
    assert len(words.split()) == 24 and not pending.found(p.base())
    ui.do(p.restore, {"w": words})
    ui.do(p.lock_on, lambda form: {"w": ui.text})
    code = ui.text
    assert p.b_open.isVisibleTo(p)
    ui.shot("backup-locked")
    ui.do(p.lock_open, {"w": code})
    ui.do(p.lock_off, {})
    assert p.b_on.isVisibleTo(p)
    left = [pending.new(p.base(), s) for s in ("autre", p.serial, p.serial, "")]  # sauvegardes interrompues, dont une sur une autre clé
    for path, words in zip(left, (mnemonic.encode(bytes(32)), mnemonic.encode(bytes(32)), "abîmé", code)):
        pending.write(path, words)
    ui.do(lambda: w.run(lambda d: d.fido.lock("123456", mnemonic.decode(code))))
    ui.do(p.refresh, {})
    assert p.b_on.isVisibleTo(p) and [x.exists() for x in left] == [True, True, True, False]
    for path in left[:3]:
        path.unlink()

    (ui.tmp / "ssh").mkdir()
    (ui.tmp / "ssh/id_ed25519_sk_github.pub").write_text("sk-ssh-ed25519@openssh.com AAAA alice")
    p = ui.page("ssh")
    p.table.selectRow(0)
    ui.do(p.git, {"m": "alice@example.org"})
    ui.do(p.host, {})
    assert "gpgsign = true" in (ui.tmp / "gitconfig").read_text()

    p = ui.page("slots")
    ui.do(lambda: p.chal(0), {"key": "0b" * 20, "touch": False})
    ui.do(lambda: p.static(1), {"pw": "Bonjour!", "lay": list(LAYOUTS)[0]})
    ui.shot("slots-2")
    ui.do(lambda: p.test(0), {"c": "Hi There"})
    ui.do(p.swap, {"a": 1, "b": 2})
    ui.do(lambda: p.remove(0), {})
    ui.do(lambda: p.remove(1), {})
    assert not any(p.used)

    p = ui.page("accounts")
    ui.do(p.add, {"iss": "GitHub", "name": "alice", "key": "JBSWY3DPEHPK3PXP"})
    ui.do(p.add, {"iss": "Banque", "name": "alice", "key": "JBSWY3DPEHPK3PXP", "type": "HOTP", "cnt": 5})
    ui.do(p.add_uri, {"uri": "otpauth://totp/Mail:bob?secret=JBSWY3DPEHPK3PXP&issuer=Mail"})
    assert p.table.rowCount() == 3
    p.table.selectRow(0)
    ui.do(p.generate)
    ui.do(p.copy)
    ui.shot("accounts-3")
    ui.do(p.rename, {"iss": "Ma banque", "name": "alice"})
    ui.do(p.password, {"p": "secret", "q": "secret"})
    ui.do(lambda: w.worker.submit(lambda d: d.lock("oath"), lambda r: None, lambda e: None))
    ui.page("accounts")
    assert p.table.isHidden() or p.list.isHidden()
    ui.do(p.unlock, {"p": "secret"})
    assert p.table.rowCount() == 3
    ui.do(p.password, {"p": "", "q": ""})
    p.table.selectRow(0)
    ui.do(p.delete, {})
    assert p.table.rowCount() == 2


@pytest.mark.parametrize("ui", ["hsm"], indirect=True)
def test_hsm(ui):
    from PySide6.QtCore import Qt as Q
    w = ui.win
    assert w.buttons["dash"].isHidden()
    p = ui.page("hsminit")
    p.pin.setText("648219")
    p.pin2.setText("648219")
    p._random()
    ui.do(p.go, {})
    p = w.pages["hsm"]
    ui.shot("hsm-locked")
    ui.do(p.unlock, {"p": "111111"}, error="essai")
    ui.do(p.unlock, {"p": "648219"})
    d0 = p.inv.domains[0]
    ui.do(lambda: p.setup_domain(d0), {"n": 1})
    f = str(ui.tmp / "part.pbe")
    ui.do(p.new_share, {"f": f, "n": 3, "k": 2})
    ui.do(lambda: p.import_share(d0), {"f": f, "s": ui.text[ui.text.index("Fragment 2"):]})
    d0 = p.inv.domains[0]
    assert d0.shares == 1 and not d0.missing
    ui.do(lambda: p.generate(d0), {"t": "EC secp256r1", "l": "signature"})
    ui.do(lambda: p.generate(d0), {"t": "AES 256", "l": "archives"})
    ui.do(lambda: p.import_data(True), {"d": "c0ffee", "l": "note", "p": True})
    ec = next(k for k in p.inv.keys if k.label == "signature")

    def walk(it):
        yield it
        for i in range(it.childCount()):
            yield from walk(it.child(i))
    items = [x for i in range(p.tree.topLevelItemCount()) for x in walk(p.tree.topLevelItem(i))]
    for it in items:
        p.tree.setCurrentItem(it)
        ui.settle()
        ui.shot("hsm-" + it.data(0, Q.UserRole)[0])
    ui.do(lambda: p.relabel(ec), {"l": "contrats"})
    ec = next(k for k in p.inv.keys if k.id == ec.id)
    ui.do(lambda: p.csr(ec), {"s": "CN=Contrats,O=Exemple"})
    assert (ui.tmp / "contrats.csr").exists()
    ui.do(lambda: p.self_signed(ec), {})
    ec = next(k for k in p.inv.keys if k.id == ec.id)
    assert ec.x509
    ui.do(lambda: p.export_key_cert(ec))
    ui.do(lambda: p.attach(ec), {"f": str(ui.tmp / "contrats.crt")})
    ui.do(lambda: p.wrap(ec))
    ui.do(lambda: p.delete_key(ec), {})
    ui.do(p.unwrap, {"f": str(ui.tmp / "contrats.key")})
    assert any(k.label == "contrats" for k in p.inv.keys)

    p.tabs.setCurrentIndex(1)
    for i in range(p.c_key.count()):
        p.c_key.setCurrentIndex(i)
        ops = [p.c_op.itemText(j) for j in range(p.c_op.count())]
        assert ops
        if p.c_key.currentData().kind == "AES":
            p.c_op.setCurrentText("Chiffrer")
            p._random_iv()
            p.c_io["in"].setPlainText("données secrètes")
            ui.do(p.run_cipher)
            ui.shot("cipher")
            c = p.c_io["out"].toPlainText()
            p.c_op.setCurrentText("Déchiffrer")
            p.c_algo.setCurrentText("AES-GCM")
            p.c_io["hex"].setChecked(True)
            p.c_io["in"].setPlainText(c)
            ui.do(p.run_cipher)
            assert p.c_io["out"].toPlainText() == "données secrètes"
            p.c_io["hex"].setChecked(False)
        else:
            p.c_op.setCurrentText("Signer")
            ui.do(p.run_cipher)
            assert p.c_io["out"].toPlainText().startswith("30")
    p.tabs.setCurrentIndex(2)
    ui.do(p.hd_init, {"c": "secp256k1"})
    ui.do(p.hd_derive)
    assert p.b_xpub.text().startswith("xpub")
    p.b_io["in"].setPlainText("x")
    ui.do(p.hd_sign)
    ui.shot("bip32")
    ui.do(p.lock)
    assert p.tabs.isHidden()

    from cryptography.hazmat.primitives.asymmetric import ec as curves
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
    key = curves.generate_private_key(curves.SECP256R1())
    (ui.tmp / "admin.pem").write_bytes(key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    (ui.tmp / "admin.key").write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    i = ui.page("hsminit")
    i.pin.setText("648219")
    i.pin2.setText("648219")
    i._random()
    i.puk.setValue(1)
    ui.do(i.go, {})
    ui.do(p.unlock, {"p": "648219"})
    ui.do(p.pka_register, {"f": str(ui.tmp / "admin.pem"), "n": "ADMIN1"})
    ui.do(p.pka_login, {}, {"f": str(ui.tmp / "admin.key")})
    ui.shot("hsm-pka")
    assert p.puk.done == 1 and "atteint" in p.pka_text.text()


@pytest.mark.parametrize("ui", ["pgp"], indirect=True)
def test_pgp_piv(ui):
    p = ui.page("pgp")
    ui.do(p.edit, {"name": "Alice Martin", "lang": "fr", "login": "alice"}, {"p": "12345678"})
    assert p.facts.values["Titulaire"].text() == "Alice Martin"
    ui.do(p.gen_all, {"a": "Curve25519 (conseillé)"})
    ui.do(lambda: p.export(None), {"m": "alice@example.org", "p": "123456"})
    assert "PGP PUBLIC KEY" in (ui.tmp / "cle-publique.asc").read_text()
    ref = p.st.slots[0].ref
    ui.do(p.cards[ref][1].click)
    ui.do(p.change, {"o": "123456", "n": "654321", "c": "654321"})
    ui.shot("pgp-full")
    ui.do(p.lock)
    from pathlib import Path
    asc = str(Path(__file__).parent / "data" / "ed25519.asc")
    ui.do(p.import_keys, {"f": asc, "w": "secret"}, {}, {}, {"p": "12345678"})
    assert p.st.slots[0].fingerprint == "E6929BBA94ADCFAACCC8DFE1E8FE344B9C01E4C9"
    ui.do(p.vault_copy, {}, error="rattachée")
    ui.do(p.vault_restore, error="Aucune copie")
    ui.do(p.wipe, {"p": "12345678"})
    assert not any(s.present for s in p.st.slots)

    ui.do(p.solo, {"a": "12345678", "o": "123456", "n": "motdepasse", "c": "motdepasse"})
    ui.do(p.unlock, {"p": "motdepasse"})
    assert p.admin
    ui.do(p.wipe, {"p": "motdepasse"})

    v = ui.page("piv")
    v.table.selectRow(0)
    ui.do(v.gen, {"t": "ECC P-256"}, {})
    ui.do(v.cert_self, {"cn": "Alice Martin", "p": "123456"})
    assert v.slots[v.slot][1] is not None
    ui.shot("piv-cert")
    ui.do(v.attest)
    ui.do(v.csr, {"cn": "Alice", "p": "123456"})
    assert (ui.tmp / "piv-9A.csr").read_bytes().startswith(b"-----BEGIN CERT")
    ui.do(v.f9, {})
    ui.do(v.vault_copy, {}, {"p": "123456"}, error="rattachée")
    ui.do(v.pub)
    ui.do(v.cert_export)
    ui.do(v.relocate, {"d": "Archive 1 (82)"})
    ui.do(lambda: v.change("PIN"), {"o": "123456", "n": "246810", "c": "246810"})
    ui.do(v.mgm, {})
    ui.shot("piv-end")
    ui.do(v.wipe, {})
    assert all(m is None for m, _ in v.slots.values())
    ui.do(lambda: v.change("PIN"), {"o": "123456", "n": "246810", "c": "246810"})
    ui.do(v.unblock, {"p": "12345678", "n": "123456", "c": "123456"})


@pytest.mark.parametrize("ui", ["fido"], indirect=True)
def test_configuration_and_no_pin(ui, monkeypatch):
    # Le firmware émulé accepte l'écriture du bloc PHY mais l'ignore : on le mémorise ici.
    from picodesk.rescue import Phy, Rescue
    memory = [bytes.fromhex("00042e8a10fe0401300602000 00c0105".replace(" ", ""))]
    monkeypatch.setattr(Rescue, "phy", lambda r: Phy.parse(memory[-1]))
    monkeypatch.setattr(Rescue, "write_phy", lambda r, phy: memory.append(phy.encode()))
    w = ui.win
    ui.do(w.reload_state)
    from picodesk import events
    assert not w.pages["dash"].live.isVisibleTo(w.pages["dash"])
    w._event(events.Event(events.LOGIN, True, "github.com", "alice"))
    assert w.pages["dash"].log.rowCount() == 1
    p = ui.page("config")
    p.vidpid.setText("n'importe quoi")
    ui.do(p.apply, error="VID:PID")
    p.vendor.setCurrentIndex(1)
    p.order.setCurrentText("GRB")
    p.product.setText("Ma clé")
    p.bright.setValue(7)
    p.presence.setValue(20)
    p.steady.setChecked(True)
    before = p.vidpid.text()
    assert (p.gpio.value(), p.driver.currentData()) == (48, 5)
    ui.do(p.apply, {})
    ui.do(w.reload_state)
    assert (p.vidpid.text(), p.product.text(), p.bright.value(), p.presence.value()) == (before, "Ma clé", 7, 20)
    assert p.steady.isChecked() and p.order.currentText() == "GRB"
    d = ui.page("dash")
    ui.do(d.kb.click, {})
    assert not d.kb.isChecked()
    p = ui.page("passkeys")
    ui.do(p.load, error="PIN")
    ui.do(d.wipe, {})
    w.worker.submit(lambda dev: w.worker.drop("Clé débranchée."), lambda r: None, lambda e: None)
    end = time.time() + 10
    while w.state and time.time() < end:
        QApplication.processEvents()
    while not w.state and time.time() < end:
        QApplication.processEvents()
    assert w.state, "pas de reconnexion automatique"


PHRASE = "une phrase assez longue"


@pytest.fixture
def backend(monkeypatch):
    from fake_backend import Backend

    from picodesk import enroll
    b = Backend()
    monkeypatch.setattr(enroll.urllib.request, "urlopen", b)
    return b


@pytest.mark.parametrize("ui", ["fido"], indirect=True)
def test_vault_fido(ui, backend, monkeypatch):
    from picodesk import enroll
    w = ui.win
    lic = ui.tmp / "licence.bin"
    lic.write_bytes(b"licence")
    ui.do(w.pages["dash"].change_pin, {"new": "123456", "again": "123456"})
    p = ui.page("enroll")
    assert not p.b_attach.isEnabled()
    ui.do(p.create, {"name": "Maison", "p": PHRASE, "q": PHRASE})
    assert p.b_attach.isEnabled() and p.table.rowCount() == 1
    ui.shot("enroll-envelope")
    ui.do(p.attach, {"p": "autre phrase"}, error="Phrase secrète")
    ui.do(p.export, {"p": PHRASE}, error="pas encore de certificat")

    # licence qui ne couvre pas la carte, puis licence mise à jour
    backend.serials = ("1234",)
    ui.do(p.attach, {"p": PHRASE}, {"f": str(lic)}, error="ne couvre pas cette clé")
    backend.serials = ("1234", w.state.info.serial)
    ui.do(p.renew, {"p": PHRASE}, {"f": str(lic)})
    assert w.state.info.serial in w.toast_text.text()
    ui.do(p.export, {"p": PHRASE})
    assert next(ui.tmp.glob("enrollment-*.pem")).read_bytes().startswith(b"-----BEGIN CERT")
    ui.do(p.backup)
    ui.do(p.attach, {"p": PHRASE}, {"p": "654321"}, error="PIN")

    # déroulement complet : délai dépassé, mauvaise clé, puis appui réussi
    real, fake = enroll.status, {"ready": False, "uptime": 5.0}
    monkeypatch.setattr(enroll, "status", lambda d, a: real(d, a) | fake)
    steps = []

    def ceremony(form):
        def wait(ok):
            while not ok():
                yield
        unplug = lambda: w.worker.submit(lambda dev: w.worker.drop("Clé débranchée."), lambda r: None, lambda e: None)
        assert form.step == "unplug" and not form.bar.isVisibleTo(form)
        unplug()
        yield from wait(lambda: form.step == "hold" and form.note.isVisibleTo(form))
        steps.append(form.note.text())
        ui.shot("ceremony-hold", form)
        fake["uptime"] = 61.0
        yield from wait(lambda: form.step == "unplug")
        steps.append(form.note.text())
        ui.shot("ceremony-late", form)
        fake["uptime"], good, form.serial = 5.0, form.serial, "FFFF"
        unplug()
        yield from wait(lambda: "Ce n'est pas" in form.note.text())
        form.serial = good
        unplug()
        yield from wait(lambda: form.step == "hold")
        fake["ready"] = True
    ui.ceremony = ceremony
    ui.do(p.attach, {"p": PHRASE}, {"p": "123456"})
    assert "55 s" in steps[0] and "Délai dépassé" in steps[1]
    vault = ui.text
    assert vault.startswith(p.table.item(0, 1).text()) and len(vault) == 64
    monkeypatch.setattr(enroll, "status", real)
    ui.ceremony = None
    ui.do(p.attach, {"p": PHRASE}, {"p": "123456"})
    assert "déjà rattaché" in w.toast_text.text()

    # copie et restauration d'une passkey
    from fido2.ctap2.pin import ClientPin

    def make(dev):
        ctap, h = dev.fido.ctap, os.urandom(32)
        cp = ClientPin(ctap)
        tok = cp.get_pin_token("123456", ClientPin.PERMISSION.MAKE_CREDENTIAL, "example.org")
        ctap.make_credential(h, {"id": "example.org", "name": "x"}, {"id": b"1", "name": "alice"}, [{"type": "public-key", "alg": -7}], options={"rk": True},
                             pin_uv_param=cp.protocol.authenticate(tok, h), pin_uv_protocol=cp.protocol.VERSION)
    ui.do(lambda: w.run(make))
    k = ui.page("passkeys")
    if not k.creds:
        ui.do(k.load, {"pin": "123456"})
    k.table.selectAll()
    ui.do(k.to_vault, {})
    k.table.selectAll()
    ui.do(k.delete, {})
    assert not k.creds
    v = ui.page("vault")
    assert v.active == vault and v.facts.values["Nom"].text() == "Maison"
    v.table.selectAll()
    ui.do(v.do_import)
    k = ui.page("passkeys")
    ui.do(k.load)
    assert [c.user_name for c in k.creds] == ["alice"]

    # autre coffre : le remplacement est confirmé
    ui.do(p.create, {"name": "Bureau", "p": PHRASE, "q": PHRASE})
    ui.do(p.attach, {"p": PHRASE}, {"f": str(lic)}, {"p": "123456"}, {})
    assert "Changer de coffre ?" in ui.seen and ui.text != vault
    ui.do(w.pages["vault"].unenroll, {})
    ui.page("vault")
    assert v.active is None


@pytest.mark.parametrize("ui", ["fido"], indirect=True)
def test_vault_refusals(ui, backend, monkeypatch):
    """La clé refuse le certificat : l'erreur s'affiche dans la fenêtre, et on peut annuler."""
    from picodesk import enroll
    from picodesk.transport import DeviceError
    w = ui.win
    p = ui.page("enroll")
    ui.do(p.create, {"p": PHRASE, "q": PHRASE})
    lic = ui.tmp / "licence.bin"
    lic.write_bytes(b"licence")
    backend.serials = (w.state.info.serial,)
    ui.do(p.attach, {"p": PHRASE}, {"f": str(lic)}, {"p": "123456"}, error="PIN FIDO")
    ui.do(w.pages["dash"].change_pin, {"new": "123456", "again": "123456"})

    def refuse(*a):
        raise DeviceError("La clé a refusé le certificat")
    monkeypatch.setattr(enroll, "attach", refuse)

    def ceremony(form):
        while form.step != "failed":
            yield
        assert "refusé" in form.note.text() and form.retry.isVisibleTo(form)
        ui.shot("ceremony-failed", form)
        form.reject()
    ui.ceremony = ceremony
    ui.do(p.attach, {"p": PHRASE}, {"p": "123456"})
    assert not hasattr(ui, "text")

    src = ui.tmp / "autre.json"
    src.write_text("{}")
    monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *a: (str(src), "")))
    ui.do(p.add, error="pas une enveloppe")
    from test_enroll import OFFICIAL
    src.write_bytes(OFFICIAL.read_bytes())
    ui.do(p.add)
    ui.do(p.add)
    assert p.table.rowCount() == 2
    src.write_bytes(OFFICIAL.read_bytes() + b" ")
    ui.do(p.add, error="différente")


@pytest.mark.parametrize("ui", ["pgp"], indirect=True)
def test_vault_pgp_piv(ui, backend):
    w = ui.win
    backend.serials = (w.state.info.serial,)
    lic = ui.tmp / "licence.bin"
    lic.write_bytes(b"licence")
    e = ui.page("enroll")
    ui.do(e.create, {"name": "Maison", "p": PHRASE, "q": PHRASE})
    ui.do(e.attach, {"p": PHRASE}, {"f": str(lic)}, {"a": "OpenPGP"}, {"p": "12345678"})
    ui.do(e.attach, {"p": PHRASE}, {"a": "PIV"}, {"p": "123456"})
    assert len(backend.requests) == 1 and "PIV est rattaché au coffre" in ui.seen

    p = ui.page("pgp")
    ui.do(p.gen_all, {"a": "Curve25519 (conseillé)"}, {"p": "12345678"})
    old = p.st.slots[0].fingerprint
    ui.do(p.vault_copy, {})
    ui.do(p.gen_all, {"a": "Curve25519 (conseillé)"}, {})
    assert p.st.slots[0].fingerprint != old
    ui.do(p.vault_restore, lambda form: {"c": next(t for t in (form.widgets["c"][1].itemText(i) for i in range(3)) if t.startswith("Signature"))})
    ui.shot("pgp-restored")

    v = ui.page("piv")
    v.table.selectRow(0)
    ui.do(v.gen, {"t": "ECC P-256"}, {})
    ui.do(v.vault_copy, {}, {"p": "123456"})
    assert "copie(s)" in w.toast_text.text()
    ui.do(v.vault_restore, {}, {"p": "123456"})
    # défaut du firmware : deux applications rattachées ne se détachent plus, mais peuvent changer de coffre
    ui.do(v.vault_leave, {}, {"p": "123456"}, error="tous les deux rattachés")
    e = ui.page("enroll")
    ui.do(e.create, {"name": "Vide", "p": PHRASE, "q": PHRASE})
    ui.do(e.attach, {"p": PHRASE}, {"f": str(lic)}, {"a": "PIV"}, {"p": "123456"}, {})
    ui.page("piv")
    ui.do(v.vault_restore, {}, {"p": "123456"}, error="autre coffre")


@pytest.mark.parametrize("ui", ["fido"], indirect=True)
def test_own_authority(ui, backend, monkeypatch):
    from test_authority import PHRASE as SIGN, TEST, image

    from picodesk import authority, espcard
    from picodesk.authority import Authority, find_authority
    w = ui.win
    ui.do(w.pages["dash"].change_pin, {"new": "123456", "again": "123456"})
    p = ui.page("enroll")
    assert not p.a_copy.isVisibleTo(p) and not w.pages["firmware"].mine.isVisibleTo(w.pages["firmware"])
    ui.do(p.create_authority, {"p": PHRASE, "q": PHRASE})
    ui.do(p.copy_authority)
    assert not p.a_new.isVisibleTo(p) and (ui.tmp / "picodesk.authority").exists()
    authority.path().write_bytes(TEST.read_bytes())  # celle des firmwares émulés
    ui.page("enroll")
    ui.do(p.create, {"name": "Maison", "p": PHRASE, "q": PHRASE})
    ui.shot("authority")
    ui.do(p.attach, {"p": PHRASE}, {"w": "Mon autorité personnelle"}, {"p": "mauvaise phrase"}, error="Phrase secrète de l'autorité")
    ui.do(p.attach, {"p": PHRASE}, {"w": "Mon autorité personnelle"}, {"p": SIGN}, {"p": "123456"})
    assert ui.seen[-1] == "FIDO est rattaché au coffre" and not backend.requests

    ui.do(p.go_firmware, error="carte ESP32")
    f = w.pages["firmware"]
    assert not f.mine.isChecked()  # le firmware émulé n'est pas un ESP32
    f.platform.setCurrentText("ESP32-S3")
    ui.do(p.go_firmware)
    assert f.mine.isChecked()
    old = Authority.create(PHRASE, ui.tmp / "ancienne")
    (ui.tmp / "fw.bin").write_bytes(image(old.der))
    sent = []
    monkeypatch.setattr(espcard, "install", lambda path, *a, patched: (sent.append(path.read_bytes()), a[3]("journal"), a[4](50), sent.append(patched)))
    f.file.edit.setText(str(ui.tmp / "fw.bin"))
    f.target.addItem("COM9", "COM9")
    f.target.setCurrentIndex(f.target.count() - 1)
    ui.do(f.install, {}, {"p": SIGN})
    ui.shot("firmware-authority")
    assert find_authority(sent[0])[1] == Authority.load().certificate


@pytest.mark.parametrize("ui", ["fido"], indirect=True)
def test_wipe_board(ui, monkeypatch):
    from picodesk import firmware
    p, calls = ui.win.pages["firmware"], []
    drives = [(Path("X:/"), "RP2350")]
    monkeypatch.setattr(firmware, "bootsel_drives", lambda: drives)
    monkeypatch.setattr(firmware, "wipe_uf2", lambda *a: (a[3](50), calls.append(a[:3])))
    ui.win.show_page("firmware")
    p.platform.setCurrentText("ESP32-S3")
    assert not p.erase.isVisibleTo(p)
    p.platform.setCurrentText("RP2040")  # la carte présente est une autre puce
    ui.do(p.wipe_board, error="Choisissez une carte RP2040")
    p.platform.setCurrentText("RP2350")
    p.size.setCurrentIndex(2)
    ui.shot("firmware-wipe")
    ui.do(p.wipe_board, {})
    assert calls == [(Path("X:/"), "RP2350", 4 << 20)]
    monkeypatch.setattr(firmware, "serial_ports", lambda: [("COM3", "Standard sur Bluetooth"), ("COM7", "USB")])
    p.platform.setCurrentText("ESP32-S3")
    assert p.target.currentData() == "COM7"  # le seul port possible est choisi d'office
    monkeypatch.setattr(firmware, "serial_ports", lambda: [("COM7", "USB"), ("COM8", "USB")])
    p.targets()
    assert p.target.currentData() is None and "choisissez" in p.target.placeholderText()


@pytest.mark.parametrize("ui", ["fido"], indirect=True)
def test_card_copy(ui, monkeypatch):
    from picodesk import espcard, firmware, pending
    from picodesk.ui.fido_pages import Backup
    p, calls = ui.win.pages["firmware"], []
    monkeypatch.setattr(firmware, "serial_ports", lambda: [("COM7", "USB")])
    monkeypatch.setattr(espcard, "backup", lambda path, *a: (a[3]("lecture"), a[4](40), calls.append(("backup", path.suffix, *a[:3]))))
    monkeypatch.setattr(espcard, "restore", lambda path, *a: calls.append(("restore", path.name, *a[:3])) or {"code": "code de la copie"})
    monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *a: ("X:/c.picodesk-carte", "")))
    ui.win.show_page("firmware")
    p.platform.setCurrentText("RP2350")
    assert not p.copy.isVisibleTo(p)
    p.platform.setCurrentText("ESP32-S3")
    assert p.copy.isVisibleTo(p)
    phrase = "une phrase assez longue"
    ui.do(p.backup, {"p": phrase, "q": phrase})
    assert p.log.toPlainText() == "lecture" and p.bar.value() == 40 and p.bar.isHidden()
    ui.shot("firmware-copy")
    ui.do(p.restore, {"p": phrase})
    assert calls == [("backup", ".picodesk-carte", "COM7", "ESP32-S3", phrase), ("restore", "c.picodesk-carte", "COM7", "ESP32-S3", phrase)]
    kept, = pending.found(Backup.base())
    assert kept.read_text("utf-8") == "code de la copie" and p.fix.isVisibleTo(p)  # la clé restaurée en a de nouveau besoin
    kept.unlink()
    monkeypatch.setattr(firmware, "serial_ports", lambda: [])
    p.targets()
    ui.do(p.backup, error="Choisissez la carte")
    ui.do(p.restore, error="Choisissez la carte")


@pytest.mark.parametrize("ui", ["fido"], indirect=True)
def test_faulty_lock(ui, monkeypatch):
    """Firmware d'avant la 8.4 : rien ne doit pouvoir poser le verrou, et une clé déjà touchée mène à la réparation."""
    from pathlib import Path as P

    from picodesk import fido, firmware, mnemonic, pending, repair
    w = ui.win
    ui.do(w.pages["dash"].change_pin, {"new": "123456", "again": "123456"})
    code = mnemonic.encode(bytes(range(32)))
    monkeypatch.setattr(fido, "LOCK_FIXED", 0xFFFF)
    p = ui.page("backup")
    assert p.unsafe.isVisibleTo(p) and not any(b.isEnabled() for b in (p.b_save, p.b_restore, p.b_on))
    ui.shot("backup-blocked")
    ui.do(p.backup, {}, {"pin": "123456"}, error="abîme la graine")
    assert not pending.found(p.base())
    monkeypatch.setattr(fido, "LOCK_FIXED", 0)
    ui.do(p.refresh)
    assert not p.unsafe.isVisibleTo(p) and p.b_save.isEnabled()

    left = p.base() / pending.OLD
    left.write_text(code, "utf-8")
    monkeypatch.setattr(firmware, "serial_ports", lambda: [("COM7", "USB")])
    ui.do(lambda: w.run(lambda d: d.fido.lock("123456", bytes(32))))  # un verrou que le code gardé n'ouvre pas
    ui.do(p.refresh, {}, {})
    f = w.pages["firmware"]
    assert f.isVisible() and not p.isVisible()
    f.platform.setCurrentText("ESP32-S3")
    assert f.fix.isVisibleTo(f)
    ui.shot("firmware-repair")
    seen = []

    def done(*a):
        seen.append(a[:4])
        a[0][0].unlink()
        return P("X:/reparation")
    monkeypatch.setattr(repair, "repair", done)
    ui.do(f.repair, {"pin": "123456", "p": PHRASE, "q": PHRASE})
    assert seen == [([left], "COM7", "ESP32-S3", "123456")] and ui.text.endswith("reparation") and not f.fix.isVisibleTo(f)


@pytest.mark.parametrize("ui", ["fido"], indirect=True)
def test_secure_boot_blocked_on_esp32(ui):
    p, st = ui.page("security"), ui.win.state
    st.info.mcu, st.secure = 2, (False, False, 0xFF)
    p.refresh()
    assert not p.on.isEnabled() and not p.lock.isEnabled() and p.unsigned.isVisibleTo(p)
    ui.shot("security-esp")
    st.secure = (True, False, 0)
    p.refresh()
    assert not p.on.isEnabled() and p.lock.isEnabled() and not p.unsigned.isVisibleTo(p)
    st.info.mcu, st.secure = 1, (False, False, 0xFF)
    p.refresh()
    assert p.on.isEnabled() and p.lock.isEnabled() and not p.unsigned.isVisibleTo(p)


@pytest.mark.parametrize("ui", ["fido"], indirect=True)
def test_pin_tries_and_report(ui):
    from picodesk.ui.general import LOG
    w = ui.win
    ui.do(w.pages["dash"].change_pin, {"new": "123456", "again": "123456"})
    p = ui.page("passkeys")
    ui.do(lambda: p.with_pin(lambda pin: None), {"pin": "000000"}, error="Essais restants avant blocage définitif : 7")
    ui.do(w.pages["dash"].change_pin, {"old": "111111", "new": "222222", "again": "222222"}, error="blocage définitif : 6")
    ui.do(lambda: p.with_pin(lambda pin: None), {"pin": "123456"})
    LOG.lines.append(f"essai {w.state.info.serial} {Path.home()}")
    a = ui.page("app")
    ui.do(a.report)
    text = (ui.tmp / "picodesk-rapport.txt").read_text("utf-8")
    assert "Pico FIDO" in text and "essai [numéro de série] ~" in text
    assert w.state.info.serial.lower() not in text.lower() and "123456" not in text
