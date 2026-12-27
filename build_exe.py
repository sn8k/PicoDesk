"""Fabrique dist/PicoDesk.exe, un programme Windows autonome qui n'a pas besoin de Python.

    .venv\\Scripts\\python build_exe.py

`CreerExe.bat` fait la même chose d'un double-clic, en préparant Python au besoin.
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WORK, DIST = ROOT / "build", ROOT / "dist"
EXE = DIST / "PicoDesk.exe"
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]

VERSION_INFO = """VSVersionInfo(
  ffi=FixedFileInfo(filevers={t}, prodvers={t}),
  kids=[StringFileInfo([StringTable("040c04b0", [
      StringStruct("ProductName", "PicoDesk"), StringStruct("FileDescription", "PicoDesk"), StringStruct("FileVersion", "{v}"),
      StringStruct("ProductVersion", "{v}"), StringStruct("LegalCopyright", "AGPL-3.0-only")])]),
    VarFileInfo([VarStruct("Translation", [0x040C, 1200])])])
"""


def step(text: str) -> None:
    print(f"\n=== {text}", flush=True)


def icon(path: Path) -> None:
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from PySide6.QtGui import QGuiApplication, QIcon
    app = QGuiApplication([])
    if not QIcon(str(ROOT / "picodesk/ui/icons/app.svg")).pixmap(256, 256).save(str(path), "ICO"):
        sys.exit("Icône impossible à créer.")
    app.quit()


def install(lock: Path) -> None:
    """Installe exactement les versions de requirements-exe.txt. pip refuse un paquet dont l'empreinte diffère."""
    # esptool n'existe qu'en code source : setuptools passe d'abord, sinon pip en prendrait une version non vérifiée pour le construire.
    first = WORK / "setuptools.txt"
    first.write_text(re.search(r"^setuptools==.*?(?=^\S|\Z)", lock.read_text("utf-8"), re.M | re.S)[0], "utf-8")
    for path in (first, lock):
        subprocess.run([sys.executable, "-m", "pip", "install", "-q", "--disable-pip-version-check", "--no-deps", "--no-build-isolation",
                        "--require-hashes", "-r", str(path)], check=True)


def main() -> None:
    if sys.platform != "win32":
        sys.exit("Ce script fabrique un programme Windows : lancez-le sous Windows.")
    if EXE.exists():
        try:
            EXE.unlink()
        except PermissionError:
            sys.exit("dist\\PicoDesk.exe est ouvert : fermez-le, puis recommencez. Sans fenêtre visible, cherchez son icône près de l'horloge : clic droit, puis Quitter.")
    WORK.mkdir(exist_ok=True)

    step("Installation des composants")
    install(ROOT / "requirements-exe.txt")

    step("Fabrication (une à trois minutes)")
    version = PROJECT["version"]
    numbers = tuple(int(x) for x in version.split(".")) + (0,)
    (WORK / "version.txt").write_text(VERSION_INFO.format(t=numbers, v=version), "utf-8")
    (WORK / "lanceur.py").write_text("import sys\nfrom picodesk.__main__ import main\nsys.exit(main())\n", "utf-8")
    icon(WORK / "PicoDesk.ico")
    subprocess.run([
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--log-level", "WARN", "--onefile", "--windowed", "--name", "PicoDesk",
        "--distpath", str(DIST), "--workpath", str(WORK), "--specpath", str(WORK), "--paths", str(ROOT),
        "--icon", str(WORK / "PicoDesk.ico"), "--version-file", str(WORK / "version.txt"),
        "--collect-data", "picodesk", "--collect-submodules", "picodesk",
        "--collect-all", "libusb_package", "--collect-all", "esptool", "--collect-data", "fido2", "--collect-submodules", "smartcard",
        "--hidden-import", "usb.backend.libusb1", "--hidden-import", "serial.tools.list_ports",
        "--add-data", f"{ROOT / 'LICENSE'}{os.pathsep}.",
        "--exclude-module", "tkinter", "--exclude-module", "pytest", str(WORK / "lanceur.py")], check=True, cwd=ROOT)

    step("Vérification du programme obtenu")
    report = WORK / "verification.txt"
    report.unlink(missing_ok=True)
    clean = {k: v for k, v in os.environ.items() if not k.upper().startswith(("PYTHON", "VIRTUAL_ENV", "QT_"))}
    code = subprocess.run([EXE, "--verifier", str(report)], env=clean, cwd=DIST, timeout=300).returncode
    print(report.read_text("utf-8") if report.exists() else "Le programme n'a pas démarré.")
    if code or not report.exists():
        EXE.rename(DIST / "PicoDesk-defectueux.exe")
        sys.exit("Le programme obtenu ne fonctionne pas : il a été renommé PicoDesk-defectueux.exe.")

    digest = hashlib.sha256(EXE.read_bytes()).hexdigest()
    (DIST / "PicoDesk.exe.sha256").write_text(f"{digest} *PicoDesk.exe\n", "ascii", newline="\n")
    shutil.copy(ROOT / "LICENSE", DIST / "LICENSE.txt")
    print(f"Terminé : {EXE}  ({EXE.stat().st_size / 1e6:.0f} Mo, version {version})\nSHA-256 : {digest}")


if __name__ == "__main__":
    main()
