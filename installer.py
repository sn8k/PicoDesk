"""Installe les composants de PicoDesk dans l'environnement Python qui lance ce script.

    .venv\\Scripts\\python installer.py

Les versions sont celles de requirements-exe.txt, et pip refuse un paquet dont l'empreinte diffère.
"""
import re
import subprocess
import sys
import tempfile
from pathlib import Path

LOCK = Path(__file__).resolve().parent / "requirements-exe.txt"


def install(lock: Path = LOCK) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        # esptool n'existe qu'en code source : setuptools passe d'abord, sinon pip en prendrait une version non vérifiée pour le construire.
        first = Path(tmp) / "setuptools.txt"
        first.write_text(re.search(r"^setuptools==.*?(?=^\S|\Z)", lock.read_text("utf-8"), re.M | re.S)[0], "utf-8")
        for path in (first, lock):
            subprocess.run([sys.executable, "-m", "pip", "install", "-q", "--disable-pip-version-check", "--no-deps", "--no-build-isolation",
                            "--require-hashes", "-r", str(path)], check=True)


if __name__ == "__main__":
    if sys.version_info < (3, 11):
        sys.exit("Python 3.11 ou plus recent est necessaire.")
    if sys.prefix == sys.base_prefix:
        sys.exit("Lancez ce script avec le Python du dossier .venv, pour ne pas toucher a celui du systeme.")
    try:
        install()
    except subprocess.CalledProcessError:
        sys.exit("pip n'a pas pu tout installer : voir le message ci-dessus.")
