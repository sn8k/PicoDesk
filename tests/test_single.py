"""Un second lancement rouvre la fenêtre du premier."""
import os
import subprocess
import sys
import time

from PySide6.QtWidgets import QApplication

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


def test_second_launch_opens_the_first():
    from picodesk.__main__ import already_open, listen
    app = QApplication.instance() or QApplication([])
    name, shown = f"PicoDesk-test-{os.getpid()}", []
    assert not already_open(name)
    server = listen(name, lambda: shown.append(1))
    assert server.isListening()
    code = f"import sys; from PySide6.QtCore import QCoreApplication; a = QCoreApplication([]); from picodesk.__main__ import already_open; sys.exit(not already_open({name!r}))"
    p = subprocess.Popen([sys.executable, "-c", code])
    end = time.time() + 20
    while (p.poll() is None or not shown) and time.time() < end:
        app.processEvents()
        time.sleep(0.01)
    assert p.returncode == 0 and shown == [1]
    server.close()


def test_simultaneous_launches_leave_one():
    """Quatre lancements au même instant : un seul garde le verrou, et un arrêt brutal le libère."""
    name = f"PicoDesk-test-lock-{os.getpid()}"
    code = ("import sys, time; from PySide6.QtCore import QCoreApplication; a = QCoreApplication([])\n"
            f"from picodesk.__main__ import only_one; k = only_one({name!r}, 1)\nprint('oui' if k else 'non', flush=True)\nif k: time.sleep(30)")
    ps = [subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True) for _ in range(4)]
    try:
        assert sorted(p.stdout.readline().strip() for p in ps) == ["non", "non", "non", "oui"]
    finally:
        for p in ps:
            p.kill()
            p.wait()
    QApplication.instance() or QApplication([])
    from picodesk.__main__ import only_one
    lock = only_one(name, 5)
    assert lock and lock.isLocked()
    lock.unlock()
