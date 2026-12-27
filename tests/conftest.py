import socket

import pytest

from picodesk.transport import Card, Endpoint, LinkLost

PORTS = {"fido": 9101, "hsm": 9102, "pgp": 9103, "plain": 9104}


def open_card(name: str, reset: bool = True) -> Card:
    try:
        return Card.open(Endpoint("tcp", f"127.0.0.1:{PORTS[name]}", name), reset=reset)
    except (LinkLost, socket.error):
        pytest.skip("Émulateurs arrêtés : lancer tests/emulator/start.ps1")


@pytest.fixture(scope="module")
def card(request):
    c = open_card(request.module.FIRMWARE)
    yield c
    c.close()
