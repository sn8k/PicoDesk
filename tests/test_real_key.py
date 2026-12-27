"""Lecture seule sur une vraie clé USB. À demander : PICODESK_TEST_KEY=1 pytest tests/test_real_key.py"""
import os

import pytest

from picodesk.transport import Card, list_endpoints

pytestmark = pytest.mark.skipif(not os.environ.get("PICODESK_TEST_KEY"), reason="demande une vraie clé")


def test_still_listed_while_open():
    before = list_endpoints("usb")
    assert before, "aucune clé"
    card = Card.open(before[0])
    try:
        assert list_endpoints("usb") == before
    finally:
        card.close()
    Card.open(before[0]).close()
