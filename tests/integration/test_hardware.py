"""Hardware integration test (opt-in).

This module is skipped unless ``SCA_HARDWARE=1`` is set. It performs only reader
discovery, connection, ATR parsing, and SELECT MF.
"""

from __future__ import annotations

import os

import pytest

from sim_analyzer.core.atr import parse_atr
from sim_analyzer.core.backend import PcscBackend
from sim_analyzer.core.card_session import CardSession

pytestmark = pytest.mark.hardware


@pytest.mark.skipif(os.environ.get("SCA_HARDWARE") != "1", reason="set SCA_HARDWARE=1 for live test")
def test_live_reader_atr_and_select_mf() -> None:
    backend = PcscBackend()
    readers = backend.list_readers()
    if not readers:
        pytest.skip("No PC/SC reader available")
    session = CardSession(backend)
    try:
        info = session.connect(protocol="T=0")
        assert info.protocol in {"T=0", "T=1"}
        atr = parse_atr(session.atr)
        assert atr.raw
        response = session.select_file(0x3F00)
        assert response.status_word == 0x9000
        assert response.data
    finally:
        session.disconnect()
