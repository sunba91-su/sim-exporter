from __future__ import annotations

import pytest

from sim_analyzer.core.status_words import decode_status_word


@pytest.mark.parametrize(
    ("sw", "fragment", "success"),
    [
        (0x9000, "success", True),
        (0x612C, "more data", False),
        (0x9F1A, "more data", False),
        (0x6C2C, "wrong length", False),
        (0x6282, "end of file", False),
        (0x6982, "security status", False),
        (0x6985, "conditions", False),
        (0x6A82, "file not found", False),
        (0x6A86, "incorrect", False),
        (0x6D00, "instruction", False),
        (0x6E00, "class", False),
    ],
)
def test_status_word_meanings(sw: int, fragment: str, success: bool) -> None:
    info = decode_status_word(sw)
    assert fragment in info.meaning.lower()
    assert info.success is success


def test_get_response_metadata() -> None:
    info = decode_status_word(0x612C)
    assert info.needs_get_response is True
    assert info.remaining_length == 0x2C
    assert info.category == "more_data"


def test_wrong_length_metadata() -> None:
    info = decode_status_word(0x6C10)
    assert info.corrected_le == 0x10
    assert info.retryable is True


def test_unknown_status_is_preserved() -> None:
    info = decode_status_word(0x6F00)
    assert info.success is False
    assert "unknown" in info.meaning.lower()
    assert info.category == "error"
