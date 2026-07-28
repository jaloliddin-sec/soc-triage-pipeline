import pytest
from core.indicator_utils import detect_indicator_type, InvalidIndicatorError


def test_detects_ip():
    assert detect_indicator_type("8.8.8.8") == "ip"


def test_detects_domain():
    assert detect_indicator_type("example.com") == "domain"


def test_detects_url():
    assert detect_indicator_type("https://example.com/path") == "url"


def test_detects_md5():
    assert detect_indicator_type("d41d8cd98f00b204e9800998ecf8427e") == "hash"


def test_detects_sha256():
    assert detect_indicator_type("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == "hash"


def test_rejects_empty():
    with pytest.raises(InvalidIndicatorError):
        detect_indicator_type("")


def test_rejects_garbage():
    with pytest.raises(InvalidIndicatorError):
        detect_indicator_type("!!!not-an-indicator###")


def test_rejects_oversized_input():
    with pytest.raises(InvalidIndicatorError):
        detect_indicator_type("a" * 3000)
