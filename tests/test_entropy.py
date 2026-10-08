"""Tests for the entropy helpers."""

from secretscope.entropy import is_probably_secret, shannon_entropy


def test_entropy_empty_string():
    assert shannon_entropy("") == 0.0


def test_entropy_single_repeated_char():
    assert shannon_entropy("aaaaaaaa") == 0.0


def test_entropy_of_random_key_is_high():
    assert shannon_entropy("AKIAQ3E7ZRPBXM7HTK5N") > 3.5


def test_entropy_of_words_is_low():
    assert shannon_entropy("aaaaaaaaaaaa") < shannon_entropy("a1B2#xY9$qLw")


def test_is_probably_secret_filters_placeholders():
    assert not is_probably_secret("changeme")
    assert not is_probably_secret("your_api_key_here")
    assert is_probably_secret("aZ9#kL2$mQ8v")


def test_is_probably_secret_respects_min_length():
    assert not is_probably_secret("a1B2#x", min_length=8)