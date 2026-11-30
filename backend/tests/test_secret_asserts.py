"""Proves the secret-safe helper never shows a value, even when it fails."""

import pytest

from tests.secret_asserts import SecretValues, assert_no_secret, find_matches

DUMMY = "dummy-value-that-must-never-print"


def test_repr_is_redacted():
    values = SecretValues({"label": DUMMY})
    shown = repr(values) + str(values)
    assert (DUMMY in shown) is False


def test_failure_message_names_location_not_value():
    values = SecretValues({"lambda env DB_PASSWORD": DUMMY})
    leaky = {"resources": {"lambda": {"functions": [{"note": f"x{DUMMY}x"}]}}}
    with pytest.raises(pytest.fail.Exception) as info:
        assert_no_secret(values, leaky)
    message = str(info.value)
    assert "matched in field snapshot.resources.lambda.functions[0].note" in message
    assert "lambda env DB_PASSWORD" in message
    assert (DUMMY in message) is False


def test_match_in_a_key_is_found_without_leaking_via_the_path():
    values = SecretValues({"label": DUMMY})
    hits = find_matches(values, {DUMMY: {"inner": "clean"}})
    assert len(hits) == 1
    assert "<redacted>" in hits[0]
    assert any(DUMMY in h for h in hits) is False


def test_clean_object_passes():
    assert_no_secret(SecretValues({"label": DUMMY}), {"a": ["b", {"c": "d"}]})


def test_empty_values_fail_rather_than_pass_silently():
    with pytest.raises(pytest.fail.Exception):
        assert_no_secret(SecretValues({}), {"a": 1})
