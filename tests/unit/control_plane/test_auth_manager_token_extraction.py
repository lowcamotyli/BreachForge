"""Unit tests for AuthManager's deep token-extraction fallback.

Covers the gap discovered while validating the SPA-crawler fix end-to-end
against OWASP crAPI: _capture_dynamic_auth's original heuristic only checked
whether a top-level localStorage *key name* contained "token" — which misses
apps (e.g. anything using redux-persist) that nest the real access token
inside an already-JSON-stringified value, sometimes more than one layer deep.
"""
from __future__ import annotations

import json

from control_plane.auth_manager import _deep_find_token


def test_deep_find_token_returns_none_for_plain_string() -> None:
    assert _deep_find_token("just-a-string") is None


def test_deep_find_token_returns_none_for_unrelated_json() -> None:
    assert _deep_find_token(json.dumps({"theme": "dark", "locale": "en"})) is None


def test_deep_find_token_finds_top_level_access_token() -> None:
    value = json.dumps({"accessToken": "jwt-value-1"})
    assert _deep_find_token(value) == "jwt-value-1"


def test_deep_find_token_finds_doubly_encoded_redux_persist_token() -> None:
    # Mirrors crAPI's real `persist:reducers` localStorage shape: each
    # reducer's state is its own JSON *string*, not a nested object.
    value = json.dumps(
        {
            "userReducer": json.dumps(
                {
                    "isLoggedIn": True,
                    "accessToken": "jwt-value-2",
                    "email": "alice@example.com",
                }
            ),
            "_persist": json.dumps({"version": -1, "rehydrated": True}),
        }
    )
    assert _deep_find_token(value) == "jwt-value-2"


def test_deep_find_token_ignores_empty_access_token() -> None:
    # A logged-OUT redux-persist snapshot still has an accessToken key, just
    # empty — must not be mistaken for a valid captured session.
    value = json.dumps({"userReducer": json.dumps({"isLoggedIn": False, "accessToken": ""})})
    assert _deep_find_token(value) is None


def test_deep_find_token_searches_inside_lists() -> None:
    value = json.dumps([{"other": "noise"}, {"authToken": "jwt-value-3"}])
    assert _deep_find_token(value) == "jwt-value-3"


def test_deep_find_token_does_not_recurse_forever_on_deeply_nested_input() -> None:
    value: str = json.dumps({"accessToken": "jwt-value-too-deep"})
    for _ in range(10):
        value = json.dumps({"wrapper": value})
    # Should not raise (recursion-depth guarded); too deep to find is an
    # acceptable, safe outcome — a runaway/unbounded recursion is not.
    _deep_find_token(value)
