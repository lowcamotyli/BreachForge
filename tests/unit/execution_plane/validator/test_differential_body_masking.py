"""_apply_differential_proof_gate's same_body check must tolerate the one
thing a create-style differential probe (oauth_grant_abuse, ssh_key_injection)
can never avoid: the server hands back a freshly generated id/token on every
call, so two otherwise-identical owner/attacker responses are never
byte-identical. Caught live against a synthetic target during Stage 2
verification — without masking, the gate always rated the finding
inconclusive (confidence 0.84) even though the vulnerability was real.
"""
from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import Mock
from uuid import uuid4

from storage.db.models import RawProbe
from execution_plane.validator.validator import ExploitValidator


def _validator() -> ExploitValidator:
    return ExploitValidator(redis_client=Mock(), evidence_store=Mock(), strategies={})


def _probe(body) -> RawProbe:
    return RawProbe(
        id=uuid4(),
        attack_task_id=uuid4(),
        worker_id="w1",
        timestamp=datetime.now(UTC),
        request={},
        response={"status": 201, "body": body},
    )


def test_differing_id_values_are_masked_before_comparison() -> None:
    validator = _validator()
    owner = validator._normalize_probe_body(_probe({"id": "grant_1", "scope": "full"}))
    attacker = validator._normalize_probe_body(_probe({"id": "grant_2", "scope": "full"}))

    assert owner == attacker


def test_differing_token_and_session_values_are_masked() -> None:
    validator = _validator()
    owner = validator._normalize_probe_body(_probe({"access_token": "aaa", "session_id": "s1"}))
    attacker = validator._normalize_probe_body(_probe({"access_token": "bbb", "session_id": "s2"}))

    assert owner == attacker


def test_non_identifier_field_differences_still_fail_comparison() -> None:
    validator = _validator()
    owner = validator._normalize_probe_body(_probe({"id": "grant_1", "scope": "read"}))
    attacker = validator._normalize_probe_body(_probe({"id": "grant_2", "scope": "full"}))

    assert owner != attacker


def test_masking_recurses_into_nested_structures() -> None:
    validator = _validator()
    owner = validator._normalize_probe_body(_probe({"grant": {"id": "g1"}, "items": [{"id": "x1"}]}))
    attacker = validator._normalize_probe_body(_probe({"grant": {"id": "g2"}, "items": [{"id": "x2"}]}))

    assert owner == attacker


def test_string_json_body_is_parsed_and_masked_too() -> None:
    validator = _validator()
    owner = validator._normalize_probe_body(_probe('{"id": "g1", "scope": "full"}'))
    attacker = validator._normalize_probe_body(_probe('{"id": "g2", "scope": "full"}'))

    assert owner == attacker


def test_non_json_string_body_is_compared_literally() -> None:
    validator = _validator()
    same = validator._normalize_probe_body(_probe("plain text response"))
    different = validator._normalize_probe_body(_probe("other text"))

    assert same == "plain text response"
    assert different != same
