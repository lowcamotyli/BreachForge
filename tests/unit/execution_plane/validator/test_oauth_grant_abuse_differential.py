"""End-to-end check that OauthGrantAbuseRule's tasks (differential_probe=True,
owner_identity/identity_selector in hypothesis) actually produce a confirmed
finding through ExploitValidator._apply_differential_proof_gate — the same
generic mechanism bola/tenant_isolation/privilege_escalation rely on — and
that nothing about this attack class needs its own bespoke proof logic.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest

from execution_plane.validator.strategies.oauth_grant_abuse import OauthGrantAbuseStrategy
from storage.db.models import AttackTask, AttackTaskStatus, RawProbe

pytest.importorskip("redis")
pytest.importorskip("rq")

from execution_plane.validator.validator import ExploitValidator


def _validator() -> ExploitValidator:
    return ExploitValidator(
        redis_client=Mock(), evidence_store=Mock(), strategies={"oauth_grant_abuse": OauthGrantAbuseStrategy()}
    )


def _task(*, identity_selector: str, owner_identity: str) -> AttackTask:
    return AttackTask(
        id=uuid4(),
        scan_id=uuid4(),
        endpoint_id=uuid4(),
        attack_class="oauth_grant_abuse",
        target_parameter="identity",
        hypothesis=json.dumps(
            {
                "identity_selector": identity_selector,
                "owner_identity": owner_identity,
                "differential_probe": True,
                "cleanup_step": {"method": "DELETE", "url_pattern": "https://example.test/oauth/grants/{id}"},
            }
        ),
        priority_score=1.0,
        status=AttackTaskStatus.pending,
    )


def _probe(*, attack_task_id, status: int, body: str) -> RawProbe:
    return RawProbe(
        id=uuid4(),
        attack_task_id=attack_task_id,
        worker_id="w1",
        timestamp=datetime.now(UTC),
        request={"method": "POST", "url": "https://example.test/oauth/clients/123/grants"},
        response={"status": status, "body": body, "extracted_values": {"id": "grant_1"}},
    )


@pytest.mark.asyncio
async def test_attacker_getting_same_success_as_owner_confirms_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    """Caught live against a synthetic target (see Stage 2 verification): a
    create endpoint hands back a freshly generated id on every call, so the
    owner and attacker bodies are never byte-identical even when the
    vulnerability is real — only the id differs. The gate must still
    confirm here, which requires _mask_identifier_fields to have masked
    the "id" key before the same_body comparison."""
    validator = _validator()
    owner_task = _task(identity_selector="alice", owner_identity="alice")
    attacker_task = _task(identity_selector="bob", owner_identity="alice")
    owner_probe = _probe(attack_task_id=owner_task.id, status=201, body='{"id": "grant_1", "scope": "full"}')
    attacker_probe = _probe(attack_task_id=attacker_task.id, status=201, body='{"id": "grant_2", "scope": "full"}')

    monkeypatch.setattr(validator, "_load_attack_task", AsyncMock(return_value=owner_task))

    artifact = await validator._apply_differential_proof_gate(
        attack_task=attacker_task,
        strategy=OauthGrantAbuseStrategy(),
        attack_probe=attacker_probe,
        control_probe=owner_probe,
        artifact=None,
    )

    assert artifact is not None
    assert artifact.confidence_score >= 0.85
    assert "differential_probe=confirmed" in artifact.evidence_notes


@pytest.mark.asyncio
async def test_attacker_denied_while_owner_succeeds_is_not_confirmed(monkeypatch: pytest.MonkeyPatch) -> None:
    validator = _validator()
    owner_task = _task(identity_selector="alice", owner_identity="alice")
    attacker_task = _task(identity_selector="bob", owner_identity="alice")
    owner_probe = _probe(attack_task_id=owner_task.id, status=201, body='{"id": "grant_1"}')
    attacker_probe = _probe(attack_task_id=attacker_task.id, status=403, body='{"error": "forbidden"}')

    monkeypatch.setattr(validator, "_load_attack_task", AsyncMock(return_value=owner_task))

    artifact = await validator._apply_differential_proof_gate(
        attack_task=attacker_task,
        strategy=OauthGrantAbuseStrategy(),
        attack_probe=attacker_probe,
        control_probe=owner_probe,
        artifact=None,
    )

    assert artifact is None
