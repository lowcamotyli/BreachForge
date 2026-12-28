"""End-to-end check that MailboxExposureRule's tasks (differential_probe=True,
owner_identity/identity_selector in hypothesis) actually produce a confirmed
finding through ExploitValidator._apply_differential_proof_gate — the same
generic mechanism bola/oauth_grant_abuse/ssh_key_injection rely on — and
that nothing about this attack class needs its own bespoke proof logic.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest

from execution_plane.validator.strategies.mailbox_exposure import MailboxExposureStrategy
from storage.db.models import AttackTask, AttackTaskStatus, RawProbe

pytest.importorskip("redis")
pytest.importorskip("rq")

from execution_plane.validator.validator import ExploitValidator


def _validator() -> ExploitValidator:
    return ExploitValidator(
        redis_client=Mock(), evidence_store=Mock(), strategies={"mailbox_exposure": MailboxExposureStrategy()}
    )


def _task(*, identity_selector: str, owner_identity: str) -> AttackTask:
    return AttackTask(
        id=uuid4(),
        scan_id=uuid4(),
        endpoint_id=uuid4(),
        attack_class="mailbox_exposure",
        target_parameter="identity",
        hypothesis=json.dumps(
            {
                "identity_selector": identity_selector,
                "owner_identity": owner_identity,
                "differential_probe": True,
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
        request={"method": "GET", "url": "https://example.test/api/users/42/mailbox"},
        response={"status": status, "body": body},
    )


@pytest.mark.asyncio
async def test_attacker_reading_owner_mailbox_confirms_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    """Unlike the create-style classes, a mailbox read returns the same
    resource to both callers, so the owner and attacker bodies are
    literally identical here when the exposure is real — the same
    underlying mail content, not a freshly generated one."""
    validator = _validator()
    owner_task = _task(identity_selector="alice", owner_identity="alice")
    attacker_task = _task(identity_selector="bob", owner_identity="alice")
    mailbox_body = '{"messages": [{"id": "msg_1", "subject": "Password reset", "to": "alice@example.test"}]}'
    owner_probe = _probe(attack_task_id=owner_task.id, status=200, body=mailbox_body)
    attacker_probe = _probe(attack_task_id=attacker_task.id, status=200, body=mailbox_body)

    monkeypatch.setattr(validator, "_load_attack_task", AsyncMock(return_value=owner_task))

    artifact = await validator._apply_differential_proof_gate(
        attack_task=attacker_task,
        strategy=MailboxExposureStrategy(),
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
    owner_probe = _probe(attack_task_id=owner_task.id, status=200, body='{"messages": []}')
    attacker_probe = _probe(attack_task_id=attacker_task.id, status=403, body='{"error": "forbidden"}')

    monkeypatch.setattr(validator, "_load_attack_task", AsyncMock(return_value=owner_task))

    artifact = await validator._apply_differential_proof_gate(
        attack_task=attacker_task,
        strategy=MailboxExposureStrategy(),
        attack_probe=attacker_probe,
        control_probe=owner_probe,
        artifact=None,
    )

    assert artifact is None
