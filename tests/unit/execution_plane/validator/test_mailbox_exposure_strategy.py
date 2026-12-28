from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from execution_plane.validator.strategies.mailbox_exposure import MailboxExposureStrategy
from storage.db.models import RawProbe


def test_validate_always_defers_to_differential_proof_gate() -> None:
    strategy = MailboxExposureStrategy()
    probe = RawProbe(
        id=uuid4(),
        attack_task_id=uuid4(),
        worker_id="w1",
        timestamp=datetime.now(UTC),
        request={"method": "GET", "url": "https://example.test/api/users/42/mailbox"},
        response={"status": 200, "body": '{"messages": []}'},
    )

    assert strategy.validate(attack_probe=probe, control_probe=None) is None
    assert strategy.validate(attack_probe=probe, control_probe=probe) is None


def test_expected_attack_class_and_proof_type() -> None:
    strategy = MailboxExposureStrategy()
    assert strategy.expected_attack_class() == "mailbox_exposure"
    assert strategy.expected_proof_type() == "differential"
