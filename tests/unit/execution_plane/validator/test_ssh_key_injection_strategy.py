from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from execution_plane.validator.strategies.ssh_key_injection import SshKeyInjectionStrategy
from storage.db.models import RawProbe


def test_validate_always_defers_to_differential_proof_gate() -> None:
    strategy = SshKeyInjectionStrategy()
    probe = RawProbe(
        id=uuid4(),
        attack_task_id=uuid4(),
        worker_id="w1",
        timestamp=datetime.now(UTC),
        request={"method": "POST", "url": "https://example.test/api/users/42/ssh-keys"},
        response={"status": 201, "body": '{"id": "key_1"}'},
    )

    assert strategy.validate(attack_probe=probe, control_probe=None) is None
    assert strategy.validate(attack_probe=probe, control_probe=probe) is None


def test_expected_attack_class_and_proof_type() -> None:
    strategy = SshKeyInjectionStrategy()
    assert strategy.expected_attack_class() == "ssh_key_injection"
    assert strategy.expected_proof_type() == "differential"
