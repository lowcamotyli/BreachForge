from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from execution_plane.validator.strategies.oauth_grant_abuse import OauthGrantAbuseStrategy
from storage.db.models import RawProbe


def test_validate_always_defers_to_differential_proof_gate() -> None:
    """OauthGrantAbuseRule always runs as a differential_probe=True pair; the
    actual proof comes from ExploitValidator._apply_differential_proof_gate,
    not from this strategy, so validate() must never manufacture an artifact
    on its own."""
    strategy = OauthGrantAbuseStrategy()
    probe = RawProbe(
        id=uuid4(),
        attack_task_id=uuid4(),
        worker_id="w1",
        timestamp=datetime.now(UTC),
        request={"method": "POST", "url": "https://example.test/oauth/clients/123/grants"},
        response={"status": 201, "body": '{"id": "grant_1"}'},
    )

    assert strategy.validate(attack_probe=probe, control_probe=None) is None
    assert strategy.validate(attack_probe=probe, control_probe=probe) is None


def test_expected_attack_class_and_proof_type() -> None:
    strategy = OauthGrantAbuseStrategy()
    assert strategy.expected_attack_class() == "oauth_grant_abuse"
    assert strategy.expected_proof_type() == "differential"
