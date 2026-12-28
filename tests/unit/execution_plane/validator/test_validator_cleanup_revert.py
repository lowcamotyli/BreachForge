"""Tests for the auto-revert mechanism: a confirmed, state-mutating finding
(e.g. a created OAuth credential/SSH key) must be reverted before the
finding is persisted, using a "cleanup_step" an attack rule declares in its
AttackTask.hypothesis. Never blocks finding persistence — cleanup failure
is recorded on the artifact, not raised.
"""
from __future__ import annotations

import json
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest

from execution_plane.validator.strategies.base import ValidationStrategy
from storage.db.models import AttackTask, AttackTaskStatus, ProofArtifact, RawProbe

pytest.importorskip("redis")
pytest.importorskip("rq")

from execution_plane.validator.validator import ExploitValidator


class _NoopStrategy(ValidationStrategy):
    def validate(self, attack_probe: RawProbe, control_probe: RawProbe | None):
        return None

    def expected_proof_type(self) -> str:
        return "none"

    def expected_attack_class(self) -> str:
        return "oauth_grant_abuse"


def _validator() -> ExploitValidator:
    return ExploitValidator(redis_client=Mock(), evidence_store=Mock(), strategies={"oauth_grant_abuse": _NoopStrategy()})


def _task(hypothesis: dict) -> AttackTask:
    return AttackTask(
        id=uuid4(),
        scan_id=uuid4(),
        endpoint_id=uuid4(),
        attack_class="oauth_grant_abuse",
        target_parameter="user_id",
        hypothesis=json.dumps(hypothesis),
        priority_score=1.0,
        status=AttackTaskStatus.pending,
    )


def _probe(extracted_values: dict | None = None) -> RawProbe:
    probe = RawProbe(
        id=uuid4(),
        attack_task_id=uuid4(),
        worker_id="w1",
        request={"method": "POST", "url": "https://example.test/oauth/credentials"},
        response={"status": 201, "body": "{}"},
    )
    if extracted_values is not None:
        probe.response["extracted_values"] = extracted_values
    return probe


def _artifact() -> ProofArtifact:
    return ProofArtifact(
        id=uuid4(),
        attack_task_id=uuid4(),
        proof_type="absolute",
        confidence_score=0.95,
        attack_probe_id=uuid4(),
        summary="Created OAuth credential for another user's account",
        evidence_notes="probe_type=oauth_grant_abuse",
    )


def test_no_op_when_no_cleanup_step_declared() -> None:
    import asyncio

    validator = _validator()
    task = _task({"probe_type": "oauth_grant_abuse"})
    probe = _probe()
    artifact = _artifact()

    asyncio.run(
        validator._revert_confirmed_mutation_if_declared(
            scan_id=uuid4(), attack_task=task, attack_probe=probe, artifact=artifact
        )
    )

    assert "cleanup_status" not in artifact.evidence_notes


def test_renders_cleanup_step_and_marks_reverted(monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio

    validator = _validator()
    hypothesis = {
        "probe_type": "oauth_grant_abuse",
        "cleanup_step": {
            "method": "DELETE",
            "url_pattern": "https://example.test/oauth/credentials/{credential_id}",
        },
    }
    task = _task(hypothesis)
    probe = _probe(extracted_values={"credential_id": "cred_123"})
    artifact = _artifact()

    dispatch_mock = AsyncMock(return_value=uuid4())
    monkeypatch.setattr(validator, "_dispatch_cleanup_task", dispatch_mock)
    reverted_probe = RawProbe(
        id=uuid4(),
        attack_task_id=uuid4(),
        worker_id="w1",
        request={},
        response={"status": 200},
    )
    execute_mock = AsyncMock(return_value=reverted_probe)
    monkeypatch.setattr("execution_plane.workers.dispatcher._execute_attack_async", execute_mock)

    asyncio.run(
        validator._revert_confirmed_mutation_if_declared(
            scan_id=uuid4(), attack_task=task, attack_probe=probe, artifact=artifact
        )
    )

    assert dispatch_mock.await_count == 1
    rendered_step = dispatch_mock.await_args.kwargs["rendered_step"]
    assert rendered_step["url_pattern"] == "https://example.test/oauth/credentials/cred_123"
    assert execute_mock.await_count == 1
    assert "cleanup_status=reverted" in artifact.evidence_notes


def test_missing_extracted_value_fails_without_dispatching(monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio

    validator = _validator()
    hypothesis = {
        "cleanup_step": {
            "method": "DELETE",
            "url_pattern": "https://example.test/oauth/credentials/{credential_id}",
        },
    }
    task = _task(hypothesis)
    probe = _probe(extracted_values={})
    artifact = _artifact()

    dispatch_mock = AsyncMock()
    monkeypatch.setattr(validator, "_dispatch_cleanup_task", dispatch_mock)

    asyncio.run(
        validator._revert_confirmed_mutation_if_declared(
            scan_id=uuid4(), attack_task=task, attack_probe=probe, artifact=artifact
        )
    )

    dispatch_mock.assert_not_awaited()
    assert "cleanup_status=failed:unresolved_placeholders=credential_id" in artifact.evidence_notes


def test_redacted_extracted_value_is_treated_as_unresolved() -> None:
    import asyncio

    validator = _validator()
    hypothesis = {
        "cleanup_step": {
            "method": "DELETE",
            "url_pattern": "https://example.test/oauth/credentials/{access_token}",
        },
    }
    task = _task(hypothesis)
    # attack_worker redacts any extracted key whose name contains "token"
    probe = _probe(extracted_values={"access_token": "[REDACTED]"})
    artifact = _artifact()

    asyncio.run(
        validator._revert_confirmed_mutation_if_declared(
            scan_id=uuid4(), attack_task=task, attack_probe=probe, artifact=artifact
        )
    )

    assert "cleanup_status=failed:unresolved_placeholders=access_token" in artifact.evidence_notes


def test_non_2xx_cleanup_response_is_not_marked_reverted(monkeypatch: pytest.MonkeyPatch) -> None:
    """A cleanup HTTP call can run without raising and still fail on the
    target's side (e.g. a 415/403/404) — caught live against crAPI, where
    worker.execute() swallowed a non-2xx response instead of raising.
    Only an actual 2xx response may mark cleanup_status=reverted.
    """
    import asyncio

    validator = _validator()
    hypothesis = {
        "cleanup_step": {
            "method": "DELETE",
            "url_pattern": "https://example.test/oauth/credentials/{credential_id}",
        },
    }
    task = _task(hypothesis)
    probe = _probe(extracted_values={"credential_id": "cred_123"})
    artifact = _artifact()

    monkeypatch.setattr(validator, "_dispatch_cleanup_task", AsyncMock(return_value=uuid4()))
    failed_probe = RawProbe(
        id=uuid4(), attack_task_id=uuid4(), worker_id="w1", request={}, response={"status": 404}
    )
    monkeypatch.setattr(
        "execution_plane.workers.dispatcher._execute_attack_async", AsyncMock(return_value=failed_probe)
    )

    asyncio.run(
        validator._revert_confirmed_mutation_if_declared(
            scan_id=uuid4(), attack_task=task, attack_probe=probe, artifact=artifact
        )
    )

    assert "cleanup_status=failed:http_status_404" in artifact.evidence_notes


def test_no_probe_returned_is_not_marked_reverted(monkeypatch: pytest.MonkeyPatch) -> None:
    """worker.execute() returns None when policy-blocked, auth-expired, or on
    an internal exception — none of those are a successful revert."""
    import asyncio

    validator = _validator()
    hypothesis = {
        "cleanup_step": {
            "method": "DELETE",
            "url_pattern": "https://example.test/oauth/credentials/{credential_id}",
        },
    }
    task = _task(hypothesis)
    probe = _probe(extracted_values={"credential_id": "cred_123"})
    artifact = _artifact()

    monkeypatch.setattr(validator, "_dispatch_cleanup_task", AsyncMock(return_value=uuid4()))
    monkeypatch.setattr("execution_plane.workers.dispatcher._execute_attack_async", AsyncMock(return_value=None))

    asyncio.run(
        validator._revert_confirmed_mutation_if_declared(
            scan_id=uuid4(), attack_task=task, attack_probe=probe, artifact=artifact
        )
    )

    assert "cleanup_status=failed:no_probe_returned" in artifact.evidence_notes


def test_render_cleanup_step_defaults_content_type_for_json_body() -> None:
    """Found live against crAPI: a PUT with a dict body and no Content-Type
    header was sent as application/octet-stream and rejected with 415."""
    validator = _validator()
    rendered, unresolved = validator._render_cleanup_step(
        {"method": "PUT", "body": {"id": "{credential_id}"}},
        {"credential_id": "cred_123"},
    )
    assert rendered["headers"]["Content-Type"] == "application/json"
    assert unresolved == set()


def test_render_cleanup_step_respects_explicit_content_type() -> None:
    validator = _validator()
    rendered, _ = validator._render_cleanup_step(
        {"method": "PUT", "headers": {"Content-Type": "text/plain"}, "body": {"id": "x"}},
        {},
    )
    assert rendered["headers"]["Content-Type"] == "text/plain"


def test_dispatch_exception_is_caught_and_recorded(monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio

    validator = _validator()
    hypothesis = {
        "cleanup_step": {
            "method": "DELETE",
            "url_pattern": "https://example.test/oauth/credentials/{credential_id}",
        },
    }
    task = _task(hypothesis)
    probe = _probe(extracted_values={"credential_id": "cred_123"})
    artifact = _artifact()

    monkeypatch.setattr(validator, "_dispatch_cleanup_task", AsyncMock(side_effect=RuntimeError("db down")))

    asyncio.run(
        validator._revert_confirmed_mutation_if_declared(
            scan_id=uuid4(), attack_task=task, attack_probe=probe, artifact=artifact
        )
    )

    assert "cleanup_status=failed:exception" in artifact.evidence_notes


def test_render_cleanup_step_resolves_nested_structures() -> None:
    validator = _validator()
    rendered, unresolved = validator._render_cleanup_step(
        {"method": "DELETE", "headers": {"X-Id": "{credential_id}"}, "body": {"id": "{credential_id}"}},
        {"credential_id": "cred_123"},
    )
    assert rendered["headers"]["X-Id"] == "cred_123"
    assert rendered["body"]["id"] == "cred_123"
    assert unresolved == set()


def test_render_cleanup_step_reports_unresolved_placeholder() -> None:
    validator = _validator()
    rendered, unresolved = validator._render_cleanup_step(
        {"url_pattern": "https://example.test/{missing_key}"},
        {},
    )
    assert unresolved == {"missing_key"}
