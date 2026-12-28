"""Regression tests for the ScanPolicy enforcement gap in the attack pipeline.

_execute_attack_async never passed a `policy` to AttackWorker.execute(), so
its `if policy is not None:` guard (mutating_allowed/replay_allowed/
oob_allowed checks) was always skipped for every real attack task — found
while designing an auto-revert mechanism for credential-mutating attack
classes, whose safety depends on mutating actions actually being
policy-gated. _scan_policy_from_scan now loads the policy a scan was
created with (api/routers/scans.py stores it as scan.policy =
{"policy": ScanPolicy.model_dump(), ...}) so it can be passed through.
"""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from api.models.requests import ScanPolicy
from execution_plane.workers.dispatcher import _execute_attack_async, _scan_policy_from_scan
from storage.db.models import AttackTask, AttackTaskStatus, Endpoint, Scan


def test_scan_policy_from_scan_parses_stored_policy() -> None:
    scan = SimpleNamespace(id=uuid4(), policy={"policy": {"mutating_allowed": True, "max_requests": 10}})
    policy = _scan_policy_from_scan(scan)
    assert isinstance(policy, ScanPolicy)
    assert policy.mutating_allowed is True
    assert policy.max_requests == 10


def test_scan_policy_from_scan_defaults_to_safe_policy_when_missing() -> None:
    scan = SimpleNamespace(id=uuid4(), policy=None)
    policy = _scan_policy_from_scan(scan)
    assert isinstance(policy, ScanPolicy)
    assert policy.mutating_allowed is False


def test_scan_policy_from_scan_defaults_to_safe_policy_when_malformed() -> None:
    scan = SimpleNamespace(id=uuid4(), policy={"policy": "not-a-dict"})
    policy = _scan_policy_from_scan(scan)
    assert isinstance(policy, ScanPolicy)
    assert policy.mutating_allowed is False


def test_scan_policy_from_scan_defaults_to_safe_policy_on_validation_error() -> None:
    scan = SimpleNamespace(id=uuid4(), policy={"policy": {"max_requests": "not-an-int"}})
    policy = _scan_policy_from_scan(scan)
    assert isinstance(policy, ScanPolicy)
    assert policy.mutating_allowed is False


@pytest.mark.asyncio
async def test_execute_attack_async_passes_scan_policy_to_worker(monkeypatch: pytest.MonkeyPatch) -> None:
    scan_uuid = uuid4()
    endpoint = Endpoint(
        id=uuid4(),
        asset_map_id=uuid4(),
        url_pattern="https://example.test/api/accounts",
        method="POST",
        auth_required=True,
        source="crawler",
    )
    scan = Scan(id=scan_uuid, target_id=uuid4(), status="running", policy={"policy": {"mutating_allowed": False}})
    task = AttackTask(
        id=uuid4(),
        scan_id=scan_uuid,
        endpoint_id=endpoint.id,
        attack_class="oauth_grant_abuse",
        target_parameter="user_id",
        hypothesis="{}",
        priority_score=1.0,
        status=AttackTaskStatus.pending,
    )
    task.endpoint = endpoint
    task.scan = scan

    class _ScalarResult:
        def __init__(self, row: object) -> None:
            self._row = row

        def scalar_one_or_none(self) -> object:
            return self._row

    class _FakeSession:
        def __init__(self) -> None:
            self._calls = 0

        async def __aenter__(self) -> _FakeSession:
            return self

        async def __aexit__(self, exc_type, exc, tb) -> None:
            return None

        async def execute(self, stmt: object) -> _ScalarResult:
            self._calls += 1
            if self._calls == 1:
                return _ScalarResult(task)
            return _ScalarResult(None)

        async def commit(self) -> None:
            return None

    class _SessionFactory:
        def __call__(self) -> _FakeSession:
            return _FakeSession()

    class _FakeAuthManager:
        def __init__(self, *args: object, **kwargs: object) -> None:
            self._session_snapshot = None
            self._auth_type = None

        async def close(self) -> None:
            return None

    captured_kwargs: dict[str, object] = {}

    class _FakeAttackWorker:
        def __init__(self, *args: object, **kwargs: object) -> None:
            return None

        async def execute(self, *args: object, **kwargs: object) -> None:
            captured_kwargs.update(kwargs)

    monkeypatch.setattr("storage.db.session.AsyncSessionLocal", _SessionFactory())
    monkeypatch.setattr("control_plane.auth_manager.AuthManager", _FakeAuthManager)
    monkeypatch.setattr("control_plane.auth_manager.default_pause_scan", lambda *args, **kwargs: None)
    monkeypatch.setattr("execution_plane.workers.attack_worker.AttackWorker", _FakeAttackWorker)
    monkeypatch.setattr(
        "execution_plane.workers.dispatcher.create_empty_auth_context",
        lambda scan_id: SimpleNamespace(),
    )
    monkeypatch.setattr(
        "execution_plane.workers.dispatcher._session_snapshot_from_auth_context",
        lambda auth_context, scan_id: SimpleNamespace(),
    )
    monkeypatch.setattr(
        "execution_plane.workers.dispatcher._auth_type_from_context",
        lambda auth_context: "none",
    )

    await _execute_attack_async(str(task.id))

    assert "policy" in captured_kwargs
    assert isinstance(captured_kwargs["policy"], ScanPolicy)
    assert captured_kwargs["policy"].mutating_allowed is False
