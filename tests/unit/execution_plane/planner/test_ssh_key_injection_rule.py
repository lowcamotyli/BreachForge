from __future__ import annotations

import json
from uuid import uuid4

from execution_plane.planner.rules.base import ScanContext
from execution_plane.planner.rules.ssh_key_injection import SshKeyInjectionRule
from storage.db.models import AssetMap, Endpoint


def _endpoint(*, path: str, method: str = "POST") -> Endpoint:
    return Endpoint(
        id=uuid4(),
        asset_map_id=uuid4(),
        url_pattern=path,
        method=method,
        auth_required=True,
        parameters=[],
        observed_content_type="application/json",
        example_response_code=200,
    )


def _context(endpoint: Endpoint) -> ScanContext:
    asset_map = AssetMap(scan_id=uuid4())
    asset_map.endpoints = [endpoint]
    return ScanContext(scan_id=uuid4(), target_url="https://app.example.test", asset_map=asset_map)


def test_matches_ssh_key_creation_endpoint() -> None:
    rule = SshKeyInjectionRule()
    endpoint = _endpoint(path="https://app.example.test/api/users/42/ssh-keys", method="POST")
    assert rule.matches(endpoint, AssetMap(scan_id=uuid4())) is True


def test_matches_authorized_keys_endpoint() -> None:
    rule = SshKeyInjectionRule()
    endpoint = _endpoint(path="https://app.example.test/api/accounts/42/authorized_keys", method="PUT")
    assert rule.matches(endpoint, AssetMap(scan_id=uuid4())) is True


def test_does_not_match_read_only_ssh_key_endpoint() -> None:
    rule = SshKeyInjectionRule()
    endpoint = _endpoint(path="https://app.example.test/api/users/42/ssh-keys", method="GET")
    assert rule.matches(endpoint, AssetMap(scan_id=uuid4())) is False


def test_does_not_match_unrelated_mutating_endpoint() -> None:
    rule = SshKeyInjectionRule()
    endpoint = _endpoint(path="https://app.example.test/community/posts", method="POST")
    assert rule.matches(endpoint, AssetMap(scan_id=uuid4())) is False


def test_generate_tasks_returns_nothing_without_identity_pairs() -> None:
    rule = SshKeyInjectionRule()
    endpoint = _endpoint(path="https://app.example.test/api/users/42/ssh-keys", method="POST")
    tasks = rule.generate_tasks(endpoint, _context(endpoint), identity_pairs=None)
    assert tasks == []


def test_generate_tasks_builds_one_differential_task_per_pair() -> None:
    rule = SshKeyInjectionRule()
    endpoint = _endpoint(path="https://app.example.test/api/users/42/ssh-keys", method="POST")
    tasks = rule.generate_tasks(
        endpoint, _context(endpoint), identity_pairs=[("alice", "bob"), ("alice", "carol")]
    )
    assert len(tasks) == 2
    for task in tasks:
        assert task.attack_class == "ssh_key_injection"
        hypothesis = json.loads(task.hypothesis)
        assert hypothesis["owner_identity"] == "alice"
        assert hypothesis["identity_selector"] in {"bob", "carol"}
        assert hypothesis["differential_probe"] is True
        assert hypothesis["cleanup_step"]["method"] == "DELETE"
        assert hypothesis["cleanup_step"]["url_pattern"].endswith("/{id}")
