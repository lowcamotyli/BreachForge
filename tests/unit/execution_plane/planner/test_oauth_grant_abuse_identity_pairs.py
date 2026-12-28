from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from control_plane.auth_manager import IdentityContext, IdentityRole
from execution_plane.planner.planner import AttackPlanner
from execution_plane.planner.rules.oauth_grant_abuse import OauthGrantAbuseRule


def _identity(name: str) -> IdentityContext:
    return IdentityContext(
        scan_id=uuid4(),
        role=IdentityRole.user,
        cookies=[],
        auth_headers={},
        csrf_tokens={},
        captured_at=datetime.now(UTC),
        name=name,
    )


def test_oauth_grant_abuse_receives_owner_attacker_pairs_like_bola() -> None:
    planner = AttackPlanner()
    rule = OauthGrantAbuseRule()
    identity_matrix = {"alice": _identity("alice"), "bob": _identity("bob"), "carol": _identity("carol")}

    pairs = planner._identity_pairs_for_rule(rule=rule, identity_matrix=identity_matrix)

    assert pairs == [("alice", "bob"), ("alice", "carol")]


def test_oauth_grant_abuse_returns_none_with_fewer_than_two_identities() -> None:
    planner = AttackPlanner()
    rule = OauthGrantAbuseRule()

    assert planner._identity_pairs_for_rule(rule=rule, identity_matrix={"alice": _identity("alice")}) is None
    assert planner._identity_pairs_for_rule(rule=rule, identity_matrix=None) is None


def test_unrelated_rule_still_returns_none() -> None:
    from execution_plane.planner.rules.oauth import OauthRule

    planner = AttackPlanner()
    rule = OauthRule()
    identity_matrix = {"alice": _identity("alice"), "bob": _identity("bob")}

    assert planner._identity_pairs_for_rule(rule=rule, identity_matrix=identity_matrix) is None


def test_ssh_key_injection_receives_owner_attacker_pairs_like_bola() -> None:
    from execution_plane.planner.rules.ssh_key_injection import SshKeyInjectionRule

    planner = AttackPlanner()
    rule = SshKeyInjectionRule()
    identity_matrix = {"alice": _identity("alice"), "bob": _identity("bob"), "carol": _identity("carol")}

    pairs = planner._identity_pairs_for_rule(rule=rule, identity_matrix=identity_matrix)

    assert pairs == [("alice", "bob"), ("alice", "carol")]


def test_mailbox_exposure_receives_owner_attacker_pairs_like_bola() -> None:
    from execution_plane.planner.rules.mailbox_exposure import MailboxExposureRule

    planner = AttackPlanner()
    rule = MailboxExposureRule()
    identity_matrix = {"alice": _identity("alice"), "bob": _identity("bob")}

    pairs = planner._identity_pairs_for_rule(rule=rule, identity_matrix=identity_matrix)

    assert pairs == [("alice", "bob")]
