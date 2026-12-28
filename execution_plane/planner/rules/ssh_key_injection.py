from __future__ import annotations

import json

from execution_plane.planner.rules.base import AssetMap, AttackRule, ScanContext
from storage.db.models import AttackTask, Endpoint

_SSH_KEY_PATH_MARKERS: tuple[str, ...] = (
    "/ssh-key",
    "/ssh-keys",
    "/ssh_key",
    "/ssh_keys",
    "/sshkey",
    "/sshkeys",
    "/authorized_key",
    "/authorized_keys",
    "/public_key",
    "/public-key",
    "/public_keys",
    "/public-keys",
)


class SshKeyInjectionRule(AttackRule):
    """Detects whether an attacker's own session can add (or persist) an
    SSH/authorized public key on an endpoint that was recon'd under
    another identity — the same cross-identity write pattern as
    OauthGrantAbuseRule, applied to key-management endpoints instead of
    credential/grant endpoints.

    Injecting an SSH key onto another account is a persistence mechanism,
    not just a one-off action, so this is gated by
    ScanPolicy.credential_mutation_allowed in addition to mutating_allowed,
    and always declares a "cleanup_step" so a confirmed finding removes the
    injected key before the finding is persisted (see
    ExploitValidator._revert_confirmed_mutation_if_declared) — the key must
    never be left live as a side effect of running this scan.
    """

    requires_auth = True
    attack_class = "ssh_key_injection"
    name = "SshKeyInjectionRule"

    def matches(self, endpoint: Endpoint, asset_map: AssetMap) -> bool:
        del asset_map
        if endpoint.method.upper() not in {"POST", "PUT"}:
            return False
        path = endpoint.url_pattern.lower()
        return any(marker in path for marker in _SSH_KEY_PATH_MARKERS)

    def generate_tasks(
        self,
        endpoint: Endpoint,
        context: ScanContext,
        identity_pairs: list[tuple[str, str]] | None = None,
    ) -> list[AttackTask]:
        if not identity_pairs:
            return []

        hypothesis_text = (
            "Add an SSH/authorized public key on an endpoint recon'd under another identity's "
            "session, using only the attacker's own auth"
        )
        tasks: list[AttackTask] = []
        for owner_name, attacker_name in identity_pairs:
            tasks.append(
                AttackTask(
                    scan_id=context.scan_id,
                    endpoint_id=endpoint.id,
                    attack_class=self.attack_class,
                    target_parameter="identity",
                    hypothesis=json.dumps(
                        {
                            "hypothesis": hypothesis_text,
                            "identity_selector": attacker_name,
                            "owner_identity": owner_name,
                            "differential_probe": True,
                            # AttackWorker auto-extracts any "*id*"/"token"/"session"-shaped key
                            # from the JSON response body (see _extract_patterned_json_values) —
                            # no explicit "extract" config needed for the single-request path.
                            "cleanup_step": {
                                "method": "DELETE",
                                "url_pattern": endpoint.url_pattern.rstrip("/") + "/{id}",
                            },
                        },
                        sort_keys=True,
                    ),
                )
            )
        return tasks

    def expected_proof_signal(self) -> str:
        return (
            "Attacker's own session receives the same success response as the resource owner when "
            "adding an SSH/authorized key on the owner's endpoint"
        )
