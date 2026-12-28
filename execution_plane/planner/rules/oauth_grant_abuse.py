from __future__ import annotations

import json

from execution_plane.planner.rules.base import AssetMap, AttackRule, ScanContext
from storage.db.models import AttackTask, Endpoint

_GRANT_PATH_MARKERS: tuple[str, ...] = (
    "/credential",
    "/credentials",
    "/grant",
    "/grants",
    "/oauth",
    "/apikey",
    "/api-key",
    "/api_key",
    "/token",
)


class OauthGrantAbuseRule(AttackRule):
    """Detects whether an attacker's own session can create or renew a
    credential/grant on an endpoint that was recon'd under another
    identity (e.g. a victim's OAuth client, API key, or access grant) —
    the mutating counterpart to BOLA: cross-identity write instead of
    cross-identity read.

    Declares a "cleanup_step" so a confirmed finding reverts the created
    credential before the finding is persisted (see
    ExploitValidator._revert_confirmed_mutation_if_declared). Gated by
    ScanPolicy.credential_mutation_allowed in addition to mutating_allowed,
    since this creates live credentials on another identity's account.
    """

    requires_auth = True
    attack_class = "oauth_grant_abuse"
    name = "OauthGrantAbuseRule"

    def matches(self, endpoint: Endpoint, asset_map: AssetMap) -> bool:
        del asset_map
        if endpoint.method.upper() not in {"POST", "PUT"}:
            return False
        path = endpoint.url_pattern.lower()
        return any(marker in path for marker in _GRANT_PATH_MARKERS)

    def generate_tasks(
        self,
        endpoint: Endpoint,
        context: ScanContext,
        identity_pairs: list[tuple[str, str]] | None = None,
    ) -> list[AttackTask]:
        if not identity_pairs:
            return []

        hypothesis_text = (
            "Create/renew a credential or access grant on an endpoint recon'd under another "
            "identity's session, using only the attacker's own auth"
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
            "creating/renewing a credential or grant on the owner's endpoint"
        )
