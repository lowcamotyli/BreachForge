from __future__ import annotations

import json

from execution_plane.planner.rules.base import AssetMap, AttackRule, ScanContext
from storage.db.models import AttackTask, Endpoint

_MAILBOX_PATH_MARKERS: tuple[str, ...] = (
    "/mailbox",
    "/mail-box",
    "/inbox",
    "/mail",
    "/mails",
    "/messages",
)


class MailboxExposureRule(AttackRule):
    """Detects whether an attacker's own session can read mail/message
    content on an endpoint that was recon'd under another identity — the
    same cross-identity read pattern as BOLA, applied to mail/inbox
    integration endpoints instead of generic resources.

    This is read-only: there is nothing to revert, so no cleanup_step is
    declared, and it needs no mutation policy flag (ScanPolicy already
    gates GET requests the same as any other read).
    """

    requires_auth = True
    attack_class = "mailbox_exposure"
    name = "MailboxExposureRule"

    def matches(self, endpoint: Endpoint, asset_map: AssetMap) -> bool:
        del asset_map
        if endpoint.method.upper() != "GET":
            return False
        path = endpoint.url_pattern.lower()
        return any(marker in path for marker in _MAILBOX_PATH_MARKERS)

    def generate_tasks(
        self,
        endpoint: Endpoint,
        context: ScanContext,
        identity_pairs: list[tuple[str, str]] | None = None,
    ) -> list[AttackTask]:
        if not identity_pairs:
            return []

        hypothesis_text = (
            "Read mail/message content on an endpoint recon'd under another identity's "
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
                        },
                        sort_keys=True,
                    ),
                )
            )
        return tasks

    def expected_proof_signal(self) -> str:
        return (
            "Attacker's own session receives the same success response as the mailbox owner when "
            "reading mail/message content on the owner's endpoint"
        )
