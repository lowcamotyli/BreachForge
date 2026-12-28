from __future__ import annotations

from storage.db.models import ProofArtifact, RawProbe

from execution_plane.validator.strategies.base import ValidationStrategy


class OauthGrantAbuseStrategy(ValidationStrategy):
    """OauthGrantAbuseRule always runs as a differential_probe=True pair
    (owner task + attacker task, same request, different identity_selector),
    so the actual proof — attacker and owner getting the same success
    response when creating/renewing a credential — is produced entirely by
    ExploitValidator._apply_differential_proof_gate. This strategy defers to
    that gate rather than duplicating its logic.
    """

    def validate(self, attack_probe: RawProbe, control_probe: RawProbe | None) -> ProofArtifact | None:
        del attack_probe, control_probe
        return None

    def expected_proof_type(self) -> str:
        return "differential"

    def expected_attack_class(self) -> str:
        return "oauth_grant_abuse"
