from __future__ import annotations

from execution_plane.validator.strategies.base import ValidationStrategy
from storage.db.models import ProofArtifact, RawProbe


class MailboxExposureStrategy(ValidationStrategy):
    """Proof comes entirely from ExploitValidator._apply_differential_proof_gate
    (the same generic owner-vs-attacker parity mechanism bola/oauth_grant_abuse/
    ssh_key_injection rely on) — this strategy adds no bespoke proof logic."""

    def validate(self, attack_probe: RawProbe, control_probe: RawProbe | None) -> ProofArtifact | None:
        del attack_probe, control_probe
        return None

    def expected_proof_type(self) -> str:
        return "differential"

    def expected_attack_class(self) -> str:
        return "mailbox_exposure"
