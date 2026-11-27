"""
shadowed.py -- shadowed-grant detection. Its own finding category, not a
scored unused-permission candidate: when a narrow grant's actions are
already fully covered by an admin-level grant elsewhere on the same
identity, the correct recommendation is "address the broad grant," not
"trim this narrow one" -- removing the narrow grant would not change the
identity's real effective access at all. A run_pipeline() result does
carry a confidence, for removing the broad grant, not for whether the
narrow permission is used (this supersedes any "not scored" reading).
See ShadowedGrantFinding in
ciem_engine.models and FindingType.SHADOWED_GRANT in findings/types.py
for the two representations of this same idea (this module produces the
detailed dataclass; a scoring/reporting layer can later fold a summary
into the generic Finding shape if needed).
"""

from ciem_engine.models import EffectivePermissionSet, Grant, ShadowedGrantFinding

__all__ = ["detect_shadowed_grants"]


def _allowed_actions(grant: Grant) -> tuple[str, ...]:
    actions: list[str] = []
    for statement in grant.statements:
        for action in statement.actions:
            if action not in actions:
                actions.append(action)
    return tuple(actions)


def detect_shadowed_grants(eps: EffectivePermissionSet) -> list[ShadowedGrantFinding]:
    """For every narrow (non-admin) grant on the identity, emit one
    finding per admin-level grant on the same identity that already
    covers it. No admin-level grant present -> no findings, regardless of
    how many narrow grants exist."""
    admin_grants = eps.admin_level_grants()
    if not admin_grants:
        return []

    findings: list[ShadowedGrantFinding] = []
    for narrow in eps.non_admin_grants():
        shadowed_actions = _allowed_actions(narrow)
        if not shadowed_actions:
            continue
        for broad in admin_grants:
            findings.append(
                ShadowedGrantFinding(
                    identity_id=eps.identity_id,
                    narrow_grant_source=narrow.source_name,
                    broad_grant_source=broad.source_name,
                    shadowed_actions=shadowed_actions,
                )
            )
    return findings
