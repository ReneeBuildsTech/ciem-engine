"""
gcp_shadowed.py -- GCP shadowed-binding detection. Mirrors shadowed.py's
shape (same ShadowedGrantFinding output, same admin-grant/narrow-grant
split via Grant.is_admin_level()) with the one addition GCP's structure
requires: a narrow grant is only shadowed by a broad grant that actually
CONTAINS it in the resource hierarchy, not by any admin-level grant
anywhere on the identity regardless of where it's bound.

That containment check is the reason this isn't just a call to
shadowed.detect_shadowed_grants(): AWS group membership has no notion of
"scope" for a grant to be out of reach of, so "any admin grant on the
identity" is already correct there. GCP bindings carry a hierarchy
position, and a broad grant on an unrelated branch of the org tree (e.g.
Finance Ops folder) must NOT shadow a narrow grant under Engineering --
this fixture's planted cases happen to always place the broad grant on
the correct ancestor, so a version of this detector without the
containment check would still pass the acceptance tests by accident;
this module does the containment check anyway because getting it right,
not just passing the fixed dataset, is the point.
"""

from ciem_engine.hierarchy import HierarchyParentMap, is_ancestor_or_self
from ciem_engine.models import EffectivePermissionSet, Grant, ShadowedGrantFinding

__all__ = ["detect_shadowed_bindings"]


def _allowed_actions(grant: Grant) -> tuple[str, ...]:
    actions: list[str] = []
    for statement in grant.statements:
        for action in statement.actions:
            if action not in actions:
                actions.append(action)
    return tuple(actions)


def detect_shadowed_bindings(
    eps: EffectivePermissionSet, hierarchy_parents: HierarchyParentMap
) -> list[ShadowedGrantFinding]:
    """For every narrow (non-admin) GCP grant on the identity, emit one
    finding per admin-level grant on the same identity whose hierarchy
    node is an ancestor of (or the same as) the narrow grant's node --
    i.e. actually reaches it via real GCP downward inheritance. No
    admin-level grant present, or none that contains the narrow grant's
    node -> no finding for that narrow grant."""
    admin_grants = eps.admin_level_grants()
    if not admin_grants:
        return []

    findings: list[ShadowedGrantFinding] = []
    for narrow in eps.non_admin_grants():
        shadowed_actions = _allowed_actions(narrow)
        if not shadowed_actions:
            continue
        for broad in admin_grants:
            if not is_ancestor_or_self(broad.hierarchy_id, narrow.hierarchy_id, hierarchy_parents):
                continue
            findings.append(
                ShadowedGrantFinding(
                    identity_id=eps.identity_id,
                    narrow_grant_source=narrow.source_name,
                    broad_grant_source=broad.source_name,
                    shadowed_actions=shadowed_actions,
                )
            )
    return findings
