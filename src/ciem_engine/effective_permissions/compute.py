"""
compute.py -- effective-permissions computation. Non-negotiable #1: this
runs before any scoring or simulation, for every identity, full stop.

Real as of this session (superseding the earlier DataFrame-shaped stub):
operates on the cloud-agnostic Identity/Grant model in ciem_engine.models,
not on identity-fixtures DataFrames directly -- ingestion will map its
roster/identity_map rows into Identity/Grant objects as a separate step,
keeping this module ignorant of where the grants came from.

CRITICAL correctness requirement this module exists to satisfy: effective
permissions are a genuine union across every attached policy AND every
group membership -- never a single policy document evaluated in
isolation. This is not a style preference; it's the same class of gap a
real finding surfaced: a narrow, individually-correct IAM policy had zero
practical effect because the identity also belonged to a group carrying
AdministratorAccess, which unconditionally shadowed it. See
findings/shadowed.py for the detector built on top of this module's
output, and the identity-fixtures shadow_permission cases this will be
validated against once the real dataset is wired in (next session).
"""

from dataclasses import replace

from ciem_engine.models import (
    Effect,
    EffectivePermission,
    EffectivePermissionSet,
    Grant,
    Identity,
)

__all__ = ["resolve_grants", "compute_effective_permissions"]


def resolve_grants(identity: Identity, group_policies: dict[str, list[Grant]]) -> list[Grant]:
    """Direct grants plus every grant attached to each group the identity
    belongs to, with group-inherited grants re-tagged via_group so
    provenance survives past this point. group_policies maps group name
    -> list[Grant]; a membership with no matching entry contributes
    nothing (not an error -- the group may carry no IAM grants)."""
    resolved = list(identity.direct_grants)
    for group_name in identity.group_memberships:
        for grant in group_policies.get(group_name, []):
            resolved.append(replace(grant, via_group=group_name))
    return resolved


def compute_effective_permissions(
    identity: Identity, group_policies: dict[str, list[Grant]]
) -> EffectivePermissionSet:
    """Union every (action, resource) pair across ALL resolved grants
    (direct + group-inherited) -- never a single policy in isolation. An
    explicit Deny anywhere in the resolved set overrides an Allow for the
    same (action, resource) pair, matching real AWS/GCP evaluation
    semantics."""
    resolved_grants = resolve_grants(identity, group_policies)

    allow_sources: dict[tuple[str, str], list[str]] = {}
    denied_pairs: set[tuple[str, str]] = set()

    for grant in resolved_grants:
        for statement in grant.statements:
            for action in statement.actions:
                for resource in statement.resources:
                    pair = (action, resource)
                    if statement.effect == Effect.DENY:
                        denied_pairs.add(pair)
                    else:
                        allow_sources.setdefault(pair, []).append(grant.source_name)

    permissions = [
        EffectivePermission(
            identity_id=identity.identity_id,
            action=action,
            resource=resource,
            granted_by=tuple(sources),
        )
        for (action, resource), sources in allow_sources.items()
        if (action, resource) not in denied_pairs
    ]

    return EffectivePermissionSet(
        identity_id=identity.identity_id,
        permissions=permissions,
        contributing_grants=resolved_grants,
    )
