"""
gcp_compute.py -- GCP's hierarchy-aware effective-permissions
computation. The structural counterpart to compute.py's AWS union: AWS's
inheritance mechanism is flat (identity -> group -> group's grants,
resolve_grants unions them all onto the identity directly); GCP's is
positional (identity holds a binding AT a hierarchy node, and that
binding's reach depends on everything BENEATH that node in the org ->
folder -> project tree, per real GCP IAM inheritance semantics).

resolve_grants() from compute.py is reused unchanged: GCP identities
carry no group_memberships in this model (see ingestion/gcp_grants.py),
so resolve_grants(identity, {}) just returns direct_grants -- there is no
GCP-specific "resolution" step before hierarchy expansion, only after.

What's new here is expanding each resolved grant, which is anchored at
one hierarchy node, down to every project it actually reaches -- a
project-level grant reaches only itself; a folder/org-level grant reaches
every project beneath it. That expansion is what makes a folder-level
roles/editor binding show up as covering, say, eng-staging-9c3d2 even
though the binding itself never names that project -- this is the
capability AWS's flat union has no equivalent of, and getting it right
(not just replicating AWS's "any admin grant on the identity" shortcut)
is why this is a separate module rather than a shim over compute.py.
"""

from ciem_engine.hierarchy import HierarchyParentMap, is_ancestor_or_self
from ciem_engine.models import (
    Effect,
    EffectivePermission,
    EffectivePermissionSet,
    Grant,
    Identity,
)

from .compute import resolve_grants

__all__ = ["compute_gcp_effective_permissions", "covered_projects"]


def covered_projects(grant: Grant, all_project_ids: frozenset[str], hierarchy_parents: HierarchyParentMap) -> frozenset[str]:
    """Every project hierarchy_id this grant's binding reaches. A
    project-level grant reaches only its own project (no downward
    expansion needed, and it may not even be in all_project_ids if it's
    scoped to a resource this fixture doesn't model). A folder/org-level
    grant reaches every project whose ancestor chain includes this
    grant's hierarchy_id -- real GCP downward inheritance, not a flat
    admin-grant shortcut."""
    if grant.hierarchy_level == "project":
        return frozenset({grant.hierarchy_id})
    return frozenset(
        project_id for project_id in all_project_ids
        if is_ancestor_or_self(grant.hierarchy_id, project_id, hierarchy_parents)
    )


def compute_gcp_effective_permissions(
    identity: Identity,
    all_project_ids: frozenset[str],
    hierarchy_parents: HierarchyParentMap,
) -> EffectivePermissionSet:
    """Union every (action, project) pair reachable through ANY of the
    identity's GCP bindings, expanded down the resource hierarchy from
    each binding's own node -- never just the project-level bindings in
    isolation. identity-fixtures never plants a GCP Deny binding (bindings
    are Allow-only role grants, same as the AWS side's policies), so
    unlike compute.py there is no deny-pair set here; if that ever
    changes, this function would need one."""
    resolved_grants = resolve_grants(identity, group_policies={})

    allow_sources: dict[tuple[str, str], list[str]] = {}
    for grant in resolved_grants:
        reachable_projects = covered_projects(grant, all_project_ids, hierarchy_parents)
        for statement in grant.statements:
            assert statement.effect == Effect.ALLOW, "GCP fixture data plants no Deny bindings"
            for action in statement.actions:
                for project_id in reachable_projects:
                    allow_sources.setdefault((action, project_id), []).append(grant.source_name)

    permissions = [
        EffectivePermission(
            identity_id=identity.identity_id,
            action=action,
            resource=project_id,
            granted_by=tuple(sources),
        )
        for (action, project_id), sources in allow_sources.items()
    ]

    return EffectivePermissionSet(
        identity_id=identity.identity_id,
        permissions=permissions,
        contributing_grants=resolved_grants,
    )
