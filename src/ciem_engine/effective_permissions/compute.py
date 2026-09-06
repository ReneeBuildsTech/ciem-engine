"""
compute.py -- effective-permissions computation. Non-negotiable #1: this
runs before any scoring or simulation, for every identity, full stop.
Not implemented yet (next session) -- this module exists now so nothing
downstream can be built in a way that assumes single-policy evaluation.

What this will do: for a given identity, union every IAM action granted
by (a) policies attached directly, and (b) policies attached to every
group the identity belongs to -- resolving the AWS-managed policy
documents behind names like AdministratorAccess, not just recording the
policy name. Acceptance target: correctly compute an AdministratorAccess-
equivalent effective set for all 18 identity-fixtures shadow_permission
identities, and a narrow, role-scoped set for everyone else -- that
dataset was built specifically to make this the only way to tell the two
apart (see identity-fixtures' docs/SCHEMA.md).
"""

from dataclasses import dataclass, field


@dataclass
class EffectivePermissionSet:
    identity_id: str
    granted_actions: set[str] = field(default_factory=set)
    """Every IAM action this identity can actually perform, resolved from
    the union of direct policies + all group memberships. This is the set
    everything else in the engine (scoring, simulation, shadowed_grant
    detection) reasons about -- never a single policy's action list."""
    sources: dict[str, list[str]] = field(default_factory=dict)
    """action -> list of policy/group names that grant it, so a
    shadowed_grant finding can point at exactly which broader grant is
    doing the shadowing, not just assert that one exists."""


def compute_effective_permissions(identity_id: str, identities_df, identity_map_df) -> EffectivePermissionSet:
    raise NotImplementedError(
        "Effective-permissions computation is next-session work. "
        "See this module's docstring for the acceptance target."
    )
