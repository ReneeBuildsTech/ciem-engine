"""
models.py -- the cloud-agnostic data model everything else in this engine
reasons about. An AWS IAM policy attached to a user/role and a GCP IAM
binding at some hierarchy level both reduce to the same shape here
(Grant + PolicyStatement) so that effective-permissions computation,
shadowed-grant detection, and (later) scoring/simulation never need to
branch on cloud provider.

This module is deliberately just shapes and small predicate methods
(is_wildcard_admin, is_admin_level) -- no ingestion, no union logic. See
effective_permissions/compute.py for the union-not-isolation resolution
logic, and findings/shadowed.py for shadowed-grant detection built on top
of these shapes.
"""

from dataclasses import dataclass, field
from enum import Enum

ADMIN_POLICY_NAMES = frozenset({
    "AdministratorAccess",
    "roles/owner",
    "roles/editor",
})
"""Known admin-equivalent policy/role names across AWS and GCP. A grant
carrying one of these names is admin-level even if its statements were
never resolved down to concrete wildcard actions/resources (e.g. an AWS
managed policy referenced only by name)."""


class Cloud(str, Enum):
    AWS = "aws"
    GCP = "gcp"


class Effect(str, Enum):
    ALLOW = "allow"
    DENY = "deny"


@dataclass(frozen=True)
class PolicyStatement:
    effect: Effect
    actions: tuple[str, ...]
    resources: tuple[str, ...]

    def is_wildcard_admin(self) -> bool:
        """True for an Allow statement with wildcard actions AND wildcard
        resources -- the shape of AdministratorAccess/roles/owner-style
        statements once resolved to concrete statement content, as
        opposed to being recognized only by policy name."""
        return (
            self.effect == Effect.ALLOW
            and "*" in self.actions
            and "*" in self.resources
        )


@dataclass(frozen=True)
class Grant:
    source_name: str
    statements: tuple[PolicyStatement, ...]
    via_group: str | None = None
    """Set to the group name when this grant reached the identity through
    group membership rather than direct attachment -- provenance survives
    resolution so a finding can say exactly where a permission came from."""
    hierarchy_level: str | None = None
    """GCP only: org / folder / project / resource. None for AWS grants."""
    hierarchy_id: str | None = None
    """GCP only: which org/folder/project node this grant is bound at
    (e.g. "folders/445566110022", "eng-prod-5f2a1"). Paired with
    hierarchy_level; None for AWS grants. Resolving whether this grant
    covers a given resource requires walking a hierarchy parent-pointer
    map (see ciem_engine.hierarchy) from that resource up to this id --
    this field alone doesn't encode reach, only position."""

    def is_admin_level(self) -> bool:
        """True for known admin policy/role names, or any statement that
        resolves to a wildcard-admin shape. Either condition alone is
        sufficient -- a grant named AdministratorAccess is admin-level
        even before its statements are inspected."""
        if self.source_name in ADMIN_POLICY_NAMES:
            return True
        return any(stmt.is_wildcard_admin() for stmt in self.statements)


@dataclass
class Identity:
    identity_id: str
    display_name: str
    cloud: Cloud
    direct_grants: list[Grant] = field(default_factory=list)
    group_memberships: list[str] = field(default_factory=list)
    principal_type: str | None = None
    """GCP only: "user" or "service_account", from gcp_iam_bindings.csv's
    own principal_type column. None for AWS identities. Exists because
    GCP's real activity data is scoped differently by principal type
    (humans emit IAM-admin-tell events only; service accounts emit real
    per-permission usage of their bound role) -- simulation needs to know
    which schema it's reading before it can honestly decide whether a
    narrow grant is verifiable at all. See simulation/gcp_simulate.py."""


@dataclass(frozen=True)
class EffectivePermission:
    identity_id: str
    action: str
    resource: str
    granted_by: tuple[str, ...]
    """Every grant source_name that allows this (action, resource) pair --
    full provenance, not just "yes this is allowed"."""


@dataclass
class EffectivePermissionSet:
    identity_id: str
    permissions: list[EffectivePermission] = field(default_factory=list)
    contributing_grants: list[Grant] = field(default_factory=list)
    """Every grant that was resolved for this identity (direct + group-
    inherited), regardless of whether it ended up shadowed by another
    grant or denied -- shadowed-grant detection needs to see the narrow
    grants too, not just the winning permissions."""

    def admin_level_grants(self) -> list[Grant]:
        return [g for g in self.contributing_grants if g.is_admin_level()]

    def non_admin_grants(self) -> list[Grant]:
        return [g for g in self.contributing_grants if not g.is_admin_level()]


@dataclass(frozen=True)
class ShadowedGrantFinding:
    identity_id: str
    narrow_grant_source: str
    broad_grant_source: str
    shadowed_actions: tuple[str, ...]
    note: str = (
        "This grant's actions are already fully covered by a broader "
        "admin-level grant on the same identity. The recommendation is "
        "to address the broad grant, not to trim this narrow one -- "
        "removing it would not change the identity's real effective "
        "access."
    )
