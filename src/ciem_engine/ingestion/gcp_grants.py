"""
gcp_grants.py -- adapter from identity-fixtures' real GCP IAM bindings
into the cloud-agnostic Identity/Grant/PolicyStatement model. Mirrors
aws_grants.py's role (plain-data-in, no identity_fixtures import here --
fixtures_source.py stays the sole boundary), but the source material is
different in kind: GCP predefined roles carry real, Google-documented
permission lists (identity_fixtures.generation.gcp_roles.GCP_ROLE_CATALOG,
see its own docstring for the live-fetched vs. convention-compiled
provenance split), unlike AWS's opaque policy names. That distinction
does not affect this session's correctness: every planted
gcp_shadowed_binding case is shadowed by roles/editor (the wildcard-token
role, already recognized by Grant.is_admin_level() the same way
AdministratorAccess is), and the legit-broad-access cohort's
roles/iam.securityAdmin binding shares no permissions with any narrow
role it coexists with -- so treating live-fetched and convention-compiled
catalog entries uniformly changes no output here. Flagged, not hidden,
per this session's scope rules.

Two interpretation calls, parallel to aws_grants.py's:

1. **Role name expanded to its real permission tuple as the Grant's
   actions**, not treated as one opaque token the way AWS policy names
   are -- the catalog makes this possible for GCP where it wasn't for
   AWS.
2. **PolicyStatement.resources stays ("*",)** on every GCP grant. The
   actual "which resource" question is answered by Grant.hierarchy_level/
   hierarchy_id plus hierarchy-aware expansion (see
   effective_permissions/gcp_compute.py), not by the statement's resource
   list -- there is no finer per-resource content in this fixture (a
   binding is bound at a hierarchy node, not at an individual bucket/
   instance).

Both human identities and service accounts become Identity objects here,
uniformly -- effective-permissions computation shouldn't special-case
principal_type, and identity-fixtures' own planted cases only ever
target humans for gcp_shadowed_binding, so including service accounts
is what makes the "and only those 15 are flagged" acceptance check
actually mean something (see tests/test_gcp_effective_permissions.py).
"""

import pandas as pd

from ciem_engine.models import Cloud, Effect, Grant, Identity, PolicyStatement

__all__ = ["build_gcp_identities"]


def _display_name_lookup(roster_df: pd.DataFrame, service_accounts_df: pd.DataFrame) -> dict[str, str]:
    names = {row.employee_id: row.full_name for row in roster_df.itertuples()}
    names.update({row.sa_id: row.display_name for row in service_accounts_df.itertuples()})
    return names


def _grant_for_binding(role: str, hierarchy_level: str, hierarchy_id: str, role_catalog: dict[str, tuple[str, ...]]) -> Grant:
    actions = role_catalog.get(role)
    if actions is None:
        raise ValueError(f"GCP role {role!r} from a real binding is missing from the role catalog")
    return Grant(
        source_name=role,
        statements=(PolicyStatement(effect=Effect.ALLOW, actions=actions, resources=("*",)),),
        hierarchy_level=hierarchy_level,
        hierarchy_id=hierarchy_id,
    )


def build_gcp_identities(
    bindings_df: pd.DataFrame,
    service_accounts_df: pd.DataFrame,
    roster_df: pd.DataFrame,
    role_catalog: dict[str, tuple[str, ...]],
) -> dict[str, Identity]:
    """One Identity per distinct principal_ref in bindings_df (both
    principal_type == "user", FK to roster, and "service_account", FK to
    service_accounts_df), each carrying every binding it holds as a
    direct_grant tagged with its hierarchy_level/hierarchy_id.
    group_memberships stays empty -- GCP has no analog to AWS's IAM
    groups in this model; downward hierarchy inheritance is the whole
    mechanism, handled at effective-permissions time, not here."""
    display_names = _display_name_lookup(roster_df, service_accounts_df)
    identities: dict[str, Identity] = {}

    for row in bindings_df.itertuples():
        identity = identities.get(row.principal_ref)
        if identity is None:
            identity = Identity(
                identity_id=row.principal_ref,
                display_name=display_names[row.principal_ref],
                cloud=Cloud.GCP,
                direct_grants=[],
                group_memberships=[],
                principal_type=row.principal_type,
            )
            identities[row.principal_ref] = identity
        identity.direct_grants.append(
            _grant_for_binding(row.role, row.hierarchy_level, row.hierarchy_id, role_catalog)
        )

    return identities
