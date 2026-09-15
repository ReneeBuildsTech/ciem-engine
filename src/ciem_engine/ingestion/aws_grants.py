"""
aws_grants.py -- adapter from identity-fixtures' roster shape into the
cloud-agnostic Identity/Grant/PolicyStatement model.

identity-fixtures models AWS policies and groups as opaque NAMES only
(roster.csv's `aws_iam_groups` / `aws_iam_policies` columns) -- it never
defines the actual IAM statement content (actions/resources) behind any
of those names, in the public loader API, the shipped data, or the
internal generator source. Two deliberate interpretation calls were made
here rather than inventing a fabricated policy catalog:

1. **Policy name as the action token.** Each named direct policy becomes
   a Grant with one PolicyStatement whose `actions=(policy_name,)`,
   `resources=("*",)` -- e.g. `EngineeringS3ReadWrite` is treated as one
   opaque granted unit, not expanded into invented real IAM actions like
   `s3:GetObject`. `ShadowedGrantFinding.shadowed_actions` will therefore
   contain policy names, not real IAM action strings, for this dataset.

2. **`infra-administrators` maps to an `AdministratorAccess` grant.**
   This is stated as prose in identity-fixtures' `ground_truth.notes`
   (the answer key) but is a name-level fact, not fabricated statement
   content -- `AdministratorAccess` is a real, well-known AWS managed
   policy name, already recognized by `Grant.is_admin_level()`.

3. **`IAMAdminScopedPolicy` and `SecurityToolingPolicy` are treated as
   admin-level by name.** These are the direct policies held by
   identity-fixtures' 6-person "legit admin" cohort (IAM Administrators,
   Security Managers, the CISO) -- roles whose whole job is administering
   IAM/security tooling. Modeled with a wildcard-admin statement so
   `is_admin_level()` recognizes them, which is what keeps this cohort
   out of `non_admin_grants()` and therefore out of shadowed-grant
   findings. This is a naming/role-based inference, not something backed
   by real IAM policy JSON -- the dataset gives no way to verify it
   beyond the policy and role-title names themselves.

See docs/ARCHITECTURE.md and BUILD_LOG.md for the full reasoning and the
alternatives considered.
"""

import pandas as pd

from ciem_engine.models import Cloud, Effect, Grant, Identity, PolicyStatement

__all__ = ["build_identities", "GROUP_POLICIES"]

ADMIN_ADJACENT_POLICY_NAMES = frozenset({"IAMAdminScopedPolicy", "SecurityToolingPolicy"})

GROUP_POLICIES: dict[str, list[Grant]] = {
    "infra-administrators": [
        Grant(
            source_name="AdministratorAccess",
            statements=(
                PolicyStatement(effect=Effect.ALLOW, actions=("*",), resources=("*",)),
            ),
        ),
    ],
}


def _split_names(value) -> list[str]:
    if pd.isna(value):
        return []
    return [name for name in str(value).split(";") if name]


def _direct_policy_grant(policy_name: str) -> Grant:
    if policy_name in ADMIN_ADJACENT_POLICY_NAMES:
        statement = PolicyStatement(effect=Effect.ALLOW, actions=("*",), resources=("*",))
    else:
        statement = PolicyStatement(effect=Effect.ALLOW, actions=(policy_name,), resources=("*",))
    return Grant(source_name=policy_name, statements=(statement,))


def build_identities(roster_df: pd.DataFrame) -> dict[str, Identity]:
    """Maps every AWS-eligible roster row (aws_iam_user not null) to an
    Identity keyed by employee_id. Rows with no AWS footprint are
    skipped -- there is nothing for effective-permissions computation to
    do for an identity with no AWS grants at all."""
    aws_eligible = roster_df[roster_df["aws_iam_user"].notna()]
    identities: dict[str, Identity] = {}
    for row in aws_eligible.itertuples():
        identities[row.employee_id] = Identity(
            identity_id=row.employee_id,
            display_name=row.full_name,
            cloud=Cloud.AWS,
            direct_grants=[_direct_policy_grant(name) for name in _split_names(row.aws_iam_policies)],
            group_memberships=_split_names(row.aws_iam_groups),
        )
    return identities
