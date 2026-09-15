"""
simulate.py -- safe-simulation. Non-negotiable #2: a recommendation only
ever becomes Finding.verified_safe=True by passing through here, and this
always reasons about the identity's full EffectivePermissionSet (every
policy + group union), never a single narrow policy in isolation.

## Real-data scope for this session, and why

identity-fixtures' real `activity.parquet` carries real granular IAM
action strings (`permission_used`, e.g. `"s3:GetObject"`) but no
resource/ARN field at all. Narrow direct policies are represented in
`ciem_engine.ingestion.aws_grants` as opaque policy-name tokens
(`action="EngineeringS3ReadWrite"`, never a real IAM action) -- there is
no policy-to-real-action catalog anywhere in identity-fixtures to bridge
the two (same gap flagged in the effective-permissions session's
`BUILD_LOG.md` entry, now hitting a new consumer). Checked empirically:
zero overlap between any policy name and any real `permission_used`
string.

That makes "would removing this narrow grant have blocked any real
activity" structurally undecidable with the real dataset -- a naive
match would always say "no real action ever matches this policy name"
and therefore always report "safe to remove", which isn't a genuine
simulation, it's a tautology built from the representation gap.
`simulate_tightened_policy()` reports this case as `verifiable=False`
rather than a false `would_break_observed_usage=False`.

## What IS genuinely decidable

Whether removing a wildcard admin-level grant (`action="*"`, e.g. the
`infra-administrators` -> `AdministratorAccess` mapping from
`aws_grants.py`) would have blocked any real observed activity.
identity-fixtures' own `docs/SCHEMA.md` names the signal this dataset
actually encodes for that question: "admin-tell" actions the
`shadow_permission` cohort is deliberately built to never emit, and the
6-person "legit admin" cohort is built to occasionally emit instead. This
is a documented dataset signal, not an invented one -- see
`ADMIN_TELL_EVENT_NAMES` below. It is an imperfect proxy in practice (2 of
the 6 legit-admin identities happen to show zero admin-tell activity in
the real 180-day window -- see `tests/test_simulation.py`), which is a
real limitation of a short observation window, not a bug in the check.
"""

from dataclasses import dataclass

import pandas as pd

from ciem_engine.effective_permissions import EffectivePermissionSet
from ciem_engine.findings import Finding

ADMIN_TELL_EVENT_NAMES = frozenset({
    "CreateRole", "AttachRolePolicy", "PutUserPolicy",
    "DeleteRole", "CreateUser", "TerminateInstances",
})
"""Per identity-fixtures' docs/SCHEMA.md: the actions a shadow_permission
identity's activity profile is built to never include, and the signal
its legit-admin cohort is built to occasionally include instead. This is
the only usage signal this dataset actually encodes for telling apart
'never exercises the broad grant' from 'genuinely uses it' -- not a
general-purpose list of every AWS admin-ish action, and not something
this module invented."""


@dataclass
class SimulationResult:
    finding: Finding
    would_break_observed_usage: bool | None
    """True/False when verifiable: whether real observed activity
    indicates the candidate permission was actually exercised, i.e.
    removing it would have blocked something real. None when
    verifiable=False -- there is no real signal in this dataset to check
    this candidate against. None must never be treated as False."""
    checked_against_effective_set: bool
    """True only if this simulation reasoned about the identity's full
    EffectivePermissionSet, not a single policy in isolation. A
    simulation that can produce False here has a bug, not a finding."""
    verifiable: bool
    """False for a candidate this session's real data cannot verify (a
    narrow named-policy grant, whose real IAM action coverage
    identity-fixtures never defines) -- distinct from a genuine
    verified-safe result. A Finding must never be marked verified_safe
    from a SimulationResult with verifiable=False."""


def simulate_tightened_policy(
    finding: Finding,
    effective_permissions: EffectivePermissionSet,
    activity_df: pd.DataFrame,
) -> SimulationResult:
    if effective_permissions.identity_id != finding.identity_id:
        raise ValueError(
            f"finding.identity_id={finding.identity_id!r} does not match "
            f"effective_permissions.identity_id={effective_permissions.identity_id!r}"
        )
    if not any(p.action == finding.permission for p in effective_permissions.permissions):
        raise ValueError(
            f"{finding.permission!r} is not part of {finding.identity_id}'s "
            "effective permission set -- nothing to simulate removing."
        )

    if finding.permission != "*":
        # Narrow named-policy grant -- no real IAM action data exists in
        # identity-fixtures to check this against. Reporting False here
        # would be a false "verified safe", not an honest result.
        return SimulationResult(
            finding=finding,
            would_break_observed_usage=None,
            checked_against_effective_set=True,
            verifiable=False,
        )

    identity_activity = activity_df[activity_df["employee_id"] == finding.identity_id]
    would_break = bool(identity_activity["event_name"].isin(ADMIN_TELL_EVENT_NAMES).any())

    return SimulationResult(
        finding=finding,
        would_break_observed_usage=would_break,
        checked_against_effective_set=True,
        verifiable=True,
    )
