"""
gcp_simulate.py -- GCP safe-simulation. Mirrors simulate.py's shape
(same SimulationResult, imported not redefined; same identity/effective-
set/activity validation) but reaches a genuinely different verifiability
answer for narrow grants, because GCP's real data is structurally
different from AWS's in two ways that matter here.

## Investigated before writing anything: is GCP's narrow-grant gap the
## same as AWS's, or different?

Checked empirically (not assumed) against the real `gcp_activity.parquet`
(677 rows) before building this module. It is NOT the same gap, and the
two GCP principal types land on opposite sides of it:

**Human identities (`principal_type == "user"`): still unverifiable,
but for a different, more fundamental reason than AWS's namespace
mismatch.** Only 5 of 677 gcp_activity rows are `principal_type ==
"user"`, and all 5 carry an Admin-Activity `method_name`
(`google.iam.admin.v1.SetIamPolicy` etc., `resource_type ==
"iam_policy"`) -- never a data-plane permission like
`storage.objects.get`. This isn't a fixture gap to bridge; per
identity_fixtures/docs/SCHEMA.md, it's deliberate and mirrors real GCP,
which doesn't audit-log data-plane reads by default either. There is
structurally no usage signal for a human's narrow project-level binding
in this dataset, by design -- not a missing catalog (GCP_ROLE_CATALOG
has the real permissions), a missing *log category*. So a narrow
permission held by a human is `verifiable=False` here too, but for a
data-scope reason, not a namespace-mismatch reason -- worth keeping
straight, since the fix for one (add a policy-to-action catalog) would
do nothing for the other (add a log category the fixture doesn't model).

**Service accounts (`principal_type == "service_account"`): genuinely
verifiable, unlike anything on the AWS side.** The other 672 rows are
service-account events, and every one of them carries a real GCP
permission string as `method_name` (`storage.objects.get`,
`bigquery.datasets.get`, `logging.logEntries.list`, ...) -- confirmed
these are always a subset of the SA's own bound role's real
GCP_ROLE_CATALOG permissions, never something outside it. This means a
specific narrow permission (not just "*") can be checked against real
observed usage for a service account: does `method_name == the exact
candidate permission` ever appear in that SA's activity? All 5 planted
`unused_service_account_key` SAs have zero gcp_activity rows at all
(clean signal, no ambiguity); the other 7 SAs each show real usage of
exactly one permission from their bound role. That is the genuine
per-binding verification AWS's fictional policy names could never
support -- GCP's real predefined-role permission strings are what makes
it possible.

Because verifiability now depends on *who* holds the grant, not just
*what* the grant is, this function takes the `Identity` too (for
`principal_type`) -- `simulate_tightened_policy()` never needed this on
the AWS side since AWS's activity schema doesn't vary by principal type.
"""

import pandas as pd

from ciem_engine.effective_permissions import EffectivePermissionSet
from ciem_engine.findings import Finding
from ciem_engine.models import Identity

from .simulate import SimulationResult

__all__ = ["simulate_gcp_tightened_binding"]


def simulate_gcp_tightened_binding(
    finding: Finding,
    effective_permissions: EffectivePermissionSet,
    identity: Identity,
    activity_df: pd.DataFrame,
    admin_tell_methods: frozenset[str],
) -> SimulationResult:
    if effective_permissions.identity_id != finding.identity_id:
        raise ValueError(
            f"finding.identity_id={finding.identity_id!r} does not match "
            f"effective_permissions.identity_id={effective_permissions.identity_id!r}"
        )
    if identity.identity_id != finding.identity_id:
        raise ValueError(
            f"finding.identity_id={finding.identity_id!r} does not match "
            f"identity.identity_id={identity.identity_id!r}"
        )
    if not any(p.action == finding.permission for p in effective_permissions.permissions):
        raise ValueError(
            f"{finding.permission!r} is not part of {finding.identity_id}'s "
            "effective permission set -- nothing to simulate removing."
        )

    identity_activity = activity_df[activity_df["principal_ref"] == finding.identity_id]

    if finding.permission == "*":
        would_break = bool(identity_activity["method_name"].isin(admin_tell_methods).any())
        return SimulationResult(
            finding=finding,
            would_break_observed_usage=would_break,
            checked_against_effective_set=True,
            verifiable=True,
        )

    if identity.principal_type != "service_account":
        # Human narrow-grant candidate -- gcp_activity structurally never
        # records data-plane/narrow-permission usage for humans (see this
        # module's docstring). Reporting False here would be a false
        # "verified safe", same honesty rule as the AWS narrow-grant gap,
        # different root cause.
        return SimulationResult(
            finding=finding,
            would_break_observed_usage=None,
            checked_against_effective_set=True,
            verifiable=False,
        )

    # Service account narrow-grant candidate -- method_name literally is
    # the real GCP permission string exercised, so an exact match against
    # the specific candidate permission is a genuine usage check.
    would_break = bool((identity_activity["method_name"] == finding.permission).any())
    return SimulationResult(
        finding=finding,
        would_break_observed_usage=would_break,
        checked_against_effective_set=True,
        verifiable=True,
    )
