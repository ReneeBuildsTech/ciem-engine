"""
gcp_heuristic.py -- GCP confidence-scoring, mirroring heuristic.py's
shape (`HeuristicScore` reused unchanged, imported not redefined) but
landing on a genuinely different verifiability boundary, investigated
empirically before writing anything rather than assumed to match AWS's.

## Investigated first: does GCP's narrow-grant gap carry over to scoring?

No -- and it splits exactly the way `simulation/gcp_simulate.py` already
found it splits for safe-simulation, for the same underlying reason
(same `gcp_activity.parquet`, same schema):

- **Humans**: still unverifiable for a narrow (non-"*") candidate.
  gcp_activity carries zero data-plane events for humans (Admin-Activity
  scope only) -- there is no real signal to build `last_used`/
  `usage_frequency` from, same honest `verifiable=False`/`confidence=None`
  as AWS's narrow-grant gap, different root cause (a missing log
  category, not a missing policy-to-action catalog).
- **Service accounts**: genuinely verifiable at the real per-permission
  level, same as `simulate_gcp_tightened_binding()`. `method_name` in
  their activity rows literally IS the real GCP permission exercised, so
  `last_used`/`usage_frequency` can be computed for a *specific* narrow
  permission, not just a wildcard -- exactly the capability AWS's
  fictional policy names never allowed. `sa-cicd-deploy` holds
  `roles/storage.objectAdmin` (10 permissions) but only ever exercises
  `storage.objects.get`; scoring `storage.objects.delete` for the same
  SA genuinely reflects "never used", not a guess.

## Role-baseline deviation -- checked, and it needs a different key per
## principal type, not the same `role_title` field reused blindly

Checked real GCP roster/service-account shape before assuming AWS's
peer-group design ports over as-is. Two populations, two different
answers:

- **Humans** do have `roster.csv`'s `role_title` (the same field AWS
  uses) -- they're the same 500-person roster, just a subset holds GCP
  bindings too. But checked the real numbers: of 187 GCP-eligible
  humans, only 3 (`EMP0421`, `EMP0424`, `EMP0495`) show ANY
  `gcp_activity` at all; the other 184 are all tied at zero. That makes
  the human role-baseline percentile nearly degenerate here -- it can
  separate "one of the 3 active outliers" from "everyone else", but
  can't produce the kind of spread-out distribution AWS's much busier
  `activity.parquet` supports. Still computed (same contextual-signal
  role as AWS, never folded into `confidence`), but this is a real,
  reported limitation, not glossed over.
- **Service accounts have no `role_title` at all** -- `gcp_service_
  accounts.csv` carries no department/manager/job-title fields (see
  identity-fixtures' own docs/SCHEMA.md: SAs are "their own table rather
  than forced into roster.csv's shape"). Using the free-text `purpose`
  column as a peer key would be guessing at categories identity-fixtures
  never defined. The GCP-native peer key that actually exists and is
  meaningful is the SA's own **bound IAM role** (`gcp_iam_bindings.csv`'s
  `role` column) -- functionally, "what this SA is for" IS its granted
  role, the closest real analog to a human's job title. Checked real
  group sizes: `roles/bigquery.dataViewer` (4 SAs), `roles/storage.
  objectAdmin` (3), `roles/storage.objectViewer` (3), `roles/logging.
  viewer` (2) -- every group has >=2 members. Unlike the human case,
  this signal is genuinely informative: each role group mixes
  actively-used SAs (~85-100 real events) with dormant ones (0 events,
  the planted `unused_service_account_key` cases), so the percentile
  actually spreads out real values instead of clustering at one point.

## Wildcard-admin path -- same real-data caveat as simulate.py

`permission == "*"` uses the same `GCP_ADMIN_TELL_METHODS` signal as
`simulate_gcp_tightened_binding()`. Same dataset fact applies here too:
all 15 real wildcard-grant (`roles/editor`) holders show zero
`gcp_activity`, so every real case scores `confidence=1.0` -- there is
no real "wildcard grant genuinely used" case in this dataset to score
low confidence against. Covered by one synthetic case in the test file,
same rationale already used for `simulate_gcp_tightened_binding()`'s
equivalent gap.
"""

from dataclasses import dataclass

import pandas as pd

from ciem_engine.models import Identity

from .heuristic import HeuristicScore

__all__ = ["score_gcp_heuristic"]


def _gcp_role_baseline_activity_percentile(
    identity: Identity, roster_df: pd.DataFrame, bindings_df: pd.DataFrame, activity_df: pd.DataFrame
) -> float | None:
    """This identity's total real gcp_activity event count, as a
    percentile among its peers. Peer key depends on principal_type --
    see this module's docstring for why a service account can't use
    role_title (it doesn't have one) and instead uses its own bound GCP
    role. None if fewer than 2 peers exist."""
    if identity.principal_type == "service_account":
        own_bindings = bindings_df[bindings_df["principal_ref"] == identity.identity_id]
        if own_bindings.empty:
            return None
        own_role = own_bindings["role"].iloc[0]
        peer_ids = bindings_df.loc[
            (bindings_df["principal_type"] == "service_account") & (bindings_df["role"] == own_role),
            "principal_ref",
        ].unique()
    else:
        gcp_eligible_human_ids = bindings_df.loc[bindings_df["principal_type"] == "user", "principal_ref"].unique()
        eligible_roster = roster_df[roster_df["employee_id"].isin(gcp_eligible_human_ids)]
        identity_row = eligible_roster[eligible_roster["employee_id"] == identity.identity_id]
        if identity_row.empty:
            return None
        role_title = identity_row["role_title"].iloc[0]
        peer_ids = eligible_roster.loc[eligible_roster["role_title"] == role_title, "employee_id"].unique()

    if len(peer_ids) < 2:
        return None

    counts = activity_df[activity_df["principal_ref"].isin(peer_ids)].groupby("principal_ref").size()
    counts = counts.reindex(peer_ids, fill_value=0)
    identity_count = counts.get(identity.identity_id, 0)
    return float((counts <= identity_count).mean())


def score_gcp_heuristic(
    identity: Identity,
    permission: str,
    activity_df: pd.DataFrame,
    roster_df: pd.DataFrame,
    bindings_df: pd.DataFrame,
    admin_tell_methods: frozenset[str],
) -> HeuristicScore:
    signals: dict[str, float] = {}
    baseline_percentile = _gcp_role_baseline_activity_percentile(identity, roster_df, bindings_df, activity_df)
    if baseline_percentile is not None:
        signals["role_baseline_activity_percentile"] = baseline_percentile

    identity_activity = activity_df[activity_df["principal_ref"] == identity.identity_id]

    if permission != "*" and identity.principal_type != "service_account":
        # Human narrow-grant candidate -- no real data-plane usage signal
        # exists for humans in gcp_activity (see module docstring).
        return HeuristicScore(
            identity_id=identity.identity_id,
            permission=permission,
            confidence=None,
            signals=signals,
            verifiable=False,
        )

    if permission == "*":
        matched_activity = identity_activity[identity_activity["method_name"].isin(admin_tell_methods)]
        signal_name = "admin_tell_event_count"
    else:
        # Service account narrow-permission candidate -- method_name IS
        # the real permission string, so an exact match is a genuine
        # per-permission usage check.
        matched_activity = identity_activity[identity_activity["method_name"] == permission]
        signal_name = "permission_used_event_count"

    event_count = len(matched_activity)
    signals[signal_name] = float(event_count)

    if event_count == 0:
        recency_component = 1.0
        frequency_component = 1.0
    else:
        event_times = pd.to_datetime(activity_df["event_time"], utc=True)
        window_end = event_times.max()
        window_start = event_times.min()
        window_days = max((window_end - window_start).days, 1)

        last_used = pd.to_datetime(matched_activity["event_time"], utc=True).max()
        days_since_last_use = (window_end - last_used).days
        signals["days_since_last_use"] = float(days_since_last_use)

        recency_component = min(1.0, days_since_last_use / window_days)
        frequency_component = 0.0

    confidence = (recency_component + frequency_component) / 2

    return HeuristicScore(
        identity_id=identity.identity_id,
        permission=permission,
        confidence=confidence,
        signals=signals,
        verifiable=True,
    )
