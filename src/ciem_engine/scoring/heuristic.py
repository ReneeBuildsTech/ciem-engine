"""
heuristic.py -- the always-present, explainable half of non-negotiable
#3's hybrid scoring design. Rules-based: last-used timestamp, usage
frequency, and role-baseline deviation. Runs regardless of whether a
Canvas model is trained/deployed -- this is the score that always exists.

## Real-data scope for this session, and why

Same boundary as `ciem_engine.simulation.simulate` (see its module
docstring): identity-fixtures represents narrow direct policies as opaque
policy-name tokens (`permission="EngineeringS3ReadWrite"`), which never
match any real `activity.parquet` `permission_used` string -- there is no
policy-to-real-action catalog in identity-fixtures to check "was this
specific narrow permission actually used" against. So for a narrow named-
policy candidate, `last_used`/`usage_frequency` are unverifiable against
real data -- `score_heuristic()` reports this honestly
(`verifiable=False`, `confidence=None`), not a false low-confidence
"safe to remove".

For a wildcard admin-level candidate (`permission="*"`), the same
"admin-tell actions" signal `simulate.py` uses is genuinely decidable:
recency and frequency of real admin-tell activity.

## Role-baseline deviation -- computed at the real-activity level

This signal never needs to match a specific permission to a specific
real action, so it's computable for EITHER candidate type: it compares
this identity's overall real activity volume (total event count in the
window) against peers sharing the same `role_title` -- a
`role_baseline_activity_percentile`, reported in `signals` for every
verifiable and unverifiable case alike (when a peer group of at least 2
exists; `None`/omitted otherwise, e.g. identity-fixtures' sole
"Chief Information Security Officer").

Deliberately NOT folded into the wildcard candidate's `confidence`
number, only reported as a contextual signal: it measures *overall*
activity level, not admin-tell usage specifically, so a generally busy
identity who never touches admin-tell actions would get a misleadingly
"still needed"-looking pull from this signal if it were averaged in.
`confidence` for the wildcard case is recency + frequency of admin-tell
usage only -- what's actually decision-relevant to that specific
permission.
"""

from dataclasses import dataclass, field

import pandas as pd

from ciem_engine.simulation.simulate import ADMIN_TELL_EVENT_NAMES


@dataclass
class HeuristicScore:
    identity_id: str
    permission: str
    confidence: float | None
    """0.0 (definitely still needed) to 1.0 (strong candidate to
    remove). None when verifiable=False -- there is no real signal to
    check this candidate against, so no confidence number is honest."""
    signals: dict[str, float] = field(default_factory=dict)
    """Named, inspectable sub-signals (e.g. {"days_since_last_use": 142,
    "role_baseline_activity_percentile": 0.03}) -- this is what makes the
    heuristic explainable. A confidence score with no signals behind it
    isn't a heuristic, it's an unexplained number."""
    verifiable: bool = True
    """False for a candidate this session's real data cannot verify (a
    narrow named-policy grant) -- distinct from a genuine low-confidence
    result. Mirrors simulation.SimulationResult.verifiable. A Finding
    must never be marked verified_safe, nor treated as scored, from a
    HeuristicScore with verifiable=False."""


def _role_baseline_activity_percentile(
    identity_id: str, identities_df: pd.DataFrame, activity_df: pd.DataFrame
) -> float | None:
    """This identity's total real-activity event count, as a percentile
    among peers sharing the same role_title. None if fewer than 2 peers
    exist (e.g. a role_title held by only one person) -- there is no
    baseline to deviate from."""
    aws_roster = identities_df[identities_df["aws_iam_user"].notna()]
    identity_row = aws_roster[aws_roster["employee_id"] == identity_id]
    if identity_row.empty:
        return None

    role_title = identity_row["role_title"].iloc[0]
    peer_ids = aws_roster.loc[aws_roster["role_title"] == role_title, "employee_id"]
    if len(peer_ids) < 2:
        return None

    counts = activity_df[activity_df["employee_id"].isin(peer_ids)].groupby("employee_id").size()
    counts = counts.reindex(peer_ids, fill_value=0)
    identity_count = counts.get(identity_id, 0)
    return float((counts <= identity_count).mean())


def score_heuristic(
    identity_id: str, permission: str, activity_df: pd.DataFrame, identities_df: pd.DataFrame
) -> HeuristicScore:
    signals: dict[str, float] = {}
    baseline_percentile = _role_baseline_activity_percentile(identity_id, identities_df, activity_df)
    if baseline_percentile is not None:
        signals["role_baseline_activity_percentile"] = baseline_percentile

    if permission != "*":
        return HeuristicScore(
            identity_id=identity_id,
            permission=permission,
            confidence=None,
            signals=signals,
            verifiable=False,
        )

    identity_activity = activity_df[activity_df["employee_id"] == identity_id]
    admin_tell_activity = identity_activity[identity_activity["event_name"].isin(ADMIN_TELL_EVENT_NAMES)]
    event_count = len(admin_tell_activity)
    signals["admin_tell_event_count"] = float(event_count)

    if event_count == 0:
        recency_component = 1.0
        frequency_component = 1.0
    else:
        event_times = pd.to_datetime(activity_df["event_time"], utc=True)
        window_end = event_times.max()
        window_start = event_times.min()
        window_days = max((window_end - window_start).days, 1)

        last_used = pd.to_datetime(admin_tell_activity["event_time"], utc=True).max()
        days_since_last_use = (window_end - last_used).days
        signals["days_since_last_admin_tell_use"] = float(days_since_last_use)

        recency_component = min(1.0, days_since_last_use / window_days)
        frequency_component = 0.0

    confidence = (recency_component + frequency_component) / 2

    return HeuristicScore(
        identity_id=identity_id,
        permission=permission,
        confidence=confidence,
        signals=signals,
        verifiable=True,
    )
