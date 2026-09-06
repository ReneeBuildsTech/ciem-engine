"""
heuristic.py -- the always-present, explainable half of non-negotiable
#3's hybrid scoring design. Rules-based: last-used timestamp, usage
frequency (drawing on identity-fixtures' real daily/weekly/monthly/rare
periodicity -- see its docs/SCHEMA.md), and role-baseline deviation (how
this identity's usage of a permission compares to peers with the same
role_title). Runs regardless of whether a Canvas model is trained/
deployed -- this is the score that always exists.

Not implemented yet (next session).
"""

from dataclasses import dataclass


@dataclass
class HeuristicScore:
    identity_id: str
    permission: str
    confidence: float
    """0.0 (definitely still needed) to 1.0 (strong candidate to remove)."""
    signals: dict[str, float]
    """Named, inspectable sub-signals (e.g. {"days_since_last_use": 142,
    "role_baseline_usage_percentile": 0.03}) -- this is what makes the
    heuristic explainable. A confidence score with no signals behind it
    isn't a heuristic, it's an unexplained number."""


def score_heuristic(identity_id: str, permission: str, activity_df, identities_df) -> HeuristicScore:
    raise NotImplementedError(
        "Heuristic scoring is next-session work. See this module's "
        "docstring for the three signal families it will use."
    )
