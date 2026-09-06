"""
model.py -- the SageMaker Canvas half of non-negotiable #3's hybrid
scoring design. Trained on identity-fixtures' activity data (real
periodicity, real volume -- see identity-fixtures' BUILD_LOG.md for why
75k events over 180 days was sized to be Canvas-meaningful, not a toy).

Deliberately does not silently override or blend with heuristic.py's
score. When the two disagree beyond a threshold, that disagreement is the
signal -- surfaced for human review, not resolved automatically. See
docs/ARCHITECTURE.md, "Why disagreement isn't auto-resolved."

Not implemented yet (next session) -- no Canvas model exists to call.
This module is also the intended integration point for the AIF-C01
tie-ins noted in docs/ARCHITECTURE.md (Model Cards documenting this
model, Model Dashboard monitoring it in production) once it's real.
"""

from dataclasses import dataclass

from .heuristic import HeuristicScore


@dataclass
class ModelScore:
    identity_id: str
    permission: str
    confidence: float
    model_version: str


@dataclass
class ScoringOutcome:
    heuristic: HeuristicScore
    model: ModelScore | None
    """None if no Canvas model is deployed yet -- the heuristic score
    alone is still a valid, usable outcome. The hybrid design degrades to
    heuristic-only, not to nothing."""
    disagreement: bool
    """True if model and heuristic confidence differ beyond an agreed
    threshold. Flagged for human review -- never auto-resolved by
    averaging, taking the max, or preferring one score over the other."""


def score_with_model(heuristic_score: HeuristicScore, features_df) -> ScoringOutcome:
    raise NotImplementedError(
        "SageMaker Canvas model scoring is next-session work (requires a "
        "trained model, which requires this ingestion layer to be live "
        "first -- that's what this repo scaffolds today)."
    )
