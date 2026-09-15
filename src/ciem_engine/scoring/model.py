"""
model.py -- the SageMaker Canvas half of non-negotiable #3's hybrid
scoring design.

Deliberately does not silently override or blend with heuristic.py's
score. When the two disagree beyond a threshold, that disagreement is the
signal -- surfaced for human review, not resolved automatically. See
docs/ARCHITECTURE.md, "Why disagreement isn't auto-resolved."

## Still a stub after investigation, not just because it's next in line

identity-fixtures' 75k activity events over 180 days is real, meaningful
volume overall -- but that's not the population this specific target
trains on. heuristic.py's confidence is only `verifiable=True` (i.e. has
a real signal at all) for wildcard admin-level candidates, and
identity-fixtures has exactly 24 such identities (18 shadow_permission +
6 legit-admin). Checked empirically before writing any training code:
a single feature (real admin-tell-action count) already separates
ground_truth's case_type label for 22 of those 24, with the other 2 being
the exact same short-observation-window gap heuristic.py already
documents. That means: n=24 is far too small for a statistically
meaningful trained model by any real standard, and the feature/label
relationship this dataset actually encodes is a near-deterministic
threshold, not something a model would discover independent signal in --
a trained model here would just re-derive the heuristic's own rule, so
any "disagreement" it produced would be overfitting noise on 24 rows, not
a genuine second opinion. Separately, SageMaker Canvas is a point-and-
click Studio web UI with no scriptable training API to drive
programmatically -- real training requires a human in the browser.

Not forcing a trained model to exist under these conditions, per this
repo's verification standard (docs/ARCHITECTURE.md, `ADR-009`-style
discipline carried over from `multicloud-identity-governance`): don't
claim something is done, verified, or meaningful without live evidence
backing it. Revisit once identity-fixtures' admin-cohort sample size
grows -- a dataset change, not a `ciem-engine` code change -- or a
different, larger-population target variable is identified. This module
is also the intended integration point for the AIF-C01 tie-ins noted in
docs/ARCHITECTURE.md (Model Cards, Model Dashboard) once a model exists
for real.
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
        "No Canvas model exists to call. Investigated and deliberately not "
        "trained this session: the real supervised population (wildcard "
        "admin-level candidates) is only 24 identities, with a near-"
        "deterministic feature/label relationship -- see this module's "
        "docstring and BUILD_LOG.md for the full findings."
    )
