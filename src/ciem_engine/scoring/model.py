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

## GCP investigated separately, not assumed to share AWS's answer -- and it's an even clearer "no"

Checked empirically (not assumed) whether `score_gcp_heuristic()`'s two
verifiable populations (wildcard-admin grants; service-account narrow
permissions) change this conclusion. They don't, for two distinct
reasons, each worse than AWS's:

- **The wildcard-admin population is 15, not 24, and has zero feature
  variance.** All 15 real `roles/editor` holders (the
  `gcp_shadowed_binding` cohort) show zero `gcp_activity` -- the
  5-person legit-broad-access cohort holds a *different*, non-wildcard
  role (`roles/iam.securityAdmin`) and never enters this path at all
  (confirmed: none of the 5 hold `roles/editor`/`roles/owner`, and their
  own narrow human permissions are unverifiable too, so they contribute
  zero rows to any trainable population). A population where every
  member has the identical feature value (`admin_tell_event_count == 0`
  for all 15) can't train anything -- there's no variance to fit, let
  alone a genuine safe/unsafe split like AWS's 24 had.
- **The service-account narrow-permission population looks larger (59
  (SA, granted-permission) candidate pairs across 12 SAs) but collapses
  to a perfectly bimodal, zero-ambiguity split, 100% redundant with the
  heuristic's own literal feature.** Of the 59 pairs, exactly 7 show real
  usage (one specific permission per active SA, ~86-102 events each,
  spread evenly across the full 179-day window with 0-2 days since last
  use) and 52 show zero. The 5 `unused_service_account_key` SAs show
  *zero* activity of any kind, not partial/ambiguous usage. Unlike AWS's
  22/24 (which left 2 genuine short-observation-window exceptions for a
  model to potentially reason about), GCP's SA split has no exceptions at
  all -- `used == True` iff `permission_used_event_count > 0`, exactly
  and only the feature the heuristic already checks, with no independent
  ground-truth label at finer granularity than that same feature to
  train against (identity-fixtures' `gcp_ground_truth.csv` labels whole
  service accounts, not individual permissions). A model here would be
  fit to reproduce its own input feature -- not a second opinion, not
  even overfitting noise, just a tautology.

Live AWS infra re-checked, unchanged since the original investigation:
Domain `<sagemaker-domain-id>` still `InService`, zero active Canvas apps, S3
artifacts bucket still empty, auto-shutdown Lambda still `Active` with
its alarm still `OK`, and `list-models`/`list-endpoints`/
`list-training-jobs`/`list-auto-ml-jobs`/`list-model-package-groups` all
still empty -- no drift, no cost incurred by this investigation either.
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
        "No Canvas model exists to call. Investigated for both AWS and GCP, "
        "deliberately not trained either time: AWS's real supervised "
        "population (wildcard admin-level candidates) is only 24 identities "
        "with a near-deterministic feature/label relationship; GCP's is "
        "worse, not better -- a 15-member wildcard population with zero "
        "feature variance, and a service-account narrow-permission "
        "population that's perfectly bimodal and 100% redundant with the "
        "heuristic's own feature, with no independent label at finer "
        "granularity to train against. See this module's docstring and "
        "BUILD_LOG.md for the full findings."
    )
