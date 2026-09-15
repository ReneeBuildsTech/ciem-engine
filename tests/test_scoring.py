"""
Heuristic scoring tests, run against the real identity-fixtures dataset.

Scope decision (see scoring/heuristic.py's module docstring): real
per-permission "last used"/"usage frequency" signals are only verifiable
for a wildcard admin-level candidate (permission="*"), same boundary as
tests/test_simulation.py -- narrow named-policy grants have no real IAM
action data behind them in identity-fixtures. Role-baseline deviation is
computed at the real-activity level (total activity volume vs role_title
peers) and is available for both candidate types.

Ground truth (identity_fixtures.load_ground_truth) is used directly here
to build expected-value sets, same legitimate evaluation-side use as the
prior two sessions' test files.
"""

import pytest
from identity_fixtures import load_ground_truth

from ciem_engine.ingestion import ingest_from_fixtures
from ciem_engine.scoring import HeuristicScore, ModelScore, ScoringOutcome, score_heuristic

# Same cohort split as tests/test_simulation.py, re-derived here rather
# than imported across test files.
LEGIT_ADMIN_WITH_ADMIN_TELL_ACTIVITY = {"EMP0430", "EMP0431", "EMP0433", "EMP0434"}
LEGIT_ADMIN_WITHOUT_ADMIN_TELL_ACTIVITY = {"EMP0435", "EMP0495"}


@pytest.fixture(scope="module")
def dataset():
    return ingest_from_fixtures()


@pytest.fixture(scope="module")
def shadow_permission_ids():
    ground_truth = load_ground_truth()
    return set(ground_truth.loc[ground_truth["case_type"] == "shadow_permission", "employee_id"])


def test_shadow_permission_identities_score_high_confidence_to_remove(dataset, shadow_permission_ids):
    # All 18 never emit an admin-tell action -- the wildcard admin grant
    # should score as a strong candidate to remove.
    for employee_id in shadow_permission_ids:
        score = score_heuristic(employee_id, "*", dataset.activity, dataset.identities)
        assert score.verifiable is True
        assert score.confidence == 1.0
        assert score.signals["admin_tell_event_count"] == 0.0


def test_legit_admins_with_real_admin_tell_activity_score_low_confidence_to_remove(dataset):
    for employee_id in LEGIT_ADMIN_WITH_ADMIN_TELL_ACTIVITY:
        score = score_heuristic(employee_id, "*", dataset.activity, dataset.identities)
        assert score.verifiable is True
        assert score.confidence <= 0.5
        assert score.signals["admin_tell_event_count"] > 0
        assert "days_since_last_admin_tell_use" in score.signals


def test_legit_admins_without_observed_admin_tell_activity_are_a_known_heuristic_gap(dataset):
    # Same known limitation documented in tests/test_simulation.py: a
    # short observation window can miss genuine-but-rare admin use, so
    # these 2 score identically to a genuine shadow_permission case.
    for employee_id in LEGIT_ADMIN_WITHOUT_ADMIN_TELL_ACTIVITY:
        score = score_heuristic(employee_id, "*", dataset.activity, dataset.identities)
        assert score.verifiable is True
        assert score.confidence == 1.0


def test_narrow_grant_scoring_is_reported_unverifiable_not_falsely_scored(dataset):
    # EMP0146 (QA Engineer, 4 role peers) holds a narrow direct policy,
    # EngineeringS3ReadWrite -- no real IAM action data exists behind it.
    score = score_heuristic("EMP0146", "EngineeringS3ReadWrite", dataset.activity, dataset.identities)
    assert score.verifiable is False
    assert score.confidence is None


def test_role_baseline_signal_present_with_sufficient_peers(dataset):
    # EMP0146's role_title (QA Engineer) has 4 AWS-eligible peers.
    score = score_heuristic("EMP0146", "EngineeringS3ReadWrite", dataset.activity, dataset.identities)
    assert "role_baseline_activity_percentile" in score.signals
    assert 0.0 <= score.signals["role_baseline_activity_percentile"] <= 1.0


def test_role_baseline_signal_absent_without_peers(dataset):
    # EMP0495 is identity-fixtures' sole Chief Information Security
    # Officer -- no peer group to compute a baseline against.
    score = score_heuristic("EMP0495", "*", dataset.activity, dataset.identities)
    assert "role_baseline_activity_percentile" not in score.signals


def test_scoring_outcome_never_averages_disagreement(dataset):
    heuristic_score = score_heuristic("EMP0430", "*", dataset.activity, dataset.identities)
    model_score = ModelScore(
        identity_id=heuristic_score.identity_id,
        permission=heuristic_score.permission,
        confidence=0.95,
        model_version="none-yet",
    )
    assert heuristic_score.confidence != model_score.confidence

    outcome = ScoringOutcome(heuristic=heuristic_score, model=model_score, disagreement=True)

    assert outcome.disagreement is True
    assert outcome.heuristic is heuristic_score
    assert outcome.model is model_score
    # ScoringOutcome must not expose any blended/averaged confidence --
    # disagreement is surfaced, never auto-resolved by averaging, taking
    # the max, or preferring one score over the other.
    assert not hasattr(outcome, "confidence")
    assert not hasattr(outcome, "combined_confidence")


def test_scoring_outcome_degrades_to_heuristic_only_without_a_model(dataset):
    heuristic_score = score_heuristic("EMP0146", "EngineeringS3ReadWrite", dataset.activity, dataset.identities)
    outcome = ScoringOutcome(heuristic=heuristic_score, model=None, disagreement=False)
    assert outcome.model is None
    assert outcome.heuristic is heuristic_score
    assert outcome.disagreement is False
