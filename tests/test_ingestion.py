"""
Proves the identity-fixtures dependency is real and working, and checks
the structural boundaries this scaffold is built around (findings/scoring/
simulation modules exist with the right interfaces, even though their
logic isn't implemented yet).
"""

import pytest

from ciem_engine.ingestion import ingest_from_fixtures
from ciem_engine.findings import Finding, FindingType


@pytest.fixture(scope="module")
def dataset():
    return ingest_from_fixtures()


def test_ingestion_pulls_real_data_not_stubs(dataset):
    assert len(dataset.identities) == 500
    assert len(dataset.activity) > 10_000


def test_summary_reports_real_numbers(dataset):
    summary = dataset.summary()
    assert summary["total_identities"] == 500
    assert summary["identities_with_aws_access"] > 0
    assert summary["total_activity_events"] > 0
    assert summary["distinct_identities_with_activity"] > 0


def test_ingestion_does_not_expose_ground_truth():
    # ground_truth is answer-key-only -- ciem_engine.ingestion's public
    # surface should not re-export a loader for it. If this test starts
    # failing because someone added one, that's the regression it's for.
    import ciem_engine.ingestion as ingestion_module
    assert not hasattr(ingestion_module, "load_ground_truth")


def test_shadowed_grant_is_a_distinct_finding_type_not_scored_like_unused():
    assert FindingType.SHADOWED_GRANT != FindingType.UNUSED_PERMISSION_CANDIDATE
    f = Finding(
        identity_id="EMP0033",
        finding_type=FindingType.SHADOWED_GRANT,
        permission="s3:GetObject",
        confidence=None,  # shadowed_grant is not scored on the 0-1 confidence scale
        rationale="test fixture",
    )
    assert f.confidence is None
    assert f.verified_safe is False


def test_stub_modules_raise_not_implemented_rather_than_silently_doing_nothing():
    # effective_permissions, simulation, and the heuristic half of scoring
    # are real now (see tests/test_effective_permissions.py,
    # tests/test_simulation.py, tests/test_scoring.py) -- the SageMaker
    # Canvas model half of scoring remains a next-session stub and should
    # fail loudly if called, not return an empty/fake result that looks
    # like it worked.
    from ciem_engine.scoring import HeuristicScore, score_with_model

    stub_heuristic_score = HeuristicScore(
        identity_id="EMP0001", permission="s3:GetObject", confidence=0.5, signals={}
    )
    with pytest.raises(NotImplementedError):
        score_with_model(stub_heuristic_score, None)
