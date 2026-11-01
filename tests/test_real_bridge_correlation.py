"""
test_real_bridge_correlation.py -- proves non-negotiable #5 for the
real identity bridge specifically: correlation through identity-
fixtures' real, committed identity bridge, loaded via
identity_fixtures.load_identity_bridge() -- the package's own real,
importlib.resources-backed loader -- against the actual installed
package, not mocked, not asserted against an inline stand-in for it.

An earlier version of this file imported a ciem-engine-side
`ingestion.load_identity_bridge()` wrapper, built while identity-fixtures'
own packaging had a real gap (the bridge file was only reachable via a
local editable install). That gap is fixed at the source now
(identity-fixtures' own BUILD_LOG.md), so the wrapper was removed
rather than kept as a second, now-redundant code path -- this file
calls the real, single implementation directly.

MIG findings themselves are still necessarily synthetic here -- see
tests/test_mig_correlation.py's own module docstring: MIG has never
actually produced a real finding for any of its 5 real lab identities.
What's real here is the bridge *translation* step itself: a real MIG
identity string (e.g. "orphan-drift-user"), run through the real,
loaded bridge, correctly resolving to a real identity-fixtures
identity_id (e.g. "EMP0004") before the join runs.
"""

import pytest
from identity_fixtures import load_identity_bridge

from ciem_engine.findings.types import Finding, FindingType
from ciem_engine.ingestion import ingest_from_fixtures
from ciem_engine.correlation import (
    CorrelatedFinding,
    NhiResolution,
    correlate_with_mig_findings,
    nhi_resolution_to_shared_lake_record,
    resolve_nhi_identity,
    to_shared_lake_record,
)
from ciem_engine.scoring import score_heuristic


@pytest.fixture(scope="module")
def identity_bridge():
    # Loaded for real from the actual installed identity-fixtures
    # package -- not an inline dict standing in for it.
    return load_identity_bridge()


@pytest.fixture(scope="module")
def dataset():
    return ingest_from_fixtures()


def test_real_bridge_loads_and_has_the_expected_real_shape(identity_bridge):
    assert len(identity_bridge["bridges"]) == 5
    by_mig_id = {row["mig_identity"]: row for row in identity_bridge["bridges"]}

    assert by_mig_id["orphan-drift-user"]["match_quality"] == "exact"
    assert by_mig_id["orphan-drift-user"]["fixture_identity"] == "EMP0004"

    assert by_mig_id["admin-user"]["match_quality"] == "approximate"
    assert by_mig_id["admin-user"]["fixture_identity"] == "EMP0430"

    # orphan-svc's alias is a real GCP service-account fixture identity
    # -- fixture_identity now correctly holds it (identity-fixtures'
    # own field-placement fix, corrected there after this repo's
    # bridge was first built); nhi_identity stays null. Verified here
    # directly rather than assumed from memory of the original,
    # since-corrected shape. identity-fixtures later re-pointed this row
    # from sa-finance-adhoc-export to sa-poc-ml-pipeline (its commit
    # 57f2b22); pyproject.toml pins the version this test was updated for.
    assert by_mig_id["orphan-svc"]["fixture_identity"] == (
        "sa-poc-ml-pipeline@eng-prod-5f2a1.iam.gserviceaccount.com"
    )
    assert by_mig_id["orphan-svc"]["nhi_identity"] is None

    claude_code = identity_bridge["nhi_registry"]["entries"][0]
    assert claude_code["identity_name"] == "claude-code"
    assert claude_code["principal_type"] == "ai_agent"


def test_real_exact_match_correlation_through_the_bridge_orphan_drift_user(identity_bridge, dataset):
    """Non-negotiable #5, real proof #1 (MIG<->fixture path, exact
    match): orphan-drift-user -> EMP0004. Real ciem-engine finding (a
    real heuristic score against real activity data), a MIG finding
    keyed by MIG's OWN real identity string (not a identity-fixtures
    key), joined through the real, loaded bridge."""
    score = score_heuristic("EMP0004", "*", dataset.activity, dataset.identities)
    assert score.confidence is not None

    finding = Finding(
        identity_id="EMP0004",
        finding_type=FindingType.UNUSED_PERMISSION_CANDIDATE,
        permission="*",
        confidence=score.confidence,
        rationale="real heuristic score for EMP0004, orphan-drift-user's real bridge alias",
    )
    mig_findings = [
        {"identity": "orphan-drift-user", "finding_type": "ORPHANED_ACCOUNT", "detail": {}, "remediated": 0}
    ]

    correlated = correlate_with_mig_findings([finding], mig_findings, identity_bridge=identity_bridge)

    assert len(correlated) == 1
    result = correlated[0]
    assert isinstance(result, CorrelatedFinding)
    assert result.identity_id == "EMP0004"
    assert result.mig_finding_type == "ORPHANED_ACCOUNT"
    assert result.match_quality == "exact"
    assert result.combined_confidence is not None

    record = to_shared_lake_record(
        result.ciem_finding, run_timestamp="2026-09-17T00:00:00", correlation_basis="declared_alias"
    )
    assert record["correlation_basis"] == "declared_alias"
    assert record["identity"] == "EMP0004"


def test_real_approximate_match_correlation_through_the_bridge_admin_user(identity_bridge, dataset):
    """Non-negotiable #5, real proof #2 (MIG<->fixture path,
    approximate match): admin-user -> EMP0430. Confirms match_quality
    is never silently dropped and correctly differs from the
    exact-match case above -- an approximate correlation must stay
    distinguishable downstream, not flattened into the same blob."""
    score = score_heuristic("EMP0430", "*", dataset.activity, dataset.identities)
    assert score.confidence is not None

    finding = Finding(
        identity_id="EMP0430",
        finding_type=FindingType.UNUSED_PERMISSION_CANDIDATE,
        permission="*",
        confidence=score.confidence,
        rationale="real heuristic score for EMP0430, admin-user's real bridge alias",
    )
    mig_findings = [{"identity": "admin-user", "finding_type": "IDENTITY_MAP_DRIFT", "detail": {}, "remediated": 0}]

    correlated = correlate_with_mig_findings([finding], mig_findings, identity_bridge=identity_bridge)

    assert len(correlated) == 1
    result = correlated[0]
    assert result.identity_id == "EMP0430"
    assert result.match_quality == "approximate"
    assert result.match_quality != "exact"
    assert result.combined_confidence > finding.confidence
    assert result.combined_confidence <= 1.0


def test_real_gcp_bridge_target_is_an_orphaned_service_account_with_nothing_to_flag(identity_bridge):
    """Non-negotiable #5, real proof #3 (MIG<->fixture path, GCP side):
    orphan-svc -> sa-poc-ml-pipeline, an approximate-match bridge row
    whose fixture_identity is a real GCP service account, not an AWS
    employee_id.

    identity-fixtures re-pointed this row from sa-finance-adhoc-export
    (its commit 57f2b22) to sa-poc-ml-pipeline, an orphaned service
    account with zero live IAM bindings. run_pipeline() correctly finds
    nothing to flag on an account that holds no permissions, so the join
    legitimately returns zero correlated findings. This test pins that
    real behaviour instead of hand-building a finding for it.

    What this no longer proves: a real, independently-detected GCP finding
    joined through the real bridge. GCP join mechanics with a real GCP
    finding are still covered by test_correlation_works_for_gcp_findings_too
    in test_mig_correlation.py (real finding, synthetic MIG row)."""
    from ciem_engine.models import Cloud
    from ciem_engine.pipeline import run_pipeline

    by_mig_id = {row["mig_identity"]: row for row in identity_bridge["bridges"]}
    row = by_mig_id["orphan-svc"]
    sa_id = row["fixture_identity"]
    assert sa_id == "sa-poc-ml-pipeline@eng-prod-5f2a1.iam.gserviceaccount.com"
    assert row["match_quality"] == "approximate"

    findings = run_pipeline(Cloud.GCP, [sa_id])
    assert not findings, "an orphaned service account with zero bindings has nothing for run_pipeline() to flag"

    mig_findings = [{"identity": "orphan-svc", "finding_type": "ORPHANED_ACCOUNT", "detail": {}, "remediated": 0}]
    correlated = correlate_with_mig_findings(findings, mig_findings, identity_bridge=identity_bridge)

    assert correlated == []


def test_real_nhi_resolution_for_claude_code_is_its_own_distinct_path(identity_bridge):
    """Non-negotiable #5, real proof #3 (the NHI path): resolves a
    real registry entry -- genuinely different from the MIG-identity
    join above, since there is no ciem-engine finding for claude-code
    to join against (it isn't part of identity-fixtures' population at
    all)."""
    resolution = resolve_nhi_identity("claude-code", identity_bridge)

    assert isinstance(resolution, NhiResolution)
    assert resolution.identity_name == "claude-code"
    assert resolution.principal_type == "ai_agent"
    assert resolution.source_system == "zero-trust-mcp"
    assert resolution.source_of_truth_ref.endswith("policy/allowlist.json")
    assert resolution.correlation_basis == "declared_alias"

    record = nhi_resolution_to_shared_lake_record(resolution, run_timestamp="2026-09-17T00:00:00")
    assert record["identity"] == "claude-code"
    assert record["finding_type"] == "nhi_registry_resolution"
    assert record["correlation_basis"] == "declared_alias"
    assert record["detail"]["source_system"] == "zero-trust-mcp"
    assert "okta_username" not in record


def test_resolve_nhi_identity_returns_none_for_an_unregistered_identity(identity_bridge):
    assert resolve_nhi_identity("some-other-agent", identity_bridge) is None


def test_correlate_with_mig_findings_without_a_bridge_preserves_original_direct_join_behavior():
    """Zero regressions, proven directly: identity_bridge=None (the
    default) behaves exactly like the pre-bridge function -- MIG-shaped
    rows already keyed by a real identity-fixtures identity_id join
    directly, no translation, no match_quality."""
    finding = Finding(
        identity_id="EMP0146",
        finding_type=FindingType.SHADOWED_GRANT,
        permission="s3:GetObject",
        confidence=None,
        rationale="direct-join regression check",
    )
    mig_findings = [{"identity": "EMP0146", "finding_type": "IDENTITY_MAP_DRIFT", "detail": {}, "remediated": 0}]

    correlated = correlate_with_mig_findings([finding], mig_findings)  # no identity_bridge

    assert len(correlated) == 1
    assert correlated[0].match_quality is None


def test_to_shared_lake_record_omits_correlation_basis_key_entirely_when_not_given():
    finding = Finding(
        identity_id="EMP0146",
        finding_type=FindingType.SHADOWED_GRANT,
        permission="s3:GetObject",
        confidence=None,
        rationale="checking the default output shape is unchanged",
    )
    record = to_shared_lake_record(finding, run_timestamp="2026-09-17T00:00:00")
    assert "correlation_basis" not in record
