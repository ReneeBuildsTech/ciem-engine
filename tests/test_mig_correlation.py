"""
Correlation tests. `ciem_finding` inputs are real -- built from actual
identity-fixtures data through the same real detection/scoring pipeline
every other test file in this repo uses. `mig_findings` inputs are NOT
real MIG output: MIG's real fixture identities (`admin-user`, `guest-eve`,
`guest-frank`, `orphan-drift-user`, `orphan-svc`,
`<service-account-name>@<gcp-project-id>.iam.gserviceaccount.com`) share zero keys
with identity-fixtures' population (checked every plausible join field --
see mig_correlation.py's module docstring), so there is no real MIG row
to correlate a real ciem-engine finding against today.

SYNTHETIC_MIG_FINDINGS below is therefore a hand-written stand-in,
reusing real ciem-engine identity keys (EMP0146, EMP0011) purely so this
test can exercise the join logic -- it is explicitly NOT a capture or
approximation of anything MIG has ever actually produced. Real end-to-end
correlation is blocked on a real, separate scoping decision (reconciling
the two projects' identity populations), not built or faked here.
"""

import pytest

from ciem_engine.effective_permissions import compute_effective_permissions, compute_gcp_effective_permissions
from ciem_engine.findings import detect_shadowed_grants, detect_shadowed_bindings, shadowed_grant_to_finding
from ciem_engine.findings.types import Finding, FindingType
from ciem_engine.ingestion import (
    GROUP_POLICIES,
    build_identities,
    build_gcp_identities,
    ingest_from_fixtures,
    ingest_gcp_from_fixtures,
)
from ciem_engine.correlation import CorrelatedFinding, correlate_with_mig_findings, to_shared_lake_record
from ciem_engine.scoring import score_heuristic

# Explicitly synthetic -- see module docstring. Shaped like real rows
# from MIG's mcig_governance_findings Glue table, but MIG has never
# actually produced a row for either of these identities.
SYNTHETIC_MIG_FINDINGS = [
    {
        "run_timestamp": "2026-09-17T00:00:00",
        "finding_id": "synthetic-1",
        "finding_type": "IDENTITY_MAP_DRIFT",
        "identity": "EMP0146",
        "okta_username": None,
        "detail": {"drift_type": "STALE_IDENTITY_MAP"},
        "remediated": 0,
    },
    {
        "run_timestamp": "2026-09-17T00:00:00",
        "finding_id": "synthetic-2",
        "finding_type": "ORPHANED_ACCOUNT",
        "identity": "EMP0011",
        "okta_username": None,
        "detail": {},
        "remediated": 0,
    },
]


@pytest.fixture(scope="module")
def real_aws_shadow_finding() -> Finding:
    dataset = ingest_from_fixtures()
    identities = build_identities(dataset.identities)
    eps = compute_effective_permissions(identities["EMP0146"], GROUP_POLICIES)
    findings = detect_shadowed_grants(eps)
    assert findings, "EMP0146 should have at least one real shadowed-grant finding"
    return shadowed_grant_to_finding(findings[0])


@pytest.fixture(scope="module")
def real_gcp_shadow_finding() -> Finding:
    gcp_dataset = ingest_gcp_from_fixtures()
    identities = build_gcp_identities(
        gcp_dataset.bindings, gcp_dataset.service_accounts, gcp_dataset.roster, gcp_dataset.role_catalog
    )
    eps = compute_gcp_effective_permissions(identities["EMP0011"], gcp_dataset.all_project_ids, gcp_dataset.hierarchy_parents)
    findings = detect_shadowed_bindings(eps, gcp_dataset.hierarchy_parents)
    assert findings, "EMP0011 should have at least one real shadowed-binding finding"
    return shadowed_grant_to_finding(findings[0])


def test_shadowed_grant_to_finding_preserves_none_confidence_and_both_grant_names(real_aws_shadow_finding):
    finding = real_aws_shadow_finding
    assert finding.finding_type == FindingType.SHADOWED_GRANT
    assert finding.identity_id == "EMP0146"
    assert finding.confidence is None
    assert finding.verified_safe is False
    assert "EngineeringS3ReadWrite" in finding.permission or "EngineeringCloudWatchLogs" in finding.permission
    assert "AdministratorAccess" in finding.rationale


def test_correlation_matches_real_ciem_finding_against_synthetic_mig_row(real_aws_shadow_finding):
    correlated = correlate_with_mig_findings([real_aws_shadow_finding], SYNTHETIC_MIG_FINDINGS)

    assert len(correlated) == 1
    result = correlated[0]
    assert isinstance(result, CorrelatedFinding)
    assert result.identity_id == "EMP0146"
    assert result.ciem_finding is real_aws_shadow_finding
    assert result.mig_finding_type == "IDENTITY_MAP_DRIFT"
    # SHADOWED_GRANT is never confidence-scored -- correlation must not
    # fabricate a number for a finding type that deliberately has none.
    assert result.combined_confidence is None


def test_correlation_works_for_gcp_findings_too(real_gcp_shadow_finding):
    correlated = correlate_with_mig_findings([real_gcp_shadow_finding], SYNTHETIC_MIG_FINDINGS)

    assert len(correlated) == 1
    assert correlated[0].identity_id == "EMP0011"
    assert correlated[0].mig_finding_type == "ORPHANED_ACCOUNT"


def test_no_correlation_when_identity_not_in_mig_findings():
    uncorrelated_finding = Finding(
        identity_id="EMP0999",
        finding_type=FindingType.SHADOWED_GRANT,
        permission="s3:GetObject",
        confidence=None,
        rationale="not present in the synthetic MIG fixture",
    )
    assert correlate_with_mig_findings([uncorrelated_finding], SYNTHETIC_MIG_FINDINGS) == []


def test_combined_confidence_boosts_a_real_scored_finding_above_its_standalone_value():
    # EMP0430 is a real legit-admin identity with real admin-tell
    # activity (see tests/test_scoring.py) -- score_heuristic reports a
    # genuine confidence <= 0.5 for it, not None, so this exercises the
    # boosted (not None) branch of the combined-confidence rule.
    dataset = ingest_from_fixtures()
    heuristic_score = score_heuristic("EMP0430", "*", dataset.activity, dataset.identities)
    assert heuristic_score.confidence is not None

    finding = Finding(
        identity_id="EMP0430",
        finding_type=FindingType.UNUSED_PERMISSION_CANDIDATE,
        permission="*",
        confidence=heuristic_score.confidence,
        rationale="real heuristic score, adapted for this test",
    )
    mig_findings = [
        {"identity": "EMP0430", "finding_type": "IDENTITY_MAP_DRIFT", "detail": {}, "remediated": 0}
    ]

    correlated = correlate_with_mig_findings([finding], mig_findings)

    assert len(correlated) == 1
    assert correlated[0].combined_confidence is not None
    assert correlated[0].combined_confidence > finding.confidence
    assert correlated[0].combined_confidence <= 1.0


def test_to_shared_lake_record_shapes_a_finding_without_okta_username(real_aws_shadow_finding):
    record = to_shared_lake_record(real_aws_shadow_finding, run_timestamp="2026-09-17T00:00:00")

    assert record["identity"] == "EMP0146"
    assert record["finding_type"] == "shadowed_grant"
    assert record["run_timestamp"] == "2026-09-17T00:00:00"
    assert record["remediated"] == 0
    assert "okta_username" not in record
    assert record["detail"]["confidence"] is None
    assert record["finding_id"] == f"EMP0146:shadowed_grant:{real_aws_shadow_finding.permission}"
