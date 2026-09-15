"""
Effective-permissions prerequisite layer tests, run against the real
identity-fixtures dataset via the aws_grants adapter (ciem_engine.ingestion).

Test 2 (explicit Deny overriding Allow) stays on inline fixtures rather
than real data on purpose: identity-fixtures never plants an explicit
Deny statement anywhere -- its policies are name-only and Allow-shaped
throughout (see ingestion/aws_grants.py's docstring for the full
adapter-design rationale). Deny-overrides-Allow is a pure engine-
correctness property, not a planted identity-fixtures scenario, so
there is no real-data equivalent to swap in for it.

Ground truth (identity_fixtures.load_ground_truth) is used directly in
this file to build expected-value sets -- a legitimate evaluation-side
use per its own docstring ("test harnesses scoring recommendation
accuracy"), distinct from ciem_engine.ingestion, which deliberately never
re-exports it into the detection path itself.
"""

import pytest
from identity_fixtures import load_ground_truth

from ciem_engine.effective_permissions import compute_effective_permissions, resolve_grants
from ciem_engine.findings import detect_shadowed_grants
from ciem_engine.ingestion import GROUP_POLICIES, build_identities, ingest_from_fixtures
from ciem_engine.models import Cloud, Effect, Grant, Identity, PolicyStatement


@pytest.fixture(scope="module")
def real_identities() -> dict[str, Identity]:
    dataset = ingest_from_fixtures()
    return build_identities(dataset.identities)


@pytest.fixture(scope="module")
def ground_truth():
    return load_ground_truth()


@pytest.fixture(scope="module")
def shadow_permission_ids(ground_truth) -> set[str]:
    return set(ground_truth.loc[ground_truth["case_type"] == "shadow_permission", "employee_id"])


@pytest.fixture(scope="module")
def legit_admin_cohort_ids(real_identities, shadow_permission_ids) -> set[str]:
    """identity-fixtures' 6-person 'legit admin' cohort: infra-administrators
    members who are NOT planted shadow_permission cases. Not a distinct
    ground_truth case_type of their own -- derived structurally, matching
    how the dataset actually distinguishes them (see docs/SCHEMA.md)."""
    infra_admin_ids = {
        employee_id
        for employee_id, identity in real_identities.items()
        if "infra-administrators" in identity.group_memberships
    }
    return infra_admin_ids - shadow_permission_ids


def test_union_of_direct_and_group_inherited_grants_with_provenance(real_identities):
    # EMP0146 is a planted shadow_permission case: one direct narrow
    # policy (EngineeringS3ReadWrite) plus infra-administrators membership.
    identity = real_identities["EMP0146"]

    resolved = resolve_grants(identity, GROUP_POLICIES)
    assert {g.source_name for g in resolved} == {"EngineeringS3ReadWrite", "AdministratorAccess"}
    inherited = next(g for g in resolved if g.source_name == "AdministratorAccess")
    assert inherited.via_group == "infra-administrators"
    direct = next(g for g in resolved if g.source_name == "EngineeringS3ReadWrite")
    assert direct.via_group is None

    eps = compute_effective_permissions(identity, GROUP_POLICIES)
    granted_by = {p.action: p.granted_by for p in eps.permissions}
    assert granted_by["EngineeringS3ReadWrite"] == ("EngineeringS3ReadWrite",)
    assert granted_by["*"] == ("AdministratorAccess",)


def test_explicit_deny_overrides_allow_for_same_action_and_resource():
    allow_grant = Grant(
        source_name="BroadS3Access",
        statements=(
            PolicyStatement(
                effect=Effect.ALLOW,
                actions=("s3:DeleteObject",),
                resources=("arn:aws:s3:::sensitive-bucket/*",),
            ),
        ),
    )
    deny_grant = Grant(
        source_name="DenyDeleteOnSensitiveBucket",
        statements=(
            PolicyStatement(
                effect=Effect.DENY,
                actions=("s3:DeleteObject",),
                resources=("arn:aws:s3:::sensitive-bucket/*",),
            ),
        ),
    )
    identity = Identity(
        identity_id="EMP0101",
        display_name="Test User",
        cloud=Cloud.AWS,
        direct_grants=[allow_grant, deny_grant],
        group_memberships=[],
    )

    eps = compute_effective_permissions(identity, group_policies={})
    denied_pair = [
        p for p in eps.permissions
        if p.action == "s3:DeleteObject" and p.resource == "arn:aws:s3:::sensitive-bucket/*"
    ]
    assert denied_pair == []


def test_all_18_shadow_permission_cases_are_detected_and_only_those(
    real_identities, shadow_permission_ids
):
    # Acceptance target from docs/ARCHITECTURE.md non-negotiable #1: all
    # 18 identity-fixtures shadow_permission identities must resolve to a
    # shadowed-grant finding against their AdministratorAccess-equivalent
    # group membership.
    assert len(shadow_permission_ids) == 18

    findings_by_identity = {
        employee_id: detect_shadowed_grants(
            compute_effective_permissions(real_identities[employee_id], GROUP_POLICIES)
        )
        for employee_id in shadow_permission_ids
    }

    for employee_id, findings in findings_by_identity.items():
        # One finding per narrow direct grant -- some shadow_permission
        # identities hold more than one narrow policy (e.g. EMP0074 holds
        # both EngineeringS3ReadWrite and EngineeringCloudWatchLogs), and
        # each is independently shadowed.
        assert findings, f"{employee_id} expected at least one shadowed-grant finding"
        expected_narrow_sources = {
            grant.source_name for grant in real_identities[employee_id].direct_grants
        }
        assert {f.narrow_grant_source for f in findings} == expected_narrow_sources
        for finding in findings:
            assert finding.identity_id == employee_id
            assert finding.broad_grant_source == "AdministratorAccess"
            assert finding.narrow_grant_source != "AdministratorAccess"

    # "and only those" -- across the entire real roster (not just the
    # known infra-administrators cohort), nobody outside the 18 planted
    # shadow_permission identities should ever produce a finding.
    all_flagged_ids = {
        employee_id
        for employee_id, identity in real_identities.items()
        if detect_shadowed_grants(compute_effective_permissions(identity, GROUP_POLICIES))
    }
    assert all_flagged_ids == shadow_permission_ids


def test_legit_admin_cohort_produces_no_shadowed_grant_findings(
    real_identities, legit_admin_cohort_ids
):
    # This cohort exists in identity-fixtures specifically to catch an
    # overly aggressive detector: they also hold infra-administrators
    # membership, so a detector that flags on group membership alone
    # (rather than on a genuinely narrow, non-admin direct grant) would
    # wrongly flag them too.
    assert len(legit_admin_cohort_ids) == 6

    for employee_id in legit_admin_cohort_ids:
        eps = compute_effective_permissions(real_identities[employee_id], GROUP_POLICIES)
        findings = detect_shadowed_grants(eps)
        assert findings == [], f"{employee_id} (legit admin cohort) should not be flagged"
