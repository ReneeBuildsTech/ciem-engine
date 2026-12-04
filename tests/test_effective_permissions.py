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

# From the identity-fixtures roster at the 5cd28ea pin: five of the six legit
# AWS admins hold platform-admins plus one narrow direct policy. EMP0430 holds
# platform-admins plus IAMAdminScopedPolicy, which the adapter treats as
# admin-level by name, so EMP0430 has no narrow grant to shadow.
LEGIT_ADMINS_WITH_NARROW_POLICY = {"EMP0431", "EMP0433", "EMP0434", "EMP0435", "EMP0495"}
EXPECTED_NARROW_SOURCE = {
    "EMP0430": [],
    "EMP0431": ["ITSupportIAMReadOnly"],
    "EMP0433": ["ITSupportIAMReadOnly"],
    "EMP0434": ["ComplianceAuditReadOnly"],
    "EMP0435": ["ComplianceAuditReadOnly"],
    "EMP0495": ["ComplianceAuditReadOnly"],
}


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
    """identity-fixtures' 6-person 'legit admin' cohort: platform-admins
    members who are NOT planted shadow_permission cases. Not a distinct
    ground_truth case_type of their own -- derived structurally, matching
    how the dataset actually distinguishes them (see docs/SCHEMA.md)."""
    infra_admin_ids = {
        employee_id
        for employee_id, identity in real_identities.items()
        if "platform-admins" in identity.group_memberships
    }
    return infra_admin_ids - shadow_permission_ids


def test_union_of_direct_and_group_inherited_grants_with_provenance(real_identities):
    # EMP0146 is a planted shadow_permission case: one direct narrow
    # policy (EngineeringS3ReadWrite) plus platform-admins membership.
    identity = real_identities["EMP0146"]

    resolved = resolve_grants(identity, GROUP_POLICIES)
    assert {g.source_name for g in resolved} == {"EngineeringS3ReadWrite", "AdministratorAccess"}
    inherited = next(g for g in resolved if g.source_name == "AdministratorAccess")
    assert inherited.via_group == "platform-admins"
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


def test_all_18_shadow_permission_cases_and_the_5_narrow_policy_legit_admins_are_the_only_flagged_identities(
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
    # known platform-admins cohort), nobody outside the 18 planted
    # shadow_permission identities and the 5 legit admins who hold a narrow
    # direct policy (LEGIT_ADMINS_WITH_NARROW_POLICY) should ever produce a
    # finding.
    all_flagged_ids = {
        employee_id
        for employee_id, identity in real_identities.items()
        if detect_shadowed_grants(compute_effective_permissions(identity, GROUP_POLICIES))
    }
    assert all_flagged_ids == shadow_permission_ids | LEGIT_ADMINS_WITH_NARROW_POLICY


def test_legit_admin_cohort_findings_name_only_a_held_narrow_direct_grant(
    real_identities, legit_admin_cohort_ids
):
    # This cohort exists in identity-fixtures to probe the detector: they
    # hold platform-admins membership, so a detector that flags on group
    # membership alone would flag all six. At the 5cd28ea pin five of them
    # also hold one narrow direct policy, so each of those five is flagged
    # on that policy and on nothing else. EMP0430 holds no narrow grant and
    # is not flagged.
    assert len(legit_admin_cohort_ids) == 6
    assert legit_admin_cohort_ids == LEGIT_ADMINS_WITH_NARROW_POLICY | {"EMP0430"}

    for employee_id in legit_admin_cohort_ids:
        eps = compute_effective_permissions(real_identities[employee_id], GROUP_POLICIES)
        findings = detect_shadowed_grants(eps)
        assert [f.narrow_grant_source for f in findings] == EXPECTED_NARROW_SOURCE[employee_id], (
            f"{employee_id} (legit admin cohort) should be flagged only on a held narrow direct grant"
        )


def test_legit_admin_cohort_shadowed_finding_counts(real_identities):
    # Each of the five legit admins that hold a narrow direct policy
    # produces exactly one shadowed finding, against AdministratorAccess.
    # EMP0430 produces none.
    for employee_id in sorted(LEGIT_ADMINS_WITH_NARROW_POLICY):
        eps = compute_effective_permissions(real_identities[employee_id], GROUP_POLICIES)
        findings = detect_shadowed_grants(eps)
        assert len(findings) == 1, f"{employee_id} should produce exactly one shadowed finding"
        assert findings[0].identity_id == employee_id
        assert findings[0].broad_grant_source == "AdministratorAccess"

    eps = compute_effective_permissions(real_identities["EMP0430"], GROUP_POLICIES)
    assert detect_shadowed_grants(eps) == []
