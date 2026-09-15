"""
Safe-simulation tests, run against the real identity-fixtures dataset.

Scope decision (see simulate.py's module docstring for the full
reasoning): real activity data can only ever verify removal of a
wildcard admin-level grant (action="*"), never a narrow named-policy
grant -- identity-fixtures has no policy-to-real-action catalog to check
the latter against. So this file tests:
1. The wildcard/admin-grant path against real activity, using the
   "admin-tell action" signal identity-fixtures' own docs/SCHEMA.md
   documents as the dataset's actual distinguishing mechanism.
2. That a narrow-grant candidate is honestly reported as unverifiable,
   never a false "safe to remove".

Ground truth (identity_fixtures.load_ground_truth) is used directly here
to build expected-value sets -- a legitimate evaluation-side use, same as
tests/test_effective_permissions.py.
"""

import pytest
from identity_fixtures import load_ground_truth

from ciem_engine.effective_permissions import compute_effective_permissions
from ciem_engine.findings import Finding, FindingType
from ciem_engine.ingestion import GROUP_POLICIES, build_identities, ingest_from_fixtures
from ciem_engine.simulation import simulate_tightened_policy

# identity-fixtures' 6-person legit-admin cohort, split by whether their
# real activity in this 180-day window happens to include an admin-tell
# action. Confirmed empirically -- see BUILD_LOG.md.
LEGIT_ADMIN_WITH_ADMIN_TELL_ACTIVITY = {"EMP0430", "EMP0431", "EMP0433", "EMP0434"}
LEGIT_ADMIN_WITHOUT_ADMIN_TELL_ACTIVITY = {"EMP0435", "EMP0495"}


@pytest.fixture(scope="module")
def dataset():
    return ingest_from_fixtures()


@pytest.fixture(scope="module")
def real_identities(dataset):
    return build_identities(dataset.identities)


@pytest.fixture(scope="module")
def shadow_permission_ids():
    ground_truth = load_ground_truth()
    return set(ground_truth.loc[ground_truth["case_type"] == "shadow_permission", "employee_id"])


def _admin_grant_removal_candidate(identity_id: str) -> Finding:
    return Finding(
        identity_id=identity_id,
        finding_type=FindingType.SHADOWED_GRANT,
        permission="*",
        confidence=None,
        rationale="candidate: tighten/remove the AdministratorAccess-equivalent group grant",
    )


def test_shadow_permission_identities_simulate_safe_to_tighten(
    real_identities, dataset, shadow_permission_ids
):
    # All 18 planted shadow_permission identities never emit an
    # admin-tell action (docs/SCHEMA.md) -- removing their broad grant
    # should simulate as verified safe against real activity.
    for employee_id in shadow_permission_ids:
        eps = compute_effective_permissions(real_identities[employee_id], GROUP_POLICIES)
        result = simulate_tightened_policy(
            _admin_grant_removal_candidate(employee_id), eps, dataset.activity
        )
        assert result.verifiable is True
        assert result.checked_against_effective_set is True
        assert result.would_break_observed_usage is False


def test_legit_admins_with_real_admin_tell_activity_simulate_unsafe(real_identities, dataset):
    for employee_id in LEGIT_ADMIN_WITH_ADMIN_TELL_ACTIVITY:
        eps = compute_effective_permissions(real_identities[employee_id], GROUP_POLICIES)
        result = simulate_tightened_policy(
            _admin_grant_removal_candidate(employee_id), eps, dataset.activity
        )
        assert result.verifiable is True
        assert result.would_break_observed_usage is True


def test_legit_admins_without_observed_admin_tell_activity_are_a_known_heuristic_gap(
    real_identities, dataset
):
    # EMP0435 and EMP0495 are legit-admin-cohort identities (ground_truth
    # case_type == clean) that happen to show zero admin-tell activity in
    # this 180-day window -- EMP0495 has only 1 activity row total. The
    # admin-tell signal is a real proxy, not a perfect one: a short
    # observation window can miss genuine-but-rare admin use. This test
    # documents that known limitation rather than asserting something the
    # real data doesn't show.
    for employee_id in LEGIT_ADMIN_WITHOUT_ADMIN_TELL_ACTIVITY:
        eps = compute_effective_permissions(real_identities[employee_id], GROUP_POLICIES)
        result = simulate_tightened_policy(
            _admin_grant_removal_candidate(employee_id), eps, dataset.activity
        )
        assert result.verifiable is True
        assert result.would_break_observed_usage is False


def test_narrow_grant_removal_is_reported_unverifiable_not_falsely_safe(real_identities, dataset):
    # EMP0146 is a shadow_permission identity with one narrow direct
    # policy, EngineeringS3ReadWrite. There is no real IAM action data
    # behind that policy name in identity-fixtures, so this must not
    # come back as a false "safe to remove".
    identity = real_identities["EMP0146"]
    eps = compute_effective_permissions(identity, GROUP_POLICIES)
    finding = Finding(
        identity_id="EMP0146",
        finding_type=FindingType.UNUSED_PERMISSION_CANDIDATE,
        permission="EngineeringS3ReadWrite",
        confidence=0.5,
        rationale="candidate: remove the narrow direct policy",
    )

    result = simulate_tightened_policy(finding, eps, dataset.activity)

    assert result.verifiable is False
    assert result.would_break_observed_usage is None
    assert result.checked_against_effective_set is True


def test_simulating_a_permission_outside_the_effective_set_raises(real_identities, dataset):
    identity = real_identities["EMP0146"]
    eps = compute_effective_permissions(identity, GROUP_POLICIES)
    finding = Finding(
        identity_id="EMP0146",
        finding_type=FindingType.UNUSED_PERMISSION_CANDIDATE,
        permission="NotARealGrant",
        confidence=0.5,
        rationale="bogus candidate",
    )

    with pytest.raises(ValueError):
        simulate_tightened_policy(finding, eps, dataset.activity)
