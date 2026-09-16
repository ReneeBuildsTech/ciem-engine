"""
GCP safe-simulation tests, against the real identity-fixtures GCP
dataset. See gcp_simulate.py's module docstring for the full
investigation of why GCP's narrow-grant verifiability differs from
AWS's: humans remain unverifiable (gcp_activity carries no data-plane
usage for them, by design), but service accounts are genuinely
verifiable at the real per-permission level -- a capability AWS's
fictional policy names never allowed.

Ground truth (identity_fixtures.load_gcp_ground_truth) is used directly
here to build expected-value sets, the same legitimate evaluation-side
use as every other real-data test file in this repo.
"""

import pytest
from identity_fixtures import load_gcp_ground_truth

from ciem_engine.effective_permissions import compute_gcp_effective_permissions
from ciem_engine.findings import Finding, FindingType
from ciem_engine.ingestion import GcpIngestedDataset, build_gcp_identities, ingest_gcp_from_fixtures
from ciem_engine.models import Cloud, Identity
from ciem_engine.simulation import simulate_gcp_tightened_binding


@pytest.fixture(scope="module")
def gcp_dataset() -> GcpIngestedDataset:
    return ingest_gcp_from_fixtures()


@pytest.fixture(scope="module")
def real_gcp_identities(gcp_dataset) -> dict[str, Identity]:
    return build_gcp_identities(
        gcp_dataset.bindings, gcp_dataset.service_accounts, gcp_dataset.roster, gcp_dataset.role_catalog
    )


@pytest.fixture(scope="module")
def shadowed_binding_ids() -> set[str]:
    ground_truth = load_gcp_ground_truth()
    return set(ground_truth.loc[ground_truth["case_type"] == "gcp_shadowed_binding", "principal_ref"])


def _eps(identity, gcp_dataset):
    return compute_gcp_effective_permissions(identity, gcp_dataset.all_project_ids, gcp_dataset.hierarchy_parents)


def _finding(identity_id: str, permission: str) -> Finding:
    return Finding(
        identity_id=identity_id,
        finding_type=FindingType.SHADOWED_GRANT,
        permission=permission,
        confidence=None,
        rationale="test candidate",
    )


def test_all_15_shadowed_binding_identities_simulate_their_editor_grant_safe_to_remove(
    real_gcp_identities, gcp_dataset, shadowed_binding_ids
):
    # All 15 planted gcp_shadowed_binding humans hold a folder-level
    # roles/editor (wildcard "*") binding and show zero gcp_activity of
    # any kind -- confirmed empirically (see gcp_simulate.py's docstring)
    # -- so removing the broad grant should simulate as verified safe,
    # the same acceptance shape as the AWS side's shadow_permission cases.
    assert len(shadowed_binding_ids) == 15
    for identity_id in shadowed_binding_ids:
        identity = real_gcp_identities[identity_id]
        eps = _eps(identity, gcp_dataset)
        result = simulate_gcp_tightened_binding(
            _finding(identity_id, "*"), eps, identity, gcp_dataset.activity, gcp_dataset.admin_tell_methods
        )
        assert result.verifiable is True
        assert result.checked_against_effective_set is True
        assert result.would_break_observed_usage is False


def test_synthetic_wildcard_grant_with_real_admin_tell_activity_simulates_unsafe(gcp_dataset):
    # No real identity in this dataset holds a wildcard grant (roles/
    # editor/owner) AND shows real admin-tell activity -- the dataset's
    # only wildcard holders are the 15 shadow_binding cases, which are
    # built to never emit admin-tell events (confirmed empirically: zero
    # overlap between wildcard-grant holders and gcp_activity principals
    # at all). Unlike the AWS side, where infra-administrators/
    # AdministratorAccess was shared by both the shadow and legit-admin
    # cohorts, GCP's legit-broad-access cohort holds a *different*,
    # non-wildcard role (roles/iam.securityAdmin) -- so there is no real
    # planted "wildcard grant actually used" case to test against. This
    # is a real dataset-design fact, not a gap in this module; this test
    # exercises the would_break=True branch synthetically, the same
    # "engine-correctness property, not a planted scenario" rationale
    # tests/test_effective_permissions.py already uses for AWS's
    # Deny-overrides-Allow case.
    from ciem_engine.models import Effect, Grant, PolicyStatement
    import pandas as pd

    identity = Identity(
        identity_id="SYNTH0002",
        display_name="Synthetic Wildcard-With-Activity Test",
        cloud=Cloud.GCP,
        direct_grants=[
            Grant(
                source_name="roles/editor",
                statements=(PolicyStatement(Effect.ALLOW, ("*",), ("*",)),),
                hierarchy_level="folder",
                hierarchy_id="folders/445566110022",
            ),
        ],
        group_memberships=[],
        principal_type="user",
    )
    eps = _eps(identity, gcp_dataset)
    synthetic_activity = pd.DataFrame([
        {
            "event_id": "SYNTH0001",
            "principal_ref": "SYNTH0002",
            "principal_type": "user",
            "event_time": "2026-05-01T00:00:00Z",
            "method_name": "google.iam.admin.v1.SetIamPolicy",
            "resource_type": "iam_policy",
            "resource_id": "folders/445566110022",
        }
    ])

    result = simulate_gcp_tightened_binding(
        _finding("SYNTH0002", "*"), eps, identity, synthetic_activity, gcp_dataset.admin_tell_methods
    )
    assert result.verifiable is True
    assert result.would_break_observed_usage is True


def test_human_narrow_grant_is_unverifiable_not_falsely_safe(real_gcp_identities, gcp_dataset):
    # EMP0011 (a shadow_binding case) also holds its own narrow
    # project-level roles/storage.objectViewer binding
    # (storage.objects.get on eng-prod-5f2a1). gcp_activity structurally
    # never records data-plane usage for humans, so this must not come
    # back as a false "safe to remove" -- the same honesty rule as the
    # AWS side's narrow-grant gap, different root cause (see
    # gcp_simulate.py's docstring).
    identity = real_gcp_identities["EMP0011"]
    eps = _eps(identity, gcp_dataset)

    result = simulate_gcp_tightened_binding(
        _finding("EMP0011", "storage.objects.get"), eps, identity, gcp_dataset.activity, gcp_dataset.admin_tell_methods
    )
    assert result.verifiable is False
    assert result.would_break_observed_usage is None
    assert result.checked_against_effective_set is True


def test_service_account_exercised_permission_simulates_unsafe(real_gcp_identities, gcp_dataset):
    # sa-cicd-deploy holds roles/storage.objectAdmin and real gcp_activity
    # shows it genuinely exercising storage.objects.get -- the exact kind
    # of real per-permission verification identity-fixtures' fictional
    # AWS policy names could never support.
    sa_id = "sa-cicd-deploy@eng-prod-5f2a1.iam.gserviceaccount.com"
    identity = real_gcp_identities[sa_id]
    eps = _eps(identity, gcp_dataset)

    result = simulate_gcp_tightened_binding(
        _finding(sa_id, "storage.objects.get"), eps, identity, gcp_dataset.activity, gcp_dataset.admin_tell_methods
    )
    assert result.verifiable is True
    assert result.would_break_observed_usage is True


def test_service_account_granted_but_unexercised_permission_simulates_safe(real_gcp_identities, gcp_dataset):
    # sa-cicd-deploy's roles/storage.objectAdmin grants storage.objects.
    # delete too, but real activity only ever shows storage.objects.get
    # -- genuine unused-permission detection at the real-permission
    # level, not just "the whole role is unused".
    sa_id = "sa-cicd-deploy@eng-prod-5f2a1.iam.gserviceaccount.com"
    identity = real_gcp_identities[sa_id]
    eps = _eps(identity, gcp_dataset)

    result = simulate_gcp_tightened_binding(
        _finding(sa_id, "storage.objects.delete"), eps, identity, gcp_dataset.activity, gcp_dataset.admin_tell_methods
    )
    assert result.verifiable is True
    assert result.would_break_observed_usage is False


def test_all_5_unused_key_service_accounts_simulate_safe_with_zero_activity(real_gcp_identities, gcp_dataset):
    ground_truth = load_gcp_ground_truth()
    unused_key_sa_ids = set(
        ground_truth.loc[ground_truth["case_type"] == "unused_service_account_key", "principal_ref"]
    )
    assert len(unused_key_sa_ids) == 5

    for sa_id in unused_key_sa_ids:
        identity = real_gcp_identities[sa_id]
        eps = _eps(identity, gcp_dataset)
        granted_permission = next(p.action for p in eps.permissions)
        result = simulate_gcp_tightened_binding(
            _finding(sa_id, granted_permission), eps, identity, gcp_dataset.activity, gcp_dataset.admin_tell_methods
        )
        assert result.verifiable is True
        assert result.would_break_observed_usage is False


def test_simulating_a_permission_outside_the_effective_set_raises(real_gcp_identities, gcp_dataset):
    identity = real_gcp_identities["EMP0011"]
    eps = _eps(identity, gcp_dataset)

    with pytest.raises(ValueError):
        simulate_gcp_tightened_binding(
            _finding("EMP0011", "not.a.real.permission"), eps, identity, gcp_dataset.activity, gcp_dataset.admin_tell_methods
        )


def test_mismatched_identity_raises(real_gcp_identities, gcp_dataset):
    identity = real_gcp_identities["EMP0011"]
    eps = _eps(identity, gcp_dataset)
    other_identity = real_gcp_identities["EMP0108"]

    with pytest.raises(ValueError):
        simulate_gcp_tightened_binding(
            _finding("EMP0011", "*"), eps, other_identity, gcp_dataset.activity, gcp_dataset.admin_tell_methods
        )
