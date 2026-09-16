"""
GCP heuristic scoring tests, against the real identity-fixtures GCP
dataset. See scoring/gcp_heuristic.py's module docstring for the full
investigation: humans stay unverifiable for narrow permissions (no
data-plane signal in gcp_activity), but service accounts are genuinely
verifiable at the real per-permission level -- a capability AWS's
fictional policy names never allowed. Role-baseline deviation uses
role_title for humans (same field AWS uses) but the SA's own bound GCP
role for service accounts, which have no role_title at all.

Ground truth (identity_fixtures.load_gcp_ground_truth) is used directly
here to build expected-value sets, the same legitimate evaluation-side
use as every other real-data test file in this repo.
"""

import pytest
from identity_fixtures import load_gcp_ground_truth

from ciem_engine.ingestion import GcpIngestedDataset, build_gcp_identities, ingest_gcp_from_fixtures
from ciem_engine.models import Cloud, Identity
from ciem_engine.scoring import score_gcp_heuristic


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


def _score(identity, permission, gcp_dataset):
    return score_gcp_heuristic(
        identity, permission, gcp_dataset.activity, gcp_dataset.roster, gcp_dataset.bindings, gcp_dataset.admin_tell_methods
    )


def test_all_15_shadowed_binding_identities_score_high_confidence_on_editor_grant(
    real_gcp_identities, gcp_dataset, shadowed_binding_ids
):
    # All 15 hold a folder-level roles/editor grant and show zero
    # gcp_activity -- should score as a strong candidate to remove.
    assert len(shadowed_binding_ids) == 15
    for identity_id in shadowed_binding_ids:
        score = _score(real_gcp_identities[identity_id], "*", gcp_dataset)
        assert score.verifiable is True
        assert score.confidence == 1.0
        assert score.signals["admin_tell_event_count"] == 0.0


def test_synthetic_wildcard_grant_with_real_admin_tell_activity_scores_low_confidence(gcp_dataset):
    # No real identity holds a wildcard grant AND shows admin-tell
    # activity in this dataset -- same dataset fact simulate.py's tests
    # already document. Covered synthetically here for the same reason.
    import pandas as pd

    identity = Identity(
        identity_id="SYNTH0003",
        display_name="Synthetic Wildcard-With-Activity Scoring Test",
        cloud=Cloud.GCP,
        direct_grants=[],
        group_memberships=[],
        principal_type="user",
    )
    synthetic_activity = pd.concat([
        gcp_dataset.activity,
        pd.DataFrame([
            {
                "event_id": "SYNTH0002",
                "principal_ref": "SYNTH0003",
                "principal_type": "user",
                "event_time": "2026-09-01T00:00:00Z",
                "method_name": "google.iam.admin.v1.SetIamPolicy",
                "resource_type": "iam_policy",
                "resource_id": "folders/445566110022",
            }
        ]),
    ], ignore_index=True)

    score = score_gcp_heuristic(
        identity, "*", synthetic_activity, gcp_dataset.roster, gcp_dataset.bindings, gcp_dataset.admin_tell_methods
    )
    assert score.verifiable is True
    assert score.confidence <= 0.5
    assert score.signals["admin_tell_event_count"] > 0


def test_human_narrow_grant_scoring_is_unverifiable_not_falsely_scored(real_gcp_identities, gcp_dataset):
    # EMP0146 (QA Engineer, GCP-eligible) holds roles/storage.objectViewer
    # -- gcp_activity has no data-plane signal for humans at all.
    score = _score(real_gcp_identities["EMP0146"], "storage.objects.get", gcp_dataset)
    assert score.verifiable is False
    assert score.confidence is None


def test_human_role_baseline_signal_present_with_sufficient_peers(real_gcp_identities, gcp_dataset):
    # EMP0146's role_title (QA Engineer) has 4 GCP-eligible peers.
    score = _score(real_gcp_identities["EMP0146"], "storage.objects.get", gcp_dataset)
    assert "role_baseline_activity_percentile" in score.signals
    assert 0.0 <= score.signals["role_baseline_activity_percentile"] <= 1.0


def test_human_role_baseline_signal_absent_without_peers(real_gcp_identities, gcp_dataset):
    # EMP0495 is identity-fixtures' sole Chief Information Security
    # Officer -- no peer group to compute a baseline against.
    score = _score(real_gcp_identities["EMP0495"], "*", gcp_dataset)
    assert "role_baseline_activity_percentile" not in score.signals


def test_service_account_exercised_permission_scores_low_confidence(real_gcp_identities, gcp_dataset):
    # sa-cicd-deploy genuinely exercises storage.objects.get -- real
    # per-permission verification AWS's fictional policy names never
    # allowed.
    sa_id = "sa-cicd-deploy@eng-prod-5f2a1.iam.gserviceaccount.com"
    score = _score(real_gcp_identities[sa_id], "storage.objects.get", gcp_dataset)
    assert score.verifiable is True
    assert score.confidence <= 0.5
    assert score.signals["permission_used_event_count"] > 0


def test_service_account_granted_but_unexercised_permission_scores_high_confidence(real_gcp_identities, gcp_dataset):
    # storage.objects.delete is part of sa-cicd-deploy's granted
    # roles/storage.objectAdmin but never actually used.
    sa_id = "sa-cicd-deploy@eng-prod-5f2a1.iam.gserviceaccount.com"
    score = _score(real_gcp_identities[sa_id], "storage.objects.delete", gcp_dataset)
    assert score.verifiable is True
    assert score.confidence == 1.0
    assert score.signals["permission_used_event_count"] == 0.0


def test_all_5_unused_key_service_accounts_score_high_confidence(real_gcp_identities, gcp_dataset):
    ground_truth = load_gcp_ground_truth()
    unused_key_sa_ids = set(
        ground_truth.loc[ground_truth["case_type"] == "unused_service_account_key", "principal_ref"]
    )
    assert len(unused_key_sa_ids) == 5

    for sa_id in unused_key_sa_ids:
        identity = real_gcp_identities[sa_id]
        granted_permission = identity.direct_grants[0].statements[0].actions[0]
        score = _score(identity, granted_permission, gcp_dataset)
        assert score.verifiable is True
        assert score.confidence == 1.0


def test_service_account_role_baseline_signal_present_and_spreads_out(real_gcp_identities, gcp_dataset):
    # roles/storage.objectAdmin's 3-member peer group mixes real usage
    # (sa-cicd-deploy, sa-infra-provisioner: ~90 events each) with a
    # dormant unused-key SA (sa-backup-archiver: 0 events) -- unlike the
    # human population, this signal is genuinely informative, not
    # clustered at one value.
    active_sa = "sa-cicd-deploy@eng-prod-5f2a1.iam.gserviceaccount.com"
    dormant_sa = "sa-backup-archiver@shared-logging-2d9f8.iam.gserviceaccount.com"

    active_score = _score(real_gcp_identities[active_sa], "storage.objects.get", gcp_dataset)
    dormant_score = _score(real_gcp_identities[dormant_sa], "storage.objects.get", gcp_dataset)

    assert "role_baseline_activity_percentile" in active_score.signals
    assert "role_baseline_activity_percentile" in dormant_score.signals
    assert dormant_score.signals["role_baseline_activity_percentile"] < active_score.signals["role_baseline_activity_percentile"]
