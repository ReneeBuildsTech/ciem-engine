"""
GCP hierarchy-aware effective-permissions and shadowed-binding tests, run
against the real identity-fixtures GCP dataset (219 bindings, 15 planted
gcp_shadowed_binding cases, a 5-person legit-broad-access cohort). Mirrors
tests/test_effective_permissions.py's structure and acceptance-target
pattern for the AWS side.

Ground truth (identity_fixtures.load_gcp_ground_truth) is used directly
here to build expected-value sets -- the same legitimate evaluation-side
use as the AWS test file, per load_gcp_ground_truth's own docstring.
"""

import pytest
from identity_fixtures import load_gcp_ground_truth

from ciem_engine.effective_permissions import compute_gcp_effective_permissions
from ciem_engine.findings import detect_shadowed_bindings
from ciem_engine.ingestion import GcpIngestedDataset, build_gcp_identities, ingest_gcp_from_fixtures
from ciem_engine.models import Identity


@pytest.fixture(scope="module")
def gcp_dataset() -> GcpIngestedDataset:
    return ingest_gcp_from_fixtures()


@pytest.fixture(scope="module")
def real_gcp_identities(gcp_dataset) -> dict[str, Identity]:
    return build_gcp_identities(
        gcp_dataset.bindings, gcp_dataset.service_accounts, gcp_dataset.roster, gcp_dataset.role_catalog
    )


@pytest.fixture(scope="module")
def ground_truth():
    return load_gcp_ground_truth()


@pytest.fixture(scope="module")
def shadowed_binding_ids(ground_truth) -> set[str]:
    return set(ground_truth.loc[ground_truth["case_type"] == "gcp_shadowed_binding", "principal_ref"])


@pytest.fixture(scope="module")
def legit_broad_access_ids(real_gcp_identities, shadowed_binding_ids) -> set[str]:
    """identity-fixtures' 5-person 'legit broad access' cohort: holders of
    an organization-level binding who are NOT planted gcp_shadowed_binding
    cases. Not its own ground_truth case_type (stays "clean") -- derived
    structurally, matching how the dataset actually distinguishes them
    (see docs/SCHEMA.md's GCP case type reference)."""
    org_level_holder_ids = {
        identity_id
        for identity_id, identity in real_gcp_identities.items()
        if any(g.hierarchy_level == "organization" for g in identity.direct_grants)
    }
    return org_level_holder_ids - shadowed_binding_ids


def _eps(identity, gcp_dataset):
    return compute_gcp_effective_permissions(identity, gcp_dataset.all_project_ids, gcp_dataset.hierarchy_parents)


def test_folder_level_grant_expands_to_every_project_beneath_it(real_gcp_identities, gcp_dataset):
    # EMP0011 is a planted gcp_shadowed_binding case: a project-level
    # roles/storage.objectViewer binding on eng-prod-5f2a1, plus a
    # folder-level roles/editor binding on folders/445566110022 (which
    # contains both eng-prod-5f2a1 AND eng-staging-9c3d2).
    identity = real_gcp_identities["EMP0011"]
    eps = _eps(identity, gcp_dataset)

    projects_with_wildcard = {p.resource for p in eps.permissions if p.action == "*"}
    assert "eng-prod-5f2a1" in projects_with_wildcard
    assert "eng-staging-9c3d2" in projects_with_wildcard
    # The folder-level grant never named eng-staging-9c3d2 directly --
    # this is the downward-expansion behavior the AWS side has no
    # equivalent of, and the reason gcp_compute.py exists as its own
    # module rather than reusing compute.py's flat union.
    assert "folders/445566110022" not in {p.resource for p in eps.permissions}

    narrow_permission = next(
        p for p in eps.permissions if p.resource == "eng-prod-5f2a1" and p.action == "storage.objects.get"
    )
    assert narrow_permission.granted_by == ("roles/storage.objectViewer",)


def test_org_level_grant_expands_to_every_known_project(real_gcp_identities, gcp_dataset, legit_broad_access_ids):
    org_holder_id = next(iter(legit_broad_access_ids))
    identity = real_gcp_identities[org_holder_id]
    eps = _eps(identity, gcp_dataset)

    covering_projects = {
        p.resource for p in eps.permissions if p.action == "resourcemanager.projects.getIamPolicy"
    }
    assert covering_projects == gcp_dataset.all_project_ids


def test_all_15_shadowed_binding_cases_are_detected_and_only_those(
    real_gcp_identities, gcp_dataset, shadowed_binding_ids
):
    # Acceptance target mirroring test_effective_permissions.py's 18/18
    # AWS check: all 15 planted gcp_shadowed_binding identities must
    # resolve to a shadowed-binding finding, and nobody else (across every
    # real GCP identity, human or service account) should.
    assert len(shadowed_binding_ids) == 15

    findings_by_identity = {
        identity_id: detect_shadowed_bindings(_eps(identity, gcp_dataset), gcp_dataset.hierarchy_parents)
        for identity_id, identity in real_gcp_identities.items()
    }

    flagged_ids = {identity_id for identity_id, findings in findings_by_identity.items() if findings}
    assert flagged_ids == shadowed_binding_ids

    for identity_id in shadowed_binding_ids:
        findings = findings_by_identity[identity_id]
        assert findings, f"{identity_id} expected at least one shadowed-binding finding"
        for finding in findings:
            assert finding.identity_id == identity_id
            assert finding.broad_grant_source == "roles/editor"
            assert finding.narrow_grant_source != "roles/editor"


def test_legit_broad_access_cohort_produces_no_shadowed_binding_findings(
    real_gcp_identities, gcp_dataset, legit_broad_access_ids
):
    # This cohort holds both a narrow project-level binding AND an
    # org-level roles/iam.securityAdmin binding (real GCP permissions,
    # not a wildcard-admin role) -- a detector that flagged on hierarchy
    # containment alone, without checking whether the broad grant's real
    # permissions actually cover the narrow grant's, would wrongly flag
    # them too.
    assert len(legit_broad_access_ids) == 5

    for identity_id in legit_broad_access_ids:
        eps = _eps(real_gcp_identities[identity_id], gcp_dataset)
        findings = detect_shadowed_bindings(eps, gcp_dataset.hierarchy_parents)
        assert findings == [], f"{identity_id} (legit broad access cohort) should not be flagged"


def test_broad_grant_on_an_unrelated_branch_does_not_shadow(gcp_dataset):
    # Hierarchy-containment regression: identity-fixtures never plants
    # this exact scenario (its broad grants always sit on the correct
    # ancestor of the narrow grant they shadow), so this is a synthetic
    # check that the containment logic isn't accidentally a no-op --
    # a folder-level admin grant on Finance Ops must not shadow a narrow
    # grant under the unrelated Engineering folder.
    from ciem_engine.models import Cloud, Effect, Grant, PolicyStatement

    identity = Identity(
        identity_id="SYNTH0001",
        display_name="Synthetic Cross-Branch Test",
        cloud=Cloud.GCP,
        direct_grants=[
            Grant(
                source_name="roles/storage.objectViewer",
                statements=(PolicyStatement(Effect.ALLOW, ("storage.objects.get",), ("*",)),),
                hierarchy_level="project",
                hierarchy_id="eng-prod-5f2a1",
            ),
            Grant(
                source_name="roles/editor",
                statements=(PolicyStatement(Effect.ALLOW, ("*",), ("*",)),),
                hierarchy_level="folder",
                hierarchy_id="folders/445566110033",  # Finance Ops -- not an ancestor of eng-prod-5f2a1
            ),
        ],
        group_memberships=[],
    )
    eps = _eps(identity, gcp_dataset)
    assert detect_shadowed_bindings(eps, gcp_dataset.hierarchy_parents) == []
