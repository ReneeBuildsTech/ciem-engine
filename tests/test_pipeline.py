"""
Pipeline + observability tests. run_pipeline() is the first real,
callable end-to-end entry point (see pipeline.py's module docstring) --
these tests exercise it against real identity-fixtures data and confirm
it actually records to the real Prometheus metrics registered in
observability/metrics.py, not placeholder numbers.

Metric assertions use before/after deltas on the real global registry
(prometheus_client's Counters/Histograms are process-wide singletons),
not absolute values -- other tests in this same pytest process may also
exercise these metrics, and delta assertions are the correct way to test
a shared global registry regardless of run order.

CIEM_PUSHGATEWAY_URL is unset in this environment (confirmed during this
session's investigation), so push_metrics() inside run_pipeline() is a
real no-op here, not mocked -- these tests never attempt a live network
call, consistent with "no live-account proof" being out of scope this
session.
"""

import pytest

from ciem_engine.findings import FindingType
from ciem_engine.models import Cloud
from ciem_engine.observability import metrics
from ciem_engine.pipeline import run_pipeline


def _counter_value(counter, **labels) -> float:
    return counter.labels(**labels)._value.get()


def _histogram_observation_count(histogram) -> float:
    for metric in histogram.collect():
        for sample in metric.samples:
            if sample.name.endswith("_count"):
                return sample.value
    raise AssertionError("histogram has no _count sample")


def test_aws_pipeline_returns_a_real_shadowed_grant_finding_for_emp0146():
    results = run_pipeline(Cloud.AWS, ["EMP0146"])

    assert len(results) == 1
    finding = results[0]
    assert finding.identity_id == "EMP0146"
    assert finding.finding_type == FindingType.SHADOWED_GRANT
    assert finding.confidence == 1.0
    assert finding.verified_safe is True


def test_aws_pipeline_skips_unknown_identity_ids_without_raising():
    assert run_pipeline(Cloud.AWS, ["NOT_A_REAL_EMPLOYEE_ID"]) == []


def test_aws_pipeline_produces_nothing_for_an_identity_with_no_shadowed_grant():
    # EMP0001 holds no admin-level grant in the real dataset -- no
    # shadowed_grant condition exists for detect_shadowed_grants to find.
    assert run_pipeline(Cloud.AWS, ["EMP0001"]) == []


def test_gcp_pipeline_returns_a_real_shadowed_binding_finding_for_emp0011():
    results = run_pipeline(Cloud.GCP, ["EMP0011"])

    assert len(results) == 1
    finding = results[0]
    assert finding.identity_id == "EMP0011"
    assert finding.finding_type == FindingType.SHADOWED_BINDING
    assert finding.confidence == 1.0
    assert finding.verified_safe is True


def test_gcp_pipeline_produces_one_unused_service_account_key_finding_per_granted_permission():
    sa_id = "sa-cicd-deploy@eng-prod-5f2a1.iam.gserviceaccount.com"
    results = run_pipeline(Cloud.GCP, [sa_id])

    # roles/storage.objectAdmin grants exactly 10 real permissions (see
    # identity_fixtures.generation.gcp_roles.GCP_ROLE_CATALOG).
    assert len(results) == 10
    assert all(f.finding_type == FindingType.UNUSED_SERVICE_ACCOUNT_KEY for f in results)
    assert all(f.identity_id == sa_id for f in results)

    by_permission = {f.permission: f for f in results}
    # storage.objects.get is the one permission this SA's real activity
    # actually exercises (session 9's investigation) -- genuinely unsafe
    # to remove, unlike the other 9 granted-but-unused permissions.
    assert by_permission["storage.objects.get"].confidence == 0.0
    assert by_permission["storage.objects.get"].verified_safe is False
    assert by_permission["storage.objects.delete"].confidence == 1.0
    assert by_permission["storage.objects.delete"].verified_safe is True


def test_gcp_pipeline_skips_unused_service_account_key_findings_for_humans():
    # EMP0146 is a plain GCP-eligible human (roles/storage.objectViewer,
    # no shadowed binding) -- humans never get UNUSED_SERVICE_ACCOUNT_KEY
    # findings (unverifiable, see gcp_heuristic.py), and this identity
    # has no shadowed_binding either, so the pipeline should return
    # nothing for it at all.
    assert run_pipeline(Cloud.GCP, ["EMP0146"]) == []


def test_run_pipeline_rejects_an_unsupported_cloud():
    with pytest.raises(ValueError):
        run_pipeline("azure", ["whoever"])


def test_aws_pipeline_records_real_recommendation_and_simulation_metrics():
    before_recommendations = _counter_value(metrics.RECOMMENDATIONS_GENERATED, finding_type="shadowed_grant")
    before_simulations_safe = _counter_value(metrics.SIMULATION_OUTCOMES, outcome="safe")

    run_pipeline(Cloud.AWS, ["EMP0146"])

    after_recommendations = _counter_value(metrics.RECOMMENDATIONS_GENERATED, finding_type="shadowed_grant")
    after_simulations_safe = _counter_value(metrics.SIMULATION_OUTCOMES, outcome="safe")

    assert after_recommendations == before_recommendations + 1
    assert after_simulations_safe == before_simulations_safe + 1


def test_gcp_pipeline_records_metrics_by_the_right_distinct_finding_type_labels():
    before_binding = _counter_value(metrics.RECOMMENDATIONS_GENERATED, finding_type="shadowed_binding")
    before_key = _counter_value(metrics.RECOMMENDATIONS_GENERATED, finding_type="unused_service_account_key")

    run_pipeline(Cloud.GCP, ["EMP0011", "sa-cicd-deploy@eng-prod-5f2a1.iam.gserviceaccount.com"])

    after_binding = _counter_value(metrics.RECOMMENDATIONS_GENERATED, finding_type="shadowed_binding")
    after_key = _counter_value(metrics.RECOMMENDATIONS_GENERATED, finding_type="unused_service_account_key")

    # shadowed_grant (AWS's label) must never be incremented by a GCP
    # run -- the whole point of adding FindingType.SHADOWED_BINDING this
    # session was to stop the two clouds sharing one label.
    assert after_binding == before_binding + 1
    assert after_key == before_key + 10


def test_recommendation_confidence_histogram_observes_a_real_value():
    before_count = _histogram_observation_count(metrics.RECOMMENDATION_CONFIDENCE)

    run_pipeline(Cloud.AWS, ["EMP0146"])

    after_count = _histogram_observation_count(metrics.RECOMMENDATION_CONFIDENCE)
    assert after_count == before_count + 1
