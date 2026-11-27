"""
harness.py -- runs the evaluation. The order is the point:

1. run_pipeline() for both clouds, with the audit log pointed at a temp
   file and no Pushgateway.
2. Facts from input data only (who is in each dataset, who holds an
   admin-level grant) and the module-level observation.
3. The temp log is deleted and the environment restored.
4. Only then are labels loaded (ground_truth.py) and scored (score.py).

No detection, simulation or scoring logic lives here. Positive
recommendations are read from the run's own audit records, which carry the
simulation outcome that a returned Finding does not.

## Isolation

The audit log has no off switch, so the run writes to a temp file that is
removed afterwards, also on failure. With CIEM_AUDIT_LOG_PATH set, the
default state directory is never resolved or created. The environment is
process-wide, so do not call this concurrently with other pipeline runs in
one process.

## Module-level observation

Direct calls to the AWS simulation and heuristic for the "*" candidate on
admin-level holders, to show what they would say about identities the
pipeline never asks them about. It is not pipeline output: nothing is
recommended, no audit record is written, no metric is recorded and it
enters no rate.
"""

import json
import os
import tempfile
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from ciem_engine.effective_permissions import compute_effective_permissions, compute_gcp_effective_permissions
from ciem_engine.findings import Finding, FindingType
from ciem_engine.ingestion import (
    GROUP_POLICIES,
    build_gcp_identities,
    build_identities,
    ingest_from_fixtures,
    ingest_gcp_from_fixtures,
)
from ciem_engine.models import Cloud
from ciem_engine.observability.audit import AUDIT_LOG_PATH_ENV, _simulation_outcome
from ciem_engine.pipeline import run_pipeline
from ciem_engine.scoring import score_heuristic
from ciem_engine.simulation import simulate_tightened_policy

from . import ground_truth
from .score import (
    CASE_TYPES,
    OUT_OF_SCOPE,
    EvalIntegrityError,
    check_labels,
    derive_cohort,
    score_case_type,
    score_cohort,
    sensitivity_any_record_safe,
    service_account_permission_records,
)

__all__ = ["MODULE_LEVEL_LABEL", "REPORT_SCHEMA_VERSION", "run_evaluation"]

REPORT_SCHEMA_VERSION = 1
MODULE_LEVEL_LABEL = "module-level observation, not pipeline output"

_CLOUDS = (Cloud.AWS, Cloud.GCP)
_PUSHGATEWAY_ENV = "CIEM_PUSHGATEWAY_URL"


@dataclass(frozen=True)
class _Cohort:
    name: str
    cloud: str
    planted_case_type: str
    expected_size: int


_AWS_LEGIT_ADMIN = _Cohort("legit-admin", "aws", "shadow_permission", 6)
_GCP_LEGIT_BROAD = _Cohort("legit-broad-access", "gcp", "gcp_shadowed_binding", 5)


@dataclass(frozen=True)
class _CloudFacts:
    """Read from input data only. Built before any label is loaded."""

    principal_types: Mapping[str, str]
    """identity_id -> "user" or "service_account", for every identity in
    the dataset."""
    admin_holders: frozenset[str]
    admin_holders_without_narrow_grant: frozenset[str]
    cohort_candidates: frozenset[str]
    """AWS: platform-admins members. GCP: organization-level binding
    holders."""
    wildcard_holders: frozenset[str]

    @property
    def in_dataset(self) -> frozenset[str]:
        return frozenset(self.principal_types)


@contextmanager
def _isolated_audit_log() -> Iterator[Path]:
    saved = {name: os.environ.get(name) for name in (AUDIT_LOG_PATH_ENV, _PUSHGATEWAY_ENV)}
    with tempfile.TemporaryDirectory(prefix="ciem-eval-") as directory:
        path = Path(directory) / "audit.jsonl"
        try:
            os.environ[AUDIT_LOG_PATH_ENV] = str(path)
            os.environ.pop(_PUSHGATEWAY_ENV, None)
            yield path
        finally:
            for name, value in saved.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value


def _facts(identities, effective_permissions, is_cohort_candidate) -> _CloudFacts:
    admin = {i for i, eps in effective_permissions.items() if eps.admin_level_grants()}
    return _CloudFacts(
        principal_types={i: identity.principal_type or "user" for i, identity in identities.items()},
        admin_holders=frozenset(admin),
        admin_holders_without_narrow_grant=frozenset(
            i for i in admin if not effective_permissions[i].non_admin_grants()
        ),
        cohort_candidates=frozenset(i for i, identity in identities.items() if is_cohort_candidate(identity)),
        wildcard_holders=frozenset(
            i for i, eps in effective_permissions.items() if any(p.action == "*" for p in eps.permissions)
        ),
    )


def _input_facts() -> dict[str, _CloudFacts]:
    aws = build_identities(ingest_from_fixtures().identities)
    aws_eps = {i: compute_effective_permissions(identity, GROUP_POLICIES) for i, identity in aws.items()}

    data = ingest_gcp_from_fixtures()
    gcp = build_gcp_identities(data.bindings, data.service_accounts, data.roster, data.role_catalog)
    gcp_eps = {
        i: compute_gcp_effective_permissions(identity, data.all_project_ids, data.hierarchy_parents)
        for i, identity in gcp.items()
    }

    return {
        "aws": _facts(aws, aws_eps, lambda identity: "platform-admins" in identity.group_memberships),
        "gcp": _facts(
            gcp,
            gcp_eps,
            lambda identity: any(g.hierarchy_level == "organization" for g in identity.direct_grants),
        ),
    }


def _observe_module_level() -> dict[str, dict]:
    """identity_id -> what the AWS simulation and heuristic return for a
    "*" removal candidate, for every admin-level holder. AWS only."""
    dataset = ingest_from_fixtures()
    observations: dict[str, dict] = {}
    for identity_id, identity in build_identities(dataset.identities).items():
        eps = compute_effective_permissions(identity, GROUP_POLICIES)
        if not eps.admin_level_grants():
            continue
        if not any(p.action == "*" for p in eps.permissions):
            observations[identity_id] = {"simulation_outcome": "no_wildcard_candidate", "confidence": None}
            continue
        candidate = Finding(
            identity_id=identity_id,
            finding_type=FindingType.SHADOWED_GRANT,
            permission="*",
            confidence=None,
            rationale=MODULE_LEVEL_LABEL,
        )
        simulation = simulate_tightened_policy(candidate, eps, dataset.activity)
        score = score_heuristic(identity_id, "*", dataset.activity, dataset.identities)
        observations[identity_id] = {
            "simulation_outcome": _simulation_outcome(simulation),
            "confidence": None if score.confidence is None else f"{score.confidence:.4f}",
        }
    return observations


def _parse_audit_log(content: bytes) -> list[dict]:
    try:
        return [json.loads(line) for line in content.decode("utf-8").splitlines() if line]
    except ValueError as exc:
        raise EvalIntegrityError(f"audit log does not parse: {exc}") from exc


def _checked_decisions(
    cloud: str,
    requested: Sequence[str],
    findings: Sequence[Finding],
    log_records: Sequence[Mapping],
    in_dataset: frozenset[str],
) -> list[Mapping]:
    """This cloud's decision records, after proving they describe exactly
    the findings run_pipeline() returned."""

    def require(condition: bool, what: str) -> None:
        if not condition:
            raise EvalIntegrityError(f"audit records disagree with the {cloud} run: {what}")

    run = [record for record in log_records if record.get("cloud") == cloud]
    require(len(run) >= 2, "run_start or run_end missing")
    start, decisions, end = run[0], run[1:-1], run[-1]
    require(start.get("record_type") == "run_start", "first record is not run_start")
    require(end.get("record_type") == "run_end", "last record is not run_end")
    require(all(r.get("record_type") == "decision" for r in decisions), "unexpected record type")
    require(len({r.get("run_id") for r in run}) == 1, "more than one run_id")
    require(end.get("status") == "ok", "run status is not ok")
    require(end.get("identities_requested") == len(requested), "requested count")
    # The run_end field is named identities_evaluated (schema version 1); it
    # counts requested identities that are in the dataset.
    present = len(set(requested) & in_dataset)
    require(end.get("identities_evaluated") == present, "in-dataset count")
    require(end.get("identities_skipped") == len(requested) - present, "skipped count")
    require(len(decisions) == len(findings), "decision records and findings differ in number")
    require(end.get("decision_count") == len(findings), "decision_count")

    expected_types = {case.finding_type for case in CASE_TYPES if case.cloud == cloud}
    allowed = set(requested) & in_dataset
    for position, (record, finding) in enumerate(zip(decisions, findings)):
        for field, value in (
            ("identity_id", finding.identity_id),
            ("finding_type", finding.finding_type.value),
            ("permission", finding.permission),
            ("confidence", finding.confidence),
            ("verified_safe", finding.verified_safe),
        ):
            require(record.get(field) == value, f"{field} of decision {position}")
        require(record["finding_type"] in expected_types, f"unscored finding_type {record['finding_type']}")
        require(record["identity_id"] in allowed, f"decision {position} is outside the requested dataset")
    return decisions


def _coverage(requested: Sequence[str], facts: _CloudFacts, records: Sequence[Mapping]) -> dict:
    present = set(requested) & facts.in_dataset
    with_record = {record["identity_id"] for record in records}
    by_type = Counter(record["finding_type"] for record in records)
    without_record = facts.admin_holders - with_record
    return {
        "requested": len(requested),
        "in_dataset": len(present),
        "not_in_dataset": len(requested) - len(present),
        "with_decision_record": len(with_record),
        "decision_records": len(records),
        "records_by_finding_type": {
            finding_type: {
                "records": count,
                "identities": len(
                    {r["identity_id"] for r in records if r["finding_type"] == finding_type}
                ),
            }
            for finding_type, count in sorted(by_type.items())
        },
        "principal_types": {
            principal_type: {
                "in_dataset": sum(facts.principal_types[i] == principal_type for i in present),
                "with_decision_record": sum(facts.principal_types[i] == principal_type for i in with_record),
            }
            for principal_type in sorted(set(facts.principal_types.values()))
        },
        "admin_level_holders": {
            "total": len(facts.admin_holders),
            "with_decision_record": len(facts.admin_holders & with_record),
            "without_decision_record": len(without_record),
            "without_decision_record_and_no_narrow_grant": len(
                without_record & facts.admin_holders_without_narrow_grant
            ),
        },
    }


def _module_level_row(name: str, members: frozenset[str], observations, with_record: set[str]) -> dict:
    per_identity = [
        {
            "identity_id": identity_id,
            **observations.get(identity_id, {"simulation_outcome": "no_admin_level_grant", "confidence": None}),
        }
        for identity_id in sorted(members)
    ]
    return {
        "row": name,
        "identities": len(members),
        "with_decision_record": len(members & with_record),
        "simulation_outcomes": dict(Counter(row["simulation_outcome"] for row in per_identity)),
        "per_identity": per_identity,
    }


def _build_report(
    population: Mapping[str, Sequence[str]],
    facts: Mapping[str, _CloudFacts],
    decisions: Mapping[str, Sequence[Mapping]],
    observations: Mapping[str, dict],
    labels: ground_truth.Labels,
    digests: Mapping[str, str],
) -> dict:
    labels_by_cloud = {"aws": labels.aws, "gcp": labels.gcp}
    for cloud, cloud_labels in labels_by_cloud.items():
        check_labels(cloud, cloud_labels, set(population[cloud]) | facts[cloud].in_dataset)

    cohorts = {
        cohort: derive_cohort(
            cohort.name,
            facts[cohort.cloud].cohort_candidates,
            labels_by_cloud[cohort.cloud],
            cohort.planted_case_type,
            cohort.expected_size,
        )
        for cohort in (_AWS_LEGIT_ADMIN, _GCP_LEGIT_BROAD)
    }

    requested_in_dataset = {cloud: facts[cloud].in_dataset & set(population[cloud]) for cloud in facts}

    case_scores = []
    for case in CASE_TYPES:
        in_dataset = requested_in_dataset[case.cloud]
        principal_types = facts[case.cloud].principal_types
        eligible = {i for i in in_dataset if principal_types[i] == case.principal_type}
        case_scores.append(
            score_case_type(case, decisions[case.cloud], labels_by_cloud[case.cloud], in_dataset, eligible)
        )

    unused_key = next(c for c in CASE_TYPES if c.name == "unused_service_account_key")

    out_of_scope = []
    for cloud, case_types in OUT_OF_SCOPE.items():
        with_record = {record["identity_id"] for record in decisions[cloud]}
        for case_type in case_types:
            ids = {i for i, label in labels_by_cloud[cloud].items() if label == case_type}
            out_of_scope.append(
                {
                    "cloud": cloud,
                    "case_type": case_type,
                    "labeled": len(ids),
                    "in_dataset": len(ids & requested_in_dataset[cloud]),
                    "with_decision_record": len(ids & with_record),
                }
            )

    aws_with_record = {record["identity_id"] for record in decisions["aws"]}
    legit_admins = cohorts[_AWS_LEGIT_ADMIN]
    others = facts["aws"].admin_holders - aws_with_record - legit_admins
    legit_broad = cohorts[_GCP_LEGIT_BROAD]

    return {
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "data": {"source": "identity-fixtures", "synthetic": True, "sha256": dict(digests)},
        "coverage": {
            cloud: _coverage(population[cloud], facts[cloud], decisions[cloud]) for cloud in facts
        },
        "case_types": case_scores,
        "legit_cohorts": [
            score_cohort(
                cohort.name, cohort.cloud, members, requested_in_dataset[cohort.cloud], decisions[cohort.cloud]
            )
            for cohort, members in cohorts.items()
        ],
        "unused_key_sensitivity": sensitivity_any_record_safe(unused_key, decisions["gcp"], labels.gcp),
        "service_account_permission_records": service_account_permission_records(
            unused_key, decisions["gcp"], labels.gcp
        ),
        "out_of_scope": out_of_scope,
        "module_level_observation": {
            "label": MODULE_LEVEL_LABEL,
            "rows": [
                _module_level_row("legit-admin cohort", legit_admins, observations, aws_with_record),
                _module_level_row(
                    "other admin-level holders with no decision record",
                    others,
                    observations,
                    aws_with_record,
                ),
            ],
            "gcp_legit_broad_access": {
                "members": len(legit_broad),
                "holding_a_wildcard_permission": len(legit_broad & facts["gcp"].wildcard_holders),
            },
        },
    }


def run_evaluation(population: Mapping[Cloud, Sequence[str]]) -> dict:
    """Runs detection over population (the roster-wide ids for both
    clouds, as `ciem-engine run --all` enumerates them), then scores it.
    Returns the report as plain data. Raises EvalIntegrityError when the
    inputs cannot be trusted; scores never raise."""
    requested = {cloud: list(population.get(cloud, ())) for cloud in _CLOUDS}
    for cloud, ids in requested.items():
        if not ids or len(set(ids)) != len(ids):
            raise EvalIntegrityError(f"{cloud.value} population is empty or repeats an id")

    with _isolated_audit_log() as log_path:
        findings = {cloud: run_pipeline(cloud, requested[cloud]) for cloud in _CLOUDS}
        after_detection = log_path.read_bytes()
        facts = _input_facts()
        observations = _observe_module_level()
        if log_path.read_bytes() != after_detection:
            raise EvalIntegrityError("the audit log changed after detection finished")

    log_records = _parse_audit_log(after_detection)
    decisions = {
        cloud.value: _checked_decisions(
            cloud.value, requested[cloud], findings[cloud], log_records, facts[cloud.value].in_dataset
        )
        for cloud in _CLOUDS
    }

    # Detection is finished for both clouds. Labels are read from here on.
    labels = ground_truth.load_labels()
    digests = ground_truth.dataset_digests()

    return _build_report(
        {cloud.value: ids for cloud, ids in requested.items()},
        facts,
        decisions,
        observations,
        labels,
        digests,
    )
