"""
Audit-log tests. Everything is written under pytest's tmp paths (see
conftest.py). Inputs are real identity-fixtures data except where a test
says SYNTHETIC.
"""

import errno
import json
import os
import stat
from collections import Counter
from datetime import datetime, timedelta

import pytest

from ciem_engine import pipeline
from ciem_engine.cli import _all_identity_ids, main
from ciem_engine.effective_permissions import compute_effective_permissions, compute_gcp_effective_permissions
from ciem_engine.findings import (
    Finding,
    FindingType,
    detect_shadowed_bindings,
    detect_shadowed_grants,
    shadowed_grant_to_finding,
)
from ciem_engine.ingestion import (
    GROUP_POLICIES,
    build_gcp_identities,
    build_identities,
    ingest_from_fixtures,
    ingest_gcp_from_fixtures,
)
from ciem_engine.models import Cloud
from ciem_engine.observability import audit
from ciem_engine.observability.audit import AuditRun, AuditWriteError, Decision, resolve_audit_log_path
from ciem_engine.pipeline import run_pipeline
from ciem_engine.scoring import score_gcp_heuristic, score_heuristic
from ciem_engine.scoring.heuristic import HeuristicScore
from ciem_engine.simulation import simulate_gcp_tightened_binding, simulate_tightened_policy
from ciem_engine.simulation.simulate import SimulationResult

SA_CICD = "sa-cicd-deploy@eng-prod-5f2a1.iam.gserviceaccount.com"

COMMON_KEYS = {"schema_version", "record_type", "run_id", "timestamp", "cloud"}
RUN_START_KEYS = COMMON_KEYS | {"identities_requested"}
DECISION_KEYS = COMMON_KEYS | {
    "identity_id",
    "finding_type",
    "permission",
    "evaluated_permission",
    "narrow_grant_source",
    "broad_grant_source",
    "simulation_outcome",
    "would_break_observed_usage",
    "confidence",
    "simulation_verifiable",
    "scoring_verifiable",
    "verified_safe",
}
RUN_END_KEYS = COMMON_KEYS | {
    "status",
    "error_type",
    "identities_requested",
    "identities_evaluated",
    "identities_skipped",
    "decision_count",
    "counts_by_finding_type",
    "null_confidence_count",
}


def _records(path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines()]


def _decisions(path) -> list[dict]:
    return [r for r in _records(path) if r["record_type"] == "decision"]


@pytest.fixture
def pushes(monkeypatch) -> list:
    calls = []
    monkeypatch.setattr(pipeline, "push_metrics", lambda **kwargs: calls.append(kwargs))
    return calls


# -- what gets recorded ---------------------------------------------------


@pytest.mark.parametrize(
    "cloud, expected_decisions, expected_evaluated",
    [(Cloud.AWS, 31, 243), (Cloud.GCP, 74, 199)],
)
def test_one_record_per_returned_finding(audit_log_path, cloud, expected_decisions, expected_evaluated):
    identity_ids = _all_identity_ids(cloud)
    findings = run_pipeline(cloud, identity_ids)

    records = _records(audit_log_path)
    start, decisions, end = records[0], records[1:-1], records[-1]

    assert len(findings) == len(decisions) == expected_decisions
    assert [r["record_type"] for r in records] == ["run_start"] + ["decision"] * len(findings) + ["run_end"]
    assert len({r["run_id"] for r in records}) == 1
    assert {r["cloud"] for r in records} == {cloud.value}
    assert {r["schema_version"] for r in records} == {1}
    assert all(datetime.fromisoformat(r["timestamp"]).utcoffset() == timedelta(0) for r in records)

    assert set(start) == RUN_START_KEYS
    assert all(set(r) == DECISION_KEYS for r in decisions)
    assert set(end) == RUN_END_KEYS

    for finding, record in zip(findings, decisions):
        assert record["identity_id"] == finding.identity_id
        assert record["finding_type"] == finding.finding_type.value
        assert record["permission"] == finding.permission
        assert record["confidence"] == finding.confidence
        assert record["verified_safe"] is finding.verified_safe

    assert start["identities_requested"] == len(identity_ids)
    assert end["status"] == "ok"
    assert end["error_type"] is None
    assert end["identities_requested"] == len(identity_ids)
    assert end["identities_evaluated"] == expected_evaluated
    assert end["identities_skipped"] == len(identity_ids) - expected_evaluated
    assert end["decision_count"] == len(findings)
    assert end["counts_by_finding_type"] == Counter(f.finding_type.value for f in findings)
    assert end["null_confidence_count"] == 0


def test_service_account_split_is_reproduced_in_the_records(audit_log_path):
    run_pipeline(Cloud.GCP, [SA_CICD])
    decisions = _decisions(audit_log_path)

    assert Counter(r["confidence"] for r in decisions) == {1.0: 9, 0.0: 1}
    (used,) = [r for r in decisions if r["confidence"] == 0.0]
    assert used["permission"] == "storage.objects.get"
    assert used["finding_type"] == "unused_service_account_key"  # the name does not mean "unused"
    assert used["simulation_outcome"] == "would_break"
    assert used["would_break_observed_usage"] is True
    assert used["verified_safe"] is False

    for record in decisions:
        assert record["evaluated_permission"] == record["permission"]
        assert record["narrow_grant_source"] is None
        assert record["broad_grant_source"] is None
        if record is not used:
            assert record["simulation_outcome"] == "safe"
            assert record["would_break_observed_usage"] is False


@pytest.mark.parametrize(
    "cloud, identity_id, broad_grant",
    [(Cloud.AWS, "EMP0146", "AdministratorAccess"), (Cloud.GCP, "EMP0011", "roles/editor")],
)
def test_shadowed_records_say_the_broad_grant_is_what_was_scored(audit_log_path, cloud, identity_id, broad_grant):
    (finding,) = run_pipeline(cloud, [identity_id])
    (record,) = _decisions(audit_log_path)

    assert record["evaluated_permission"] == "*"
    assert record["permission"] == finding.permission != "*"
    assert record["broad_grant_source"] == broad_grant
    assert record["narrow_grant_source"] not in (None, broad_grant)
    assert record["confidence"] == 1.0


def test_usernames_and_display_names_are_never_written(audit_log_path):
    run_pipeline(Cloud.AWS, _all_identity_ids(Cloud.AWS))
    run_pipeline(Cloud.GCP, _all_identity_ids(Cloud.GCP))
    text = audit_log_path.read_text()

    roster = ingest_from_fixtures().identities
    service_accounts = ingest_gcp_from_fixtures().service_accounts
    forbidden = [
        *roster["aws_iam_user"].dropna(),
        *roster["full_name"].dropna(),
        *service_accounts["display_name"].dropna(),
    ]
    assert forbidden
    assert [value for value in forbidden if f'"{value}"' in text] == []
    assert [name for name in roster["full_name"].dropna() if name in text] == []


def test_skipped_ids_are_counted_and_never_written(audit_log_path):
    run_pipeline(Cloud.AWS, ["EMP0146", "caller-supplied-string"])

    end = _records(audit_log_path)[-1]
    assert (end["identities_requested"], end["identities_evaluated"], end["identities_skipped"]) == (2, 1, 1)
    assert "caller-supplied-string" not in audit_log_path.read_text()


# -- null stays null ------------------------------------------------------


def _real_aws_unverifiable_decision() -> Decision:
    """A real shadowed finding (unscored, as the adapter returns it) with
    the real simulation and score of its narrow grant, which the fixture
    data cannot verify."""
    dataset = ingest_from_fixtures()
    identity = build_identities(dataset.identities)["EMP0146"]
    eps = compute_effective_permissions(identity, GROUP_POLICIES)
    shadowed = detect_shadowed_grants(eps)[0]
    candidate = Finding(identity.identity_id, FindingType.SHADOWED_GRANT, shadowed.shadowed_actions[0], None, "narrow")
    return Decision(
        shadowed_grant_to_finding(shadowed),
        simulate_tightened_policy(candidate, eps, dataset.activity),
        score_heuristic(identity.identity_id, candidate.permission, dataset.activity, dataset.identities),
    )


def _real_gcp_unverifiable_decision() -> Decision:
    """Same, for a GCP human's narrow permission."""
    data = ingest_gcp_from_fixtures()
    identity = build_gcp_identities(data.bindings, data.service_accounts, data.roster, data.role_catalog)["EMP0011"]
    eps = compute_gcp_effective_permissions(identity, data.all_project_ids, data.hierarchy_parents)
    shadowed = detect_shadowed_bindings(eps, data.hierarchy_parents)[0]
    candidate = Finding(identity.identity_id, FindingType.SHADOWED_BINDING, shadowed.shadowed_actions[0], None, "narrow")
    return Decision(
        shadowed_grant_to_finding(shadowed, finding_type=FindingType.SHADOWED_BINDING),
        simulate_gcp_tightened_binding(candidate, eps, identity, data.activity, data.admin_tell_methods),
        score_gcp_heuristic(
            identity, candidate.permission, data.activity, data.roster, data.bindings, data.admin_tell_methods
        ),
    )


def _assert_recorded_as_unverifiable(path):
    (record,) = _decisions(path)
    assert record["confidence"] is None
    assert record["would_break_observed_usage"] is None
    assert record["simulation_outcome"] == "unverifiable"
    assert record["simulation_verifiable"] is False
    assert record["scoring_verifiable"] is False
    assert record["verified_safe"] is False
    assert '"confidence": null' in path.read_text()
    assert '"would_break_observed_usage": null' in path.read_text()
    assert _records(path)[-1]["null_confidence_count"] == 1


@pytest.mark.parametrize(
    "cloud, build",
    [("aws", _real_aws_unverifiable_decision), ("gcp", _real_gcp_unverifiable_decision)],
)
def test_real_unverifiable_narrow_grant_is_recorded_as_null(audit_log_path, cloud, build):
    run = AuditRun(cloud)
    run.start(identities_requested=1)
    run.decision(build())
    run.end(status="ok", identities_requested=1, identities_evaluated=1, identities_skipped=0)

    _assert_recorded_as_unverifiable(audit_log_path)


def test_synthetic_unverifiable_result_stays_null_through_run_pipeline(audit_log_path, monkeypatch):
    # SYNTHETIC: every candidate the real pipeline evaluates is verifiable,
    # so both results are replaced to exercise the wiring's null path.
    monkeypatch.setattr(
        pipeline,
        "simulate_tightened_policy",
        lambda candidate, eps, activity: SimulationResult(candidate, None, True, verifiable=False),
    )
    monkeypatch.setattr(
        pipeline,
        "score_heuristic",
        lambda identity_id, permission, activity, identities: HeuristicScore(
            identity_id, permission, None, verifiable=False
        ),
    )

    (finding,) = run_pipeline(Cloud.AWS, ["EMP0146"])

    assert finding.confidence is None
    _assert_recorded_as_unverifiable(audit_log_path)


# -- run records and the file ---------------------------------------------


def test_empty_run_is_distinguishable_from_no_run(audit_log_path):
    assert not audit_log_path.exists()
    assert run_pipeline(Cloud.AWS, ["EMP0001"]) == []

    start, end = _records(audit_log_path)
    assert (start["record_type"], end["record_type"]) == ("run_start", "run_end")
    assert (end["status"], end["decision_count"], end["counts_by_finding_type"]) == ("ok", 0, {})


def test_unsupported_cloud_writes_nothing(audit_log_path):
    with pytest.raises(ValueError):
        run_pipeline("azure", ["whoever"])
    assert not audit_log_path.exists()


def test_a_second_run_appends_and_leaves_the_first_untouched(audit_log_path):
    run_pipeline(Cloud.AWS, ["EMP0146"])
    first = audit_log_path.read_bytes()
    run_pipeline(Cloud.AWS, ["EMP0146"])

    assert audit_log_path.read_bytes().startswith(first)
    assert len(_records(audit_log_path)) == 6
    assert len({r["run_id"] for r in _records(audit_log_path)}) == 2


def test_file_is_0600_and_new_directories_0700_whatever_the_umask(tmp_path, monkeypatch):
    path = tmp_path / "a" / "b" / "audit.jsonl"
    monkeypatch.setenv("CIEM_AUDIT_LOG_PATH", str(path))
    previous = os.umask(0)
    try:
        run_pipeline(Cloud.AWS, ["EMP0146"])
    finally:
        os.umask(previous)

    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(path.parent.parent.stat().st_mode) == 0o700


def test_a_cut_short_last_line_is_not_joined_onto(audit_log_path):
    audit_log_path.parent.mkdir()
    audit_log_path.write_bytes(b'{"record_type": "deci')
    audit_log_path.chmod(0o600)

    run_pipeline(Cloud.AWS, ["EMP0146"])

    lines = audit_log_path.read_text().splitlines()
    assert lines[0] == '{"record_type": "deci'
    assert [json.loads(line)["record_type"] for line in lines[1:]] == ["run_start", "decision", "run_end"]


# -- where it goes --------------------------------------------------------


def test_default_path_is_under_xdg_state_home(tmp_path, monkeypatch):
    monkeypatch.delenv("CIEM_AUDIT_LOG_PATH")
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))

    assert resolve_audit_log_path() == tmp_path / "state" / "ciem-engine" / "audit.jsonl"
    assert not (tmp_path / "state").exists()  # resolving writes nothing


@pytest.mark.parametrize("xdg_state_home", [None, "", "relative/state"])
def test_default_path_falls_back_to_local_state(tmp_path, monkeypatch, xdg_state_home):
    monkeypatch.delenv("CIEM_AUDIT_LOG_PATH")
    monkeypatch.setenv("HOME", str(tmp_path))
    if xdg_state_home is None:
        monkeypatch.delenv("XDG_STATE_HOME")
    else:
        monkeypatch.setenv("XDG_STATE_HOME", xdg_state_home)

    assert resolve_audit_log_path() == tmp_path / ".local" / "state" / "ciem-engine" / "audit.jsonl"


def test_env_var_wins_and_empty_means_unset(tmp_path, monkeypatch):
    monkeypatch.setenv("CIEM_AUDIT_LOG_PATH", str(tmp_path / "chosen.jsonl"))
    assert resolve_audit_log_path() == tmp_path / "chosen.jsonl"

    monkeypatch.setenv("CIEM_AUDIT_LOG_PATH", "")
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    assert resolve_audit_log_path() == tmp_path / "state" / "ciem-engine" / "audit.jsonl"


# -- failing loud ---------------------------------------------------------


def _parent_is_a_file(root):
    (root / "plain").write_text("")
    return root / "plain" / "audit.jsonl"


def _path_is_a_directory(root):
    (root / "dir").mkdir()
    return root / "dir"


def _directory_is_unwritable(root):
    (root / "locked").mkdir(mode=0o500)
    return root / "locked" / "audit.jsonl"


def _path_is_a_symlink(root):
    (root / "target").write_text("untouched")
    (root / "target").chmod(0o600)
    (root / "link").symlink_to(root / "target")
    return root / "link"


def _path_is_a_fifo(root):
    os.mkfifo(root / "fifo", 0o600)
    return root / "fifo"


def _file_with_mode(mode):
    def build(root):
        path = root / "shared.jsonl"
        path.write_text("untouched")
        path.chmod(mode)
        return path

    return build


@pytest.mark.parametrize(
    "build",
    [
        _parent_is_a_file,
        _path_is_a_directory,
        _directory_is_unwritable,
        _path_is_a_symlink,
        _path_is_a_fifo,
        _file_with_mode(0o640),
        _file_with_mode(0o604),
        _file_with_mode(0o620),
    ],
    ids=["parent-file", "directory", "unwritable", "symlink", "fifo", "0640", "0604", "0620"],
)
def test_unusable_log_stops_the_run_before_ingestion(tmp_path, monkeypatch, pushes, build):
    path = build(tmp_path)
    mode_before = path.lstat().st_mode if os.path.lexists(path) else None
    monkeypatch.setenv("CIEM_AUDIT_LOG_PATH", str(path))

    def ingestion_must_not_run():
        raise AssertionError("ingestion ran although the audit log is unusable")

    monkeypatch.setattr(pipeline, "ingest_from_fixtures", ingestion_must_not_run)

    with pytest.raises(AuditWriteError):
        run_pipeline(Cloud.AWS, ["EMP0146"])

    assert pushes == []
    if mode_before is not None:
        assert path.lstat().st_mode == mode_before  # never silently chmod-ed
    for untouched in (tmp_path / "target", tmp_path / "shared.jsonl"):
        if untouched.exists():
            assert untouched.read_text() == "untouched"


def _fail_writes_after(monkeypatch, successful_writes: int):
    real_write_all = audit._write_all
    calls = []

    def write_all(fd, data):
        calls.append(data)
        if len(calls) > successful_writes:
            raise OSError(errno.ENOSPC, "No space left on device")
        real_write_all(fd, data)

    monkeypatch.setattr(audit, "_write_all", write_all)


def test_write_failure_mid_run_returns_nothing_and_leaves_no_run_end(audit_log_path, monkeypatch, pushes):
    _fail_writes_after(monkeypatch, 2)  # run_start and one decision

    with pytest.raises(AuditWriteError, match="No space left"):
        run_pipeline(Cloud.GCP, [SA_CICD])

    assert [r["record_type"] for r in _records(audit_log_path)] == ["run_start", "decision"]
    assert pushes == []


def test_fsync_failure_at_run_end_is_a_failed_run(monkeypatch, pushes):
    def failing_fsync(fd):
        raise OSError(errno.EIO, "Input/output error")

    monkeypatch.setattr(audit.os, "fsync", failing_fsync)

    with pytest.raises(AuditWriteError):
        run_pipeline(Cloud.AWS, ["EMP0146"])
    assert pushes == []


def _raise(error):
    def broken(*args, **kwargs):
        raise error

    return broken


def test_pipeline_error_is_recorded_by_class_name_only(audit_log_path, monkeypatch, pushes):
    monkeypatch.setattr(pipeline, "score_heuristic", _raise(KeyError("detail-that-stays-out")))

    with pytest.raises(KeyError):
        run_pipeline(Cloud.AWS, ["EMP0146"])

    start, end = _records(audit_log_path)
    assert (end["status"], end["error_type"], end["decision_count"]) == ("error", "KeyError", 0)
    assert end["identities_evaluated"] is None
    assert end["identities_skipped"] is None
    assert "detail-that-stays-out" not in audit_log_path.read_text()
    assert pushes == []


def test_original_error_survives_when_run_end_cannot_be_written(audit_log_path, monkeypatch):
    monkeypatch.setattr(pipeline, "score_heuristic", _raise(RuntimeError("original")))
    _fail_writes_after(monkeypatch, 1)

    with pytest.raises(RuntimeError, match="original") as caught:
        run_pipeline(Cloud.AWS, ["EMP0146"])

    assert not isinstance(caught.value, AuditWriteError)
    assert "run_end record could not be written" in caught.value.__notes__[0]
    assert [r["record_type"] for r in _records(audit_log_path)] == ["run_start"]


def test_cli_prints_no_findings_when_the_log_cannot_be_written(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CIEM_AUDIT_LOG_PATH", str(tmp_path))  # a directory

    with pytest.raises(AuditWriteError):
        main(["run", "--cloud", "aws", "--identities", "EMP0146"])

    assert capsys.readouterr().out == ""
