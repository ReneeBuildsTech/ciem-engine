"""
Evaluation harness tests: the label boundary and ordering, isolation of the
audit log and metrics push, integrity failures and exit codes, the CLI and
determinism. They run against the real identity-fixtures dataset but assert
no score: what the harness reports is a measurement, not a pass mark.
"""

import ast
import json
import os
import re
import socket
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from ciem_engine import cli
from ciem_engine.evaluation import EvalIntegrityError, ground_truth, harness, render_json, render_markdown
from ciem_engine.findings import Finding, FindingType
from ciem_engine.models import Cloud

PACKAGE = Path(__file__).resolve().parents[1] / "src" / "ciem_engine"
LABEL_LOADERS = ("load_ground_truth", "load_gcp_ground_truth")


@pytest.fixture(scope="module")
def population():
    return {cloud: cli._all_identity_ids(cloud) for cloud in (Cloud.AWS, Cloud.GCP)}


@pytest.fixture(scope="module")
def report(population):
    return harness.run_evaluation(population)


# --- the label boundary -----------------------------------------------------


def _label_references(source: str) -> list[str]:
    """Names, imports and non-docstring strings that reach the labels."""
    tree = ast.parse(source)
    docstrings = {
        id(node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
    }
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in LABEL_LOADERS:
            found.append(node.id)
        elif isinstance(node, ast.Attribute) and node.attr in LABEL_LOADERS:
            found.append(node.attr)
        elif isinstance(node, ast.alias) and node.name in LABEL_LOADERS:
            found.append(node.name)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
            if node.value in LABEL_LOADERS or "ground_truth.csv" in node.value:
                found.append(node.value)
    return found


def _imports(tree: ast.AST):
    """(node, dotted name) for every imported module or name."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node, alias.name
        elif isinstance(node, ast.ImportFrom):
            base = "." * node.level + (node.module or "")
            for alias in node.names:
                yield node, f"{base}.{alias.name}"


@pytest.mark.parametrize(
    "snippet",
    [
        "from identity_fixtures import load_ground_truth",
        "import identity_fixtures\nidentity_fixtures.load_gcp_ground_truth()",
        "getattr(module, 'load_ground_truth')()",
        "files.joinpath('gcp_ground_truth.csv')",
    ],
)
def test_the_label_reference_check_catches_a_violation(snippet):
    assert _label_references(snippet)


def test_only_the_boundary_module_reads_labels():
    readers = {
        path.relative_to(PACKAGE).as_posix()
        for path in PACKAGE.rglob("*.py")
        if _label_references(path.read_text(encoding="utf-8"))
    }
    assert readers == {"evaluation/ground_truth.py"}


def test_only_the_harness_imports_the_boundary_module():
    importers = {
        path.relative_to(PACKAGE).as_posix()
        for path in PACKAGE.rglob("*.py")
        for _, name in _imports(ast.parse(path.read_text(encoding="utf-8")))
        if "ground_truth" in name.split(".") and not name.startswith("identity_fixtures")
    }
    assert importers == {"evaluation/harness.py"}


def test_detection_modules_never_import_the_evaluation_package():
    for path in PACKAGE.rglob("*.py"):
        relative = path.relative_to(PACKAGE)
        if relative.parts[0] == "evaluation":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        importing = [node for node, name in _imports(tree) if "evaluation" in name.split(".")]
        if relative.as_posix() == "cli.py":
            # Only inside a function, so `run` never loads it.
            assert not set(importing) & set(tree.body)
        else:
            assert importing == [], relative


def test_run_never_loads_the_evaluation_package(tmp_path):
    code = (
        "import sys\n"
        "from ciem_engine.cli import main\n"
        "main(['run', '--cloud', 'aws', '--identities', 'EMP0146'])\n"
        "assert not [m for m in sys.modules if m.startswith('ciem_engine.evaluation')]\n"
    )
    env = {**os.environ, "CIEM_AUDIT_LOG_PATH": str(tmp_path / "audit.jsonl")}
    done = subprocess.run([sys.executable, "-I", "-B", "-c", code], env=env, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


def test_labels_load_only_after_detection_finishes(population, monkeypatch):
    events = []
    log_paths = []
    real_pipeline = harness.run_pipeline

    def pipeline(cloud, ids):
        log_paths.append(Path(os.environ["CIEM_AUDIT_LOG_PATH"]))
        result = real_pipeline(cloud, ids)
        events.append(f"detected {cloud.value}")
        return result

    def spy(name):
        real = getattr(ground_truth, name)

        def load():
            assert log_paths and not log_paths[0].parent.exists(), "temp log still present"
            events.append(name)
            return real()

        return load

    monkeypatch.setattr(harness, "run_pipeline", pipeline)
    for name in LABEL_LOADERS:
        monkeypatch.setattr(ground_truth, name, spy(name))

    harness.run_evaluation(population)

    assert events == ["detected aws", "detected gcp", *LABEL_LOADERS]


def test_only_case_types_leave_the_boundary():
    # The notes column carries usernames; it must not come through.
    labels = ground_truth.load_labels()
    for cloud_labels in (labels.aws, labels.gcp):
        assert all(re.fullmatch(r"[a-z_]+", case_type) for case_type in cloud_labels.values())


# --- isolation ---------------------------------------------------------------


def test_audit_log_is_temporary_and_the_environment_is_restored(population, monkeypatch, audit_log_path):
    monkeypatch.delenv("CIEM_AUDIT_LOG_PATH")
    monkeypatch.setenv("CIEM_PUSHGATEWAY_URL", "http://pushgateway.example.invalid:9091")
    pushes = []
    monkeypatch.setattr(
        "ciem_engine.observability.metrics.push_to_gateway", lambda *a, **k: pushes.append(a)
    )
    seen = []
    real_pipeline = harness.run_pipeline

    def pipeline(cloud, ids):
        seen.append((os.environ["CIEM_AUDIT_LOG_PATH"], os.environ.get("CIEM_PUSHGATEWAY_URL")))
        return real_pipeline(cloud, ids)

    monkeypatch.setattr(harness, "run_pipeline", pipeline)

    harness.run_evaluation(population)

    assert len({path for path, _ in seen}) == 1
    assert [gateway for _, gateway in seen] == [None, None]
    assert not Path(seen[0][0]).parent.exists()
    assert pushes == []
    assert "CIEM_AUDIT_LOG_PATH" not in os.environ
    assert os.environ["CIEM_PUSHGATEWAY_URL"] == "http://pushgateway.example.invalid:9091"
    # The default location is derived from these two; neither was created.
    assert not Path(os.environ["XDG_STATE_HOME"]).exists()
    assert not Path(os.environ["HOME"]).exists()
    assert not audit_log_path.parent.exists()


def test_a_configured_audit_log_is_left_alone(population, audit_log_path):
    harness.run_evaluation(population)

    assert os.environ["CIEM_AUDIT_LOG_PATH"] == str(audit_log_path)
    assert not audit_log_path.exists()


def test_cleanup_happens_when_detection_raises(population, monkeypatch, audit_log_path):
    seen = []
    real_pipeline = harness.run_pipeline

    def pipeline(cloud, ids):
        seen.append(Path(os.environ["CIEM_AUDIT_LOG_PATH"]))
        if cloud == Cloud.GCP:
            raise RuntimeError("boom")
        return real_pipeline(cloud, ids)

    monkeypatch.setattr(harness, "run_pipeline", pipeline)
    monkeypatch.setattr(ground_truth, "load_labels", lambda: pytest.fail("labels loaded"))

    with pytest.raises(RuntimeError, match="boom"):
        harness.run_evaluation(population)

    assert not seen[0].parent.exists()
    assert os.environ["CIEM_AUDIT_LOG_PATH"] == str(audit_log_path)


def test_no_network(population, monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("network access")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setenv("CIEM_PUSHGATEWAY_URL", "http://pushgateway.example.invalid:9091")

    harness.run_evaluation(population)


# --- module-level observation ------------------------------------------------


def test_module_level_observation_writes_no_audit_record(population, monkeypatch):
    captured = {}
    real_observe = harness._observe_module_level

    def observe():
        path = Path(os.environ["CIEM_AUDIT_LOG_PATH"])
        captured["before"] = path.read_bytes()
        result = real_observe()
        captured["after"] = path.read_bytes()
        return result

    monkeypatch.setattr(harness, "_observe_module_level", observe)

    result = harness.run_evaluation(population)

    assert captured["before"] == captured["after"]
    records = [json.loads(line) for line in captured["after"].decode().splitlines()]
    decisions = [r for r in records if r["record_type"] == "decision"]
    assert len(decisions) == sum(c["decision_records"] for c in result["coverage"].values())
    assert {r["record_type"] for r in records} == {"run_start", "decision", "run_end"}

    section = result["module_level_observation"]
    assert section["label"] == "module-level observation, not pipeline output"
    assert [(r["row"], r["identities"]) for r in section["rows"]] == [
        ("legit-admin cohort", 6),
        ("other admin-level holders with no decision record", 13),
    ]
    recorded = {r["identity_id"] for r in decisions if r["cloud"] == "aws"}
    rows = {r["row"]: r for r in section["rows"]}
    legit_row = rows["legit-admin cohort"]
    other_row = rows["other admin-level holders with no decision record"]
    legit_ids = {i["identity_id"] for i in legit_row["per_identity"]}
    other_ids = {i["identity_id"] for i in other_row["per_identity"]}
    # Five of the six legit admins hold a narrow policy and so have decision
    # records; EMP0430 does not.
    assert legit_row["with_decision_record"] == 5
    assert legit_ids & recorded == {"EMP0431", "EMP0433", "EMP0434", "EMP0435", "EMP0495"}
    assert other_row["with_decision_record"] == 0
    assert not other_ids & recorded


def test_module_level_observation_enters_no_rate(population, monkeypatch, report):
    monkeypatch.setattr(harness, "_observe_module_level", lambda: {})

    without = harness.run_evaluation(population)

    for key in ("case_types", "legit_cohorts", "coverage", "unused_key_sensitivity"):
        assert without[key] == report[key]


# --- integrity failures and exit codes ---------------------------------------


def _eval_cli(out_dir):
    cli.main(["eval", "--out-dir", str(out_dir)])


def _patch_labels(monkeypatch, change):
    real = ground_truth.load_labels

    def load():
        labels = real()
        aws, gcp = dict(labels.aws), dict(labels.gcp)
        change(aws, gcp)
        return replace(labels, aws=aws, gcp=gcp)

    monkeypatch.setattr(ground_truth, "load_labels", load)


def _assert_integrity_exit(tmp_path, capsys, message):
    out_dir = tmp_path / "out"
    with pytest.raises(SystemExit) as caught:
        _eval_cli(out_dir)
    assert caught.value.code == 1
    err = capsys.readouterr().err
    assert "integrity failure, no report written" in err
    assert message in err
    assert not out_dir.exists()


@pytest.mark.parametrize(
    "cloud, member, planted, message",
    [
        ("aws", "EMP0430", "shadow_permission", "legit-admin cohort has 5 members, expected 6"),
        ("gcp", "EMP0421", "gcp_shadowed_binding", "legit-broad-access cohort has 4 members, expected 5"),
    ],
)
def test_wrong_cohort_size_exits_nonzero(tmp_path, capsys, monkeypatch, cloud, member, planted, message):
    _patch_labels(monkeypatch, lambda aws, gcp: {"aws": aws, "gcp": gcp}[cloud].update({member: planted}))

    _assert_integrity_exit(tmp_path, capsys, message)


@pytest.mark.parametrize("cloud, identity_id", [("aws", "EMP0146"), ("gcp", "EMP0011")])
def test_missing_label_exits_nonzero(tmp_path, capsys, monkeypatch, cloud, identity_id):
    _patch_labels(monkeypatch, lambda aws, gcp: {"aws": aws, "gcp": gcp}[cloud].pop(identity_id))

    _assert_integrity_exit(tmp_path, capsys, "labels missing")


def test_audit_records_disagreeing_with_findings_exit_nonzero(tmp_path, capsys, monkeypatch):
    real_pipeline = harness.run_pipeline

    def tampering(cloud, ids):
        findings = real_pipeline(cloud, ids)
        findings[0] = replace(findings[0], verified_safe=not findings[0].verified_safe)
        return findings

    monkeypatch.setattr(harness, "run_pipeline", tampering)

    _assert_integrity_exit(tmp_path, capsys, "audit records disagree")


def test_bad_scores_still_exit_zero(tmp_path, monkeypatch):
    # Deliberately wrong labels: every planted unused-key account but one
    # relabeled clean, and an identity with no AWS finding relabeled as a
    # planted case.
    def change(aws, gcp):
        unused = sorted(i for i, label in gcp.items() if label == "unused_service_account_key")
        gcp.update({i: "clean" for i in unused[1:]})
        aws["EMP0001"] = "shadow_permission"

    _patch_labels(monkeypatch, change)
    out_dir = tmp_path / "out"

    _eval_cli(out_dir)

    written = json.loads((out_dir / "eval_report.json").read_text())
    shadow = written["case_types"][0]
    assert shadow["false_negative_no_decision_record"] >= 1


def _finding():
    return Finding("S1", FindingType.SHADOWED_GRANT, "p", 1.0, "synthetic", True)


def _log(**decision_changes):
    base = {"cloud": "aws", "run_id": "r"}
    decision = {
        **base,
        "record_type": "decision",
        "identity_id": "S1",
        "finding_type": "shadowed_grant",
        "permission": "p",
        "confidence": 1.0,
        "verified_safe": True,
        **decision_changes,
    }
    end = {
        **base,
        "record_type": "run_end",
        "status": "ok",
        "identities_requested": 2,
        "identities_evaluated": 1,
        "identities_skipped": 1,
        "decision_count": 1,
    }
    return [{**base, "record_type": "run_start"}, decision, end]


def _check(records, findings=None):
    return harness._checked_decisions(
        "aws", ["S1", "S2"], findings or [_finding()], records, frozenset({"S1"})
    )


def test_matching_audit_records_are_accepted():
    assert [d["identity_id"] for d in _check(_log())] == ["S1"]


@pytest.mark.parametrize(
    "records",
    [
        _log()[:-1],
        _log()[1:],
        [_log()[0], _log()[2]],
        [_log()[0], _log()[1], _log()[1], _log()[2]],
        _log(identity_id="S2"),
        _log(finding_type="unused_permission_candidate"),
        _log(permission="q"),
        _log(confidence=0.5),
        _log(verified_safe=False),
        _log(run_id="other"),
        [*_log()[:2], {**_log()[2], "status": "error"}],
        [*_log()[:2], {**_log()[2], "identities_evaluated": 2, "identities_skipped": 0}],
        [*_log()[:2], {**_log()[2], "decision_count": 2}],
        [*_log()[:2], {**_log()[2], "identities_requested": 3}],
    ],
)
def test_disagreeing_audit_records_are_refused(records):
    with pytest.raises(EvalIntegrityError, match="audit records disagree"):
        _check(records)


def test_unreadable_audit_log_is_refused():
    with pytest.raises(EvalIntegrityError, match="does not parse"):
        harness._parse_audit_log(b'{"record_type": "run_start"}\n{"cut')


@pytest.mark.parametrize("bad", [[], ["EMP0001", "EMP0001"]])
def test_empty_or_repeating_population_is_refused(population, bad):
    with pytest.raises(EvalIntegrityError, match="population"):
        harness.run_evaluation({**population, Cloud.AWS: bad})


# --- report ------------------------------------------------------------------


def test_report_has_every_case_type_and_cohort(report):
    assert [c["case_type"] for c in report["case_types"]] == [
        "shadow_permission",
        "gcp_shadowed_binding",
        "unused_service_account_key",
    ]
    assert [(c["cohort"], c["members"]) for c in report["legit_cohorts"]] == [
        ("legit-admin", 6),
        ("legit-broad-access", 5),
    ]
    assert report["data"]["synthetic"] is True


def test_markdown_states_scope_and_labels_the_observation(report):
    text = render_markdown(report)

    assert "synthetic fixtures generated for this project" in text
    assert "## module-level observation, not pipeline output" in text
    assert "any record safe (sensitivity only)" in text


def test_reports_carry_no_names_or_usernames(report):
    from identity_fixtures import load_roster

    roster = load_roster()
    text = render_json(report) + render_markdown(report)
    for column in ("full_name", "aws_iam_user", "okta_username"):
        leaked = [value for value in roster[column].dropna().unique() if value in text]
        assert leaked == [], column


# --- command line and determinism --------------------------------------------


def _subprocess_env(root: Path, **extra) -> dict:
    (root / "tmp").mkdir(parents=True)
    return {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(root / "home"),
        "XDG_STATE_HOME": str(root / "xdg-state"),
        "TMPDIR": str(root / "tmp"),
        **extra,
    }


def test_module_with_no_arguments_prints_usage_and_exits_nonzero(tmp_path):
    done = subprocess.run(
        [sys.executable, "-I", "-B", "-m", "ciem_engine.cli"],
        env=_subprocess_env(tmp_path),
        capture_output=True,
        text=True,
    )

    assert done.returncode != 0
    assert "usage: ciem-engine" in done.stderr
    assert done.stdout == ""


def test_module_eval_runs_and_leaves_nothing_behind(tmp_path):
    out_dir = tmp_path / "out"
    done = subprocess.run(
        [sys.executable, "-I", "-B", "-m", "ciem_engine.cli", "eval", "--out-dir", str(out_dir)],
        env=_subprocess_env(tmp_path),
        capture_output=True,
        text=True,
    )

    assert done.returncode == 0, done.stderr
    assert sorted(p.name for p in out_dir.iterdir()) == ["eval_report.json", "eval_report.md"]
    assert done.stdout.splitlines() == [str(out_dir / "eval_report.json"), str(out_dir / "eval_report.md")]
    assert not (tmp_path / "home").exists()
    assert not (tmp_path / "xdg-state").exists()
    assert not list((tmp_path / "tmp").glob("ciem-eval-*"))


def test_reports_are_byte_identical_across_hash_seeds_and_temp_dirs(tmp_path):
    # These subprocesses use -B and NOT -I: -I ignores every PYTHON*
    # variable, PYTHONHASHSEED included, so it cannot force different
    # hash seeds.
    seeds = ("0", "1", "2")
    outputs, probes = [], []
    for seed in seeds:
        root = tmp_path / f"seed-{seed}"
        env = _subprocess_env(root, PYTHONHASHSEED=seed)
        probe = subprocess.run(
            [sys.executable, "-B", "-c", "print(hash('probe'))"],
            env=env, cwd=root, capture_output=True, text=True, check=True,
        )
        probes.append(probe.stdout)
        done = subprocess.run(
            [sys.executable, "-B", "-m", "ciem_engine.cli", "eval", "--out-dir", str(root / "out")],
            env=env, cwd=root, capture_output=True, text=True,
        )
        assert done.returncode == 0, done.stderr
        outputs.append(
            tuple((root / "out" / name).read_bytes() for name in ("eval_report.json", "eval_report.md"))
        )

    assert len(set(probes)) == len(seeds), "the hash seed did not take effect"
    assert outputs[0] == outputs[1] == outputs[2]

    text = b"".join(outputs[0]).decode("utf-8")
    assert str(tmp_path) not in text
    assert "ciem-eval-" not in text
    assert "run_id" not in text
    assert not re.search(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}", text), "timestamp"
    assert not re.search(r"\b[0-9a-f]{32}\b", text), "run-id-shaped token"
    host = socket.gethostname()
    if len(host) > 3:
        assert host not in text
