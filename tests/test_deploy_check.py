"""
Tests for deploy/bin/ciem-run-check.py, the pre-check, post-check and failure
record of the scheduled run. No root and no systemd: the log and runtime
directories point under pytest's tmp paths and the Pushgateway is a local
stand-in. Audit records come from real runs over identity-fixtures data except
where a test says SYNTHETIC.
"""

import ast
import importlib.util
import json
import os
import socket
import stat
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from ciem_engine.models import Cloud
from ciem_engine.pipeline import run_pipeline

SCRIPT = Path(__file__).resolve().parents[1] / "deploy" / "bin" / "ciem-run-check.py"
SYSTEM_PYTHON = "/usr/bin/python3"
ONE_IDENTITY = {"aws": "EMP0033", "gcp": "sa-cicd-deploy@eng-prod-5f2a1.iam.gserviceaccount.com"}
CANARY = "canary-7f3a9d2e51"


def _system_python_is_new_enough() -> bool:
    try:
        probe = [SYSTEM_PYTHON, "-I", "-B", "-c", "import sys; sys.exit(sys.version_info < (3, 11))"]
        return subprocess.run(probe, capture_output=True, timeout=60).returncode == 0
    except OSError:
        return False


NEEDS_SYSTEM_PYTHON = pytest.mark.skipif(
    not _system_python_is_new_enough(), reason=f"{SYSTEM_PYTHON} 3.11 or newer is not available"
)


def _load():
    spec = importlib.util.spec_from_file_location("ciem_run_check", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Gateway:
    """The three Pushgateway endpoints in play, with the response shape of
    Pushgateway 1.11's query API: values are strings."""

    def __init__(self):
        self.groups: list[dict] = []
        self.ready_after = 0
        self.put_status = 200
        self.api_body: bytes | None = None
        gateway = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self, status, body=b""):
                self.send_response(status)
                self.end_headers()
                self.wfile.write(body)

            def do_PUT(self):
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                if gateway.put_status == 200:
                    gateway.set_group({"job": self.path.rsplit("/", 1)[1]}, time.time())
                self._answer(gateway.put_status)

            def do_GET(self):
                if self.path == "/-/ready":
                    gateway.ready_after -= 1
                    self._answer(503 if gateway.ready_after >= 0 else 200)
                elif self.path == "/api/v1/metrics":
                    body = json.dumps({"status": "success", "data": gateway.groups}).encode()
                    self._answer(200, gateway.api_body if gateway.api_body is not None else body)
                else:
                    self._answer(404)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def set_group(self, labels: dict, pushed: float) -> None:
        self.groups = [g for g in self.groups if g["labels"] != labels]
        self.groups.append(
            {
                "labels": labels,
                "last_push_successful": True,
                "push_time_seconds": {"metrics": [{"labels": labels, "value": repr(pushed)}]},
            }
        )


@pytest.fixture
def gateway():
    stand_in = Gateway()
    yield stand_in
    stand_in.server.shutdown()
    stand_in.server.server_close()


@pytest.fixture
def check(tmp_path, monkeypatch):
    # The stand-in gateway is on 127.0.0.1; a proxy setting would divert it.
    for name in ("http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
    module = _load()
    root = tmp_path.resolve()
    for cloud in ("aws", "gcp"):
        (root / "run" / f"ciem-engine-{cloud}").mkdir(parents=True)
    (root / "log").mkdir(mode=0o700)
    monkeypatch.setattr(module, "LOG_DIR", str(root / "log"))
    monkeypatch.setattr(module, "RUNTIME_BASE", str(root / "run"))
    monkeypatch.setattr(module, "READY_WAIT_SECONDS", 0.5)
    monkeypatch.setattr(module, "READY_INTERVAL_SECONDS", 0.05)
    return module


def _set_env(check, monkeypatch, cloud, url):
    monkeypatch.setenv("CIEM_AUDIT_LOG_PATH", check.audit_path(cloud))
    if url is None:
        monkeypatch.delenv("CIEM_PUSHGATEWAY_URL", raising=False)
    else:
        monkeypatch.setenv("CIEM_PUSHGATEWAY_URL", url)


# --- instance and environment checks -----------------------------------


@pytest.mark.parametrize("command", ["pre", "post", "failed"])
@pytest.mark.parametrize("instance", ["azure", "AWS", "", "aws ", "../aws", "gcp;id"])
def test_instances_other_than_aws_and_gcp_are_rejected_without_echo(check, capsys, command, instance):
    assert check.main([command, instance]) == 1
    err = capsys.readouterr().err
    assert err == "<3>ciem-engine: instance must be aws or gcp\n"
    assert not list(Path(check.LOG_DIR).iterdir())


@pytest.mark.parametrize("argv", [[], ["pre"], ["status", "aws"], ["pre", "aws", "extra"]])
def test_usage_errors_exit_2(check, argv):
    assert check.main(argv) == 2


@pytest.mark.parametrize("command", ["pre", "post"])
@pytest.mark.parametrize("value", [None, "", "other-cloud", "/tmp/audit-aws.jsonl"])
def test_the_audit_path_must_be_the_expected_one(check, monkeypatch, capsys, gateway, command, value):
    _set_env(check, monkeypatch, "aws", gateway.url)
    if value is None:
        monkeypatch.delenv("CIEM_AUDIT_LOG_PATH")
    else:
        monkeypatch.setenv("CIEM_AUDIT_LOG_PATH", check.audit_path("gcp") if value == "other-cloud" else value)
    assert check.main([command, "aws"]) == 1
    assert f"CIEM_AUDIT_LOG_PATH is not {check.audit_path('aws')}" in capsys.readouterr().err


def test_a_symlinked_log_directory_is_refused(check, monkeypatch, capsys, gateway, tmp_path):
    link = tmp_path.resolve() / "log-link"
    link.symlink_to(check.LOG_DIR)
    monkeypatch.setattr(check, "LOG_DIR", str(link))
    _set_env(check, monkeypatch, "aws", gateway.url)
    assert check.main(["pre", "aws"]) == 1
    assert "symlink" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        (None, "not set or empty"),
        ("", "not set or empty"),
        (" http://host:9091", "whitespace or a control character"),
        ("http://host:9091 ", "whitespace or a control character"),
        ("http://ho st:9091", "whitespace or a control character"),
        ("http://host\t:9091", "whitespace or a control character"),
        ("http://host:9091\n", "whitespace or a control character"),
        ("http://host\x01:9091", "whitespace or a control character"),
        ("http://host\x7f:9091", "whitespace or a control character"),
        ("http://host​:9091", "whitespace or a control character"),
        ("http://user:secret@host:9091", "user name or password"),
        ("http://user@host:9091", "user name or password"),
        ("http://@host:9091", "user name or password"),
        ("ftp://host:9091", "must start with http:// or https://"),
        ("file:///etc/passwd", "must start with http:// or https://"),
        ("host:9091", "must start with http:// or https://"),
        ("//host:9091", "must start with http:// or https://"),
        ("http://", "has no host"),
        ("http://:9091", "has no host"),
        ("http://host:port", "does not parse (ValueError)"),
        ("http://host:99999", "does not parse (ValueError)"),
        ("http://[host", "does not parse (ValueError)"),
        ("http://host:9091?x=1", "query or a fragment"),
        ("http://host:9091#x", "query or a fragment"),
    ],
)
def test_pre_rejects_a_bad_url(check, monkeypatch, capsys, url, reason):
    _set_env(check, monkeypatch, "aws", url)
    assert check.main(["pre", "aws"]) == 1
    assert reason in capsys.readouterr().err
    assert not Path(check.start_path("aws")).exists()


@pytest.mark.parametrize(
    ("url", "base"),
    [
        ("http://host", "http://host"),
        ("https://host:9091", "https://host:9091"),
        ("http://host:9091/prefix/", "http://host:9091/prefix"),
        ("http://[::1]:9091", "http://[::1]:9091"),
    ],
)
def test_good_urls_are_accepted(check, monkeypatch, url, base):
    monkeypatch.setenv("CIEM_PUSHGATEWAY_URL", url)
    assert check.gateway_url() == base


# --- the wait for the gateway ------------------------------------------


def test_pre_waits_until_the_gateway_is_ready(check, monkeypatch, capsys, gateway):
    gateway.ready_after = 3
    _set_env(check, monkeypatch, "aws", gateway.url)
    before = time.time()
    assert check.main(["pre", "aws"]) == 0
    assert "the gateway is ready" in capsys.readouterr().err
    assert float(Path(check.start_path("aws")).read_text()) >= before


def test_pre_lets_the_run_proceed_when_the_wait_expires(check, monkeypatch, capsys, gateway):
    gateway.ready_after = 10_000
    _set_env(check, monkeypatch, "aws", gateway.url)
    began = time.monotonic()
    assert check.main(["pre", "aws"]) == 0
    assert 0.4 <= time.monotonic() - began < 5
    err = capsys.readouterr().err
    assert err.startswith("<4>")
    assert "not ready after 0.5 s (last error HTTPError); running anyway" in err
    assert Path(check.start_path("aws")).exists()


def test_the_configured_wait_is_sixty_seconds():
    assert _load().READY_WAIT_SECONDS == 60.0


# --- post-check against real runs --------------------------------------


def _real_run(check, cloud):
    return run_pipeline(Cloud(cloud), [ONE_IDENTITY[cloud]])


@pytest.mark.parametrize("cloud", ["aws", "gcp"])
def test_post_passes_after_a_real_run_that_pushed(check, monkeypatch, capsys, gateway, cloud):
    _set_env(check, monkeypatch, cloud, gateway.url)
    assert check.main(["pre", cloud]) == 0
    findings = _real_run(check, cloud)
    assert findings
    capsys.readouterr()
    assert check.main(["post", cloud]) == 0
    err = capsys.readouterr().err
    assert f"requested=1 in_dataset=1 identities_with_decision=1 decision_records={len(findings)}" in err
    assert "does not mean clean; a missing record means not evaluated" in err
    assert ONE_IDENTITY[cloud] not in err


def test_post_fails_when_the_push_was_rejected_although_the_engine_succeeded(check, monkeypatch, capsys, gateway):
    gateway.put_status = 500
    _set_env(check, monkeypatch, "gcp", gateway.url)
    assert check.main(["pre", "gcp"]) == 0
    assert _real_run(check, "gcp")  # the engine returns findings: the push is best-effort
    assert check.main(["post", "gcp"]) == 1
    err = capsys.readouterr().err
    assert "audit run complete" in err
    assert "no group for job ciem_engine_gcp" in err


def test_post_fails_when_the_only_push_is_older_than_the_run(check, monkeypatch, capsys, gateway):
    gateway.set_group({"job": "ciem_engine_gcp"}, time.time() - 3600)
    gateway.put_status = 500
    _set_env(check, monkeypatch, "gcp", gateway.url)
    assert check.main(["pre", "gcp"]) == 0
    _real_run(check, "gcp")
    assert check.main(["post", "gcp"]) == 1
    assert "is older than this run" in capsys.readouterr().err


@pytest.mark.parametrize(
    "labels",
    [{"job": "ciem_engine_aws"}, {"job": "ciem_engine_gcp", "instance": "elsewhere"}],
)
def test_another_group_does_not_count_as_this_push(check, monkeypatch, capsys, gateway, labels):
    gateway.put_status = 500
    _set_env(check, monkeypatch, "gcp", gateway.url)
    assert check.main(["pre", "gcp"]) == 0
    _real_run(check, "gcp")
    gateway.set_group(labels, time.time())
    assert check.main(["post", "gcp"]) == 1
    assert "no group for job ciem_engine_gcp" in capsys.readouterr().err


def test_post_fails_on_a_wrong_url(check, monkeypatch, capsys, gateway):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        closed = probe.getsockname()[1]
    _set_env(check, monkeypatch, "gcp", f"http://127.0.0.1:{closed}")
    assert check.main(["pre", "gcp"]) == 0
    assert _real_run(check, "gcp")
    assert check.main(["post", "gcp"]) == 1
    assert "cannot read the gateway (URLError)" in capsys.readouterr().err


def test_post_fails_on_an_unreadable_gateway_answer(check, monkeypatch, capsys, gateway):
    gateway.api_body = b"<html>not json</html>"
    _set_env(check, monkeypatch, "gcp", gateway.url)
    assert check.main(["pre", "gcp"]) == 0
    _real_run(check, "gcp")
    assert check.main(["post", "gcp"]) == 1
    assert "cannot read the gateway (JSONDecodeError)" in capsys.readouterr().err


def test_post_needs_the_start_time_from_pre(check, monkeypatch, capsys, gateway):
    _set_env(check, monkeypatch, "aws", gateway.url)
    assert check.main(["post", "aws"]) == 1
    assert "no usable start time from the pre-check (FileNotFoundError)" in capsys.readouterr().err


# --- post-check on SYNTHETIC audit records ------------------------------


def _synthetic(run_id="a" * 32, *, offset=1.0, status="ok", decisions=2, counted=None, in_dataset=1, end=True):
    stamp = (datetime.now(timezone.utc) + timedelta(seconds=offset)).isoformat()
    base = {"run_id": run_id, "timestamp": stamp, "cloud": "aws"}
    records = [{**base, "record_type": "run_start", "identities_requested": 1}]
    records += [{**base, "record_type": "decision", "identity_id": "EMP-SYNTHETIC"} for _ in range(decisions)]
    if end:
        records.append(
            {
                **base,
                "record_type": "run_end",
                "status": status,
                "identities_requested": 1,
                "identities_evaluated": in_dataset,
                "decision_count": decisions if counted is None else counted,
            }
        )
    return [json.dumps(r) for r in records]


def _post_on(check, monkeypatch, gateway, current, rotated=None):
    _set_env(check, monkeypatch, "aws", gateway.url)
    assert check.main(["pre", "aws"]) == 0
    path = Path(check.audit_path("aws"))
    if current is not None:
        path.write_text("".join(line + "\n" for line in current))
    if rotated is not None:
        Path(f"{path}.1").write_text("".join(line + "\n" for line in rotated))
    gateway.set_group({"job": "ciem_engine_aws"}, time.time() + 1)
    return check.main(["post", "aws"])


# Built inside the test: the record timestamps must be newer than its start.
@pytest.mark.parametrize(
    ("build", "reason"),
    [
        (lambda: None, "there is no audit log"),
        (lambda: [], "found 0"),
        (lambda: _synthetic(offset=-3600), "found 0"),
        (lambda: _synthetic() + _synthetic("b" * 32), "found 2"),
        (lambda: _synthetic(end=False), "one run_end record for the new run, found 0"),
        (lambda: _synthetic(status="error"), "did not end with status ok"),
        (lambda: _synthetic(counted=3), "does not match the 2 decision records"),
        (lambda: _synthetic(in_dataset=0), "no requested identity was in the dataset"),
        (lambda: _synthetic(in_dataset=None), "no requested identity was in the dataset"),
    ],
    ids=["no-log", "empty", "old-run", "two-runs", "no-end", "error", "count", "none-in-dataset", "null-in-dataset"],
)
def test_post_rejects_an_incomplete_audit_run(check, monkeypatch, capsys, gateway, build, reason):
    assert _post_on(check, monkeypatch, gateway, build()) == 1
    assert reason in capsys.readouterr().err


def test_a_run_split_by_rotation_is_still_complete(check, monkeypatch, gateway):
    lines = _synthetic(offset=1.0)
    assert _post_on(check, monkeypatch, gateway, current=lines[2:], rotated=lines[:2]) == 0


def test_a_cut_short_line_is_skipped_and_an_empty_run_is_not_a_failure(check, monkeypatch, capsys, gateway):
    assert _post_on(check, monkeypatch, gateway, ['{"record_type": "run_st'] + _synthetic(decisions=0)) == 0
    assert "decision_records=0" in capsys.readouterr().err


# --- the failure record -------------------------------------------------


def _monitor(monkeypatch, **values):
    for name, value in values.items():
        monkeypatch.setenv(f"MONITOR_{name.upper()}", value)


def test_failed_writes_a_journal_line_and_appends_a_0600_record(check, monkeypatch, capsys):
    _monitor(monkeypatch, service_result="exit-code", exit_code="exited", exit_status="1", invocation_id="0" * 32)
    assert check.main(["failed", "gcp"]) == 0
    _monitor(monkeypatch, service_result="timeout", exit_code="killed", exit_status="TERM")
    assert check.main(["failed", "gcp"]) == 0
    err = capsys.readouterr().err.splitlines()
    assert all(line.startswith("<3>ciem-engine gcp: scheduled run unit FAILED") for line in err)
    assert "missing record means not evaluated" in err[0]
    path = Path(check.failures_path("gcp"))
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    records = [json.loads(line) for line in path.read_text().splitlines()]
    assert [r["service_result"] for r in records] == ["exit-code", "timeout"]
    assert records[0]["unit"] == "ciem-engine@gcp.service"
    assert records[0]["record_type"] == "unit_failed"
    assert records[1]["exit_status"] == "TERM"


def test_unexpected_monitor_values_are_recorded_as_null(check, monkeypatch, capsys):
    _monitor(monkeypatch, service_result="unexpected text", exit_code="x\ny", exit_status="1; id", invocation_id="zz")
    assert check.main(["failed", "aws"]) == 0
    assert "unexpected text" not in capsys.readouterr().err
    record = json.loads(Path(check.failures_path("aws")).read_text())
    assert [record[k] for k in ("service_result", "exit_code", "exit_status", "invocation_id")] == [None] * 4


@pytest.mark.parametrize("problem", ["symlink", "group-readable", "fifo", "no-directory"])
def test_failed_still_logs_when_the_record_cannot_be_written(check, monkeypatch, capsys, tmp_path, problem):
    path = Path(check.failures_path("aws"))
    if problem == "symlink":
        target = tmp_path / "target"
        target.touch(mode=0o600)
        path.symlink_to(target)
    elif problem == "group-readable":
        path.touch()
        path.chmod(0o640)
    elif problem == "fifo":
        os.mkfifo(path, 0o600)
    else:
        monkeypatch.setattr(check, "LOG_DIR", str(tmp_path / "missing"))
    assert check.main(["failed", "aws"]) == 1
    err = capsys.readouterr().err
    assert "scheduled run unit FAILED" in err
    assert "failed step failed:" in err


# --- the URL never reaches any output ----------------------------------

# Runs the script in its own process, so tracebacks and anything written below
# Python's sys.stderr would be captured too. Name resolution of the canary host
# fails with the host in the exception text, without touching the network.
_HARNESS = """
import importlib.util, socket, sys, urllib.error, urllib.request, http.client
script, log_dir, run_dir, mode, command, instance = sys.argv[1:]
spec = importlib.util.spec_from_file_location("c", script)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module.LOG_DIR, module.RUNTIME_BASE = log_dir, run_dir
module.READY_WAIT_SECONDS, module.READY_INTERVAL_SECONDS = 0.2, 0.05
real = socket.getaddrinfo
def getaddrinfo(host, *args, **kwargs):
    if "canary" in str(host):
        raise socket.gaierror(-2, "Name or service not known: " + str(host))
    return real(host, *args, **kwargs)
socket.getaddrinfo = getaddrinfo
if mode != "resolve":
    kinds = {
        "ValueError": ValueError,
        "InvalidURL": http.client.InvalidURL,
        "URLError": urllib.error.URLError,
        "OSError": OSError,
        "RuntimeError": RuntimeError,
    }
    def urlopen(url, *args, **kwargs):
        raise kinds[mode]("failure while opening " + url)
    urllib.request.urlopen = urlopen
sys.exit(module.main([command, instance]))
"""


def _isolated(check, command, url, mode="resolve", interpreter=sys.executable):
    env = {
        "PATH": "/usr/bin",
        "CIEM_AUDIT_LOG_PATH": check.audit_path("aws"),
        "CIEM_PUSHGATEWAY_URL": url,
        "MONITOR_SERVICE_RESULT": url,
        "MONITOR_EXIT_STATUS": url,
        "MONITOR_UNIT": url,
        "MONITOR_INVOCATION_ID": url,
    }
    argv = [interpreter, "-I", "-B", "-c", _HARNESS, str(SCRIPT), check.LOG_DIR, check.RUNTIME_BASE, mode]
    return subprocess.run(argv + [command, "aws"], env=env, capture_output=True, text=True, timeout=60)


def _assert_no_canary(check, done):
    assert CANARY not in done.stdout
    assert CANARY not in done.stderr
    assert "Traceback" not in done.stderr
    root = Path(check.LOG_DIR).parent
    for path in root.rglob("*"):
        if path.is_file():
            assert CANARY.encode() not in path.read_bytes(), path


def _prepare_complete_run(check):
    Path(check.start_path("aws")).write_text(repr(time.time() - 5))
    Path(check.audit_path("aws")).write_text("".join(line + "\n" for line in _synthetic()))


@pytest.mark.parametrize(
    "url",
    [
        f"http://{CANARY}.invalid:9091",
        f"http://{CANARY} .invalid:9091",
        f"http://{CANARY}\x01.invalid:9091",
        f"http://user:{CANARY}@{CANARY}.invalid:9091",
        f"ftp://{CANARY}.invalid",
        f"{CANARY}.invalid:9091",
        f"http://{CANARY}.invalid:{CANARY}",
        f"http://[{CANARY}",
        f"http://{CANARY}.invalid:9091?q={CANARY}",
    ],
)
@pytest.mark.parametrize("command", ["pre", "post", "failed"])
def test_the_url_never_appears_in_any_output(check, command, url):
    _prepare_complete_run(check)
    done = _isolated(check, command, url)
    valid = url == f"http://{CANARY}.invalid:9091"
    expected = 0 if command == "failed" or (command == "pre" and valid) else 1
    assert done.returncode == expected, done.stderr
    assert done.stderr.startswith("<")
    _assert_no_canary(check, done)


@pytest.mark.parametrize("mode", ["ValueError", "InvalidURL", "URLError", "OSError", "RuntimeError"])
@pytest.mark.parametrize("command", ["pre", "post"])
def test_exception_text_holding_the_url_is_never_printed(check, command, mode):
    _prepare_complete_run(check)
    done = _isolated(check, command, f"http://{CANARY}.invalid:9091", mode)
    assert mode in done.stderr  # the failing call was reached and named by class only
    assert done.returncode == (0 if command == "pre" else 1)
    _assert_no_canary(check, done)


@NEEDS_SYSTEM_PYTHON
def test_the_handler_works_on_the_system_interpreter_its_unit_names(check):
    done = _isolated(check, "failed", f"http://{CANARY}.invalid:9091", interpreter=SYSTEM_PYTHON)
    assert done.returncode == 0, done.stderr
    assert "scheduled run unit FAILED" in done.stderr
    record = json.loads(Path(check.failures_path("aws")).read_text())
    assert record["record_type"] == "unit_failed"
    _assert_no_canary(check, done)


def test_an_unexpected_error_prints_only_its_class(check, monkeypatch, capsys, gateway):
    _set_env(check, monkeypatch, "aws", gateway.url)

    def explode(instance):
        raise RuntimeError(f"text holding {CANARY}")

    monkeypatch.setitem(check.COMMANDS, "pre", explode)
    assert check.main(["pre", "aws"]) == 1
    assert capsys.readouterr().err == "<3>ciem-engine aws: pre step failed: RuntimeError\n"


# --- the script itself --------------------------------------------------


def test_the_script_is_stdlib_only_and_runs_no_other_program():
    tree = ast.parse(SCRIPT.read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module.split(".")[0])
    assert imported <= set(sys.stdlib_module_names)
    assert not imported & {"subprocess", "multiprocessing", "pty", "shutil", "logging", "traceback"}
    attributes = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert not attributes & {"system", "popen", "execv", "execve", "execvp", "spawnv", "posix_spawn", "fork"}
