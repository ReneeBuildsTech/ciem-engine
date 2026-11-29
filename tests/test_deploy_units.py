"""
Tests for the deploy files of the scheduled run: units, environment template,
logrotate stanza and the guarded scripts' dry runs. No root, no systemd state
and no network. The logrotate tests run the real logrotate as the current user
on copies of the stanza that point under pytest's tmp paths.
"""

import gzip
import grp
import hashlib
import importlib.util
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from ciem_engine.cli import build_parser
from ciem_engine.models import Cloud
from ciem_engine.pipeline import run_pipeline

REPO = Path(__file__).resolve().parents[1]
DEPLOY = REPO / "deploy"
UNITS = DEPLOY / "systemd"
SERVICE = UNITS / "ciem-engine@.service"
TIMER = UNITS / "ciem-engine@.timer"
FAILURE = UNITS / "ciem-engine-failure@.service"
LOGROTATE_STANZA = DEPLOY / "ciem-engine.logrotate"
ENV_EXAMPLE = DEPLOY / "ciem-engine.env.example"
VENV_BIN = "/opt/ciem-engine/venv/bin/"
CHECK_PATH = "/opt/ciem-engine/bin/ciem-run-check.py"
HANDLER_PYTHON = "/usr/bin/python3"
# --- what some tests need beyond Python, and why they skip without it -----

SYSTEM_PATH = "/usr/bin:/usr/sbin"


def _missing(*programs: str) -> list[str]:
    return [name for name in programs if shutil.which(name, path=SYSTEM_PATH) is None]


def _system_python_is_new_enough() -> bool:
    try:
        probe = [HANDLER_PYTHON, "-I", "-B", "-c", "import sys; sys.exit(sys.version_info < (3, 11))"]
        return subprocess.run(probe, capture_output=True, timeout=60).returncode == 0
    except OSError:
        return False


def _needs(*programs: str):
    """Skips, naming what is absent. The deploy scripts target Linux with GNU tools."""
    missing = _missing(*programs)
    if not sys.platform.startswith("linux"):
        return pytest.mark.skipif(True, reason="the deploy scripts need Linux with GNU tools")
    return pytest.mark.skipif(bool(missing), reason=f"not installed in {SYSTEM_PATH}: {', '.join(missing)}")


NEEDS_BASH = _needs("bash")
NEEDS_SCRIPT_TOOLS = _needs(
    "bash", "cut", "dirname", "find", "getent", "id", "ls", "realpath", "sed", "sha256sum", "sort"
)
NEEDS_GIT = _needs("bash", "cut", "date", "find", "git", "sed", "sha256sum", "sort", "tar", "xargs")
NEEDS_SYSTEM_PYTHON = pytest.mark.skipif(
    not _system_python_is_new_enough(), reason=f"{HANDLER_PYTHON} 3.11 or newer is not available"
)
LOGROTATE = shutil.which("logrotate", path=SYSTEM_PATH)
NEEDS_LOGROTATE = _needs("logrotate", "gzip")


def _user_name() -> str:
    """By effective uid: $USER can name someone else, as in a user namespace."""
    return pwd.getpwuid(os.geteuid()).pw_name


def _check_module():
    spec = importlib.util.spec_from_file_location("ciem_run_check", DEPLOY / "bin" / "ciem-run-check.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _unit(path: Path) -> dict[tuple[str, str], list[str]]:
    """Section and key to every value, in order: systemd keys may repeat."""
    values: dict[tuple[str, str], list[str]] = {}
    section = None
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("["):
            section = line.strip("[]")
            continue
        key, separator, value = line.partition("=")
        assert separator and section, line
        values.setdefault((section, key), []).append(value)
    return values


def _one(unit, key, section="Service"):
    values = unit[(section, key)]
    assert len(values) == 1, (key, values)
    return values[0]


# --- units --------------------------------------------------------------


def _commands(path):
    return [v for (_, key), values in _unit(path).items() if key.startswith("Exec") for v in values]


def test_every_command_of_the_run_is_an_absolute_path_into_the_venv():
    commands = _commands(SERVICE)
    assert len(commands) == 3
    for command in commands:
        words = command.split()
        assert words[0].startswith(VENV_BIN), command
        if Path(words[0]).name.startswith("python"):
            assert words[1:4] == ["-I", "-B", CHECK_PATH], command


def test_the_failure_handler_runs_on_an_absolute_interpreter_outside_the_venv():
    """The reporter must not depend on the environment whose failure it reports."""
    assert _commands(FAILURE) == [f"{HANDLER_PYTHON} -I -B {CHECK_PATH} failed %i"]
    assert Path(HANDLER_PYTHON).is_absolute() and not HANDLER_PYTHON.startswith("/opt/")
    active = [line for line in FAILURE.read_text().splitlines() if not line.startswith("#")]
    assert not [line for line in active if "venv" in line]


def test_the_run_command_is_the_console_script_without_json():
    unit = _unit(SERVICE)
    command = _one(unit, "ExecStart")
    assert command == f"{VENV_BIN}ciem-engine run --cloud %i --all"
    assert _one(unit, "StandardOutput") == "null"
    assert _one(unit, "StandardError") == "journal"
    for cloud in ("aws", "gcp"):
        args = build_parser().parse_args(command.replace("%i", cloud).split()[1:])
        assert (args.cloud, args.all, args.json) == (cloud, True, False)


def test_the_check_runs_before_and_after_the_run():
    unit = _unit(SERVICE)
    assert _one(unit, "ExecStartPre").endswith(f"{CHECK_PATH} pre %i")
    assert _one(unit, "ExecStartPost").endswith(f"{CHECK_PATH} post %i")
    assert _one(_unit(FAILURE), "ExecStart").endswith(f"{CHECK_PATH} failed %i")


def test_the_service_and_the_check_script_agree_on_paths_and_time():
    unit, check = _unit(SERVICE), _check_module()
    assert _one(unit, "Type") == "oneshot"
    assert _one(unit, "User") == _one(unit, "Group") == "ciem-engine"
    assert _one(unit, "WorkingDirectory") == "/opt/ciem-engine"
    # No leading "-": a missing environment file must fail the run.
    assert _one(unit, "EnvironmentFile") == "/etc/ciem-engine/ciem-engine.env"
    assert unit[("Service", "Environment")] == [
        f"CIEM_AUDIT_LOG_PATH={check.audit_path('%i')}",
        "PYTHONDONTWRITEBYTECODE=1",
    ]
    assert check.LOG_DIR == f"/var/log/{_one(unit, 'LogsDirectory')}"
    assert check.start_path("%i") == f"/run/{_one(unit, 'RuntimeDirectory')}/start"
    assert _one(unit, "LogsDirectoryMode") == "0700"
    assert _one(unit, "UMask") == "0077"
    # The gateway wait, the engine's 30 s push timeout and the post-check fit.
    assert int(_one(unit, "TimeoutStartSec")) >= check.READY_WAIT_SECONDS + 90


def test_a_failed_run_starts_the_failure_unit():
    assert _one(_unit(SERVICE), "OnFailure", "Unit") == "ciem-engine-failure@%i.service"
    handler = _unit(FAILURE)
    assert _one(handler, "User") == "ciem-engine"
    assert _one(handler, "LogsDirectory") == "ciem-engine"
    assert _one(handler, "LogsDirectoryMode") == "0700"
    assert ("Service", "EnvironmentFile") not in handler
    assert ("Service", "Environment") not in handler
    assert _one(handler, "PrivateNetwork") == "yes"
    assert ("Unit", "OnFailure") not in handler


HARDENING = {
    "NoNewPrivileges": "yes",
    "ProtectSystem": "strict",
    "ProtectHome": "yes",
    "PrivateTmp": "yes",
    "PrivateDevices": "yes",
    "ProtectKernelTunables": "yes",
    "ProtectKernelModules": "yes",
    "ProtectKernelLogs": "yes",
    "ProtectControlGroups": "yes",
    "ProtectClock": "yes",
    "ProtectHostname": "yes",
    "ProtectProc": "invisible",
    "RestrictNamespaces": "yes",
    "RestrictRealtime": "yes",
    "RestrictSUIDSGID": "yes",
    "LockPersonality": "yes",
    "MemoryDenyWriteExecute": "yes",
    "RemoveIPC": "yes",
    "CapabilityBoundingSet": "",
    "AmbientCapabilities": "",
    "SystemCallArchitectures": "native",
}


@pytest.mark.parametrize(
    ("path", "families", "syscalls"),
    [
        (SERVICE, "AF_INET AF_INET6 AF_UNIX", ["@system-service", "~@privileged @resources", "mbind"]),
        (FAILURE, "AF_UNIX", ["@system-service", "~@privileged @resources"]),
    ],
    ids=["run", "failure"],
)
def test_hardening_baseline_is_not_loosened_unnoticed(path, families, syscalls):
    unit = _unit(path)
    assert {key: _one(unit, key) for key in HARDENING} == HARDENING
    assert _one(unit, "RestrictAddressFamilies") == families
    assert unit[("Service", "SystemCallFilter")] == syscalls
    assert ("Service", "ReadWritePaths") not in unit


def test_the_timer_is_daily_persistent_and_per_cloud():
    timer = _unit(TIMER)
    assert _one(timer, "OnCalendar", "Timer") == "*-*-* 06:20:00 UTC"
    assert _one(timer, "RandomizedDelaySec", "Timer") == "5min"
    assert _one(timer, "Persistent", "Timer") == "true"
    assert _one(timer, "Unit", "Timer") == "ciem-engine@%i.service"
    assert _one(timer, "WantedBy", "Install") == "timers.target"
    # Only the timer is enabled; the service has no install section.
    assert not any(section == "Install" for section, _ in _unit(SERVICE))


@pytest.mark.parametrize("path", [SERVICE, TIMER, FAILURE], ids=lambda p: p.name)
def test_units_say_the_data_is_synthetic_or_never_see_it(path):
    if path != FAILURE:
        assert "synthetic fixtures" in _one(_unit(path), "Description", "Unit")


# --- no URL in the repository's deploy files ----------------------------


@pytest.mark.parametrize(
    "path", [SERVICE, TIMER, FAILURE, ENV_EXAMPLE, LOGROTATE_STANZA], ids=lambda p: p.name
)
def test_no_url_is_written_into_deploy_files(path):
    active = [line for line in path.read_text().splitlines() if not line.lstrip().startswith("#")]
    assert not [line for line in active if "://" in line]
    if path != ENV_EXAMPLE:
        assert not [line for line in active if "CIEM_PUSHGATEWAY_URL" in line]


def test_the_environment_template_sets_only_an_empty_gateway_url():
    settings = [line for line in ENV_EXAMPLE.read_text().splitlines() if line and not line.startswith("#")]
    assert settings == ["CIEM_PUSHGATEWAY_URL="]


# --- logrotate ----------------------------------------------------------


def test_the_stanza_covers_both_logs_and_recreates_them_private():
    check = _check_module()
    text = LOGROTATE_STANZA.read_text()
    head = next(line for line in text.splitlines() if line.endswith("{"))
    assert head.split()[:-1] == [check.audit_path("*"), check.failures_path("*")]
    body = [line.strip() for line in text.split("{", 1)[1].split("}", 1)[0].splitlines() if line.strip()]
    assert body == [
        "su ciem-engine ciem-engine",
        "size 10M",
        "rotate 5",
        "compress",
        "delaycompress",
        "missingok",
        "notifempty",
        "nodateext",
        "create 0600 ciem-engine ciem-engine",
    ]


def _local_logrotate(tmp_path, stanza):
    """The stanza, for the current user and a tmp log directory, under a
    configuration that sets dateext the way the distribution's does."""
    logs = tmp_path.resolve() / "log"
    logs.mkdir(mode=0o700)
    user, group = _user_name(), grp.getgrgid(os.getegid()).gr_name
    stanza = stanza.replace("/var/log/ciem-engine", str(logs)).replace("ciem-engine ciem-engine", f"{user} {group}")
    config = tmp_path / "logrotate.conf"
    config.write_text("dateext\n" + stanza)
    config.chmod(0o600)

    def rotate():
        return subprocess.run(
            [LOGROTATE, "--force", "--state", str(tmp_path / "state"), str(config)], capture_output=True, text=True
        )

    return logs, rotate


@NEEDS_LOGROTATE
def test_two_same_day_rotations_leave_logs_the_next_run_can_write(tmp_path, monkeypatch):
    logs, rotate = _local_logrotate(tmp_path, LOGROTATE_STANZA.read_text())
    audit, failures = logs / "audit-gcp.jsonl", logs / "failures-gcp.jsonl"
    monkeypatch.setenv("CIEM_AUDIT_LOG_PATH", str(audit))
    check = _check_module()
    monkeypatch.setattr(check, "LOG_DIR", str(logs))

    for _ in range(3):
        run_pipeline(Cloud.GCP, ["sa-cicd-deploy@eng-prod-5f2a1.iam.gserviceaccount.com"])
        assert check.main(["failed", "gcp"]) == 0
        before = audit.read_bytes()
        done = rotate()
        assert done.returncode == 0, done.stderr
        for path in (audit, failures):
            assert path.stat().st_size == 0
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert Path(f"{audit}.1").read_bytes() == before

    run_pipeline(Cloud.GCP, ["sa-cicd-deploy@eng-prod-5f2a1.iam.gserviceaccount.com"])
    assert audit.stat().st_size > 0
    for path in (audit, failures):
        assert Path(f"{path}.1").exists() and Path(f"{path}.3.gz").exists()
        assert gzip.decompress(Path(f"{path}.2.gz").read_bytes())


@NEEDS_LOGROTATE
def test_without_nodateext_a_second_same_day_rotation_is_skipped(tmp_path):
    """Why the stanza sets nodateext."""
    stanza = LOGROTATE_STANZA.read_text().replace("    nodateext\n", "")
    logs, rotate = _local_logrotate(tmp_path, stanza)
    audit = logs / "audit-aws.jsonl"
    results = []
    for _ in range(2):
        audit.write_text("{}\n")
        audit.chmod(0o600)
        results.append(rotate())
    assert results[0].returncode == 0, results[0].stderr
    assert results[1].returncode != 0
    assert "already exists, skipping rotation" in results[1].stderr
    assert audit.read_text() == "{}\n"


# --- guarded scripts: dry runs and refusals -----------------------------

NOT_ROOT = pytest.mark.skipif(os.geteuid() == 0, reason="these refusals only apply to a non-root user")


def _script(name, *args, home, go=None):
    env = {"PATH": "/usr/bin:/usr/sbin", "HOME": str(home)}
    if go is not None:
        env["GO"] = go
    return subprocess.run(
        ["/usr/bin/bash", str(DEPLOY / name), *map(str, args)], env=env, capture_output=True, text=True, timeout=60
    )


def _stage(tmp_path) -> Path:
    stage = tmp_path / "stage"
    shutil.copytree(DEPLOY, stage / "deploy")
    (stage / "wheels").mkdir()
    for name in ("ciem_engine", "identity_fixtures"):
        (stage / "wheels" / f"{name}-0.0.0-py3-none-any.whl").write_bytes(name.encode())
    (stage / "manifest.txt").write_text("source: SYNTHETIC test stage\n")
    files = sorted(p for p in stage.rglob("*") if p.is_file())
    (stage / "SHA256SUMS").write_text(
        "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(stage)}\n" for p in files)
    )
    return stage


@NEEDS_BASH
@pytest.mark.parametrize("name", ["install.sh", "uninstall.sh", "build-wheelhouse.sh"])
def test_scripts_parse(name):
    done = subprocess.run(["/usr/bin/bash", "-n", str(DEPLOY / name)], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    assert os.access(DEPLOY / name, os.X_OK)


@NEEDS_SCRIPT_TOOLS
@NEEDS_SYSTEM_PYTHON
def test_install_dry_run_lists_the_steps_and_masks_the_user_and_home(tmp_path):
    done = _script("install.sh", "--stage", _stage(tmp_path), home=tmp_path)
    out = done.stdout
    assert done.returncode == 0, out
    assert "mode: DRY RUN" in out and "DRY RUN complete: nothing was changed." in out
    for step in (
        "--no-index --no-deps",
        "/etc/systemd/system/ciem-engine@.timer",
        "/etc/logrotate.d/ciem-engine",
        "restorecon",
        "would run: systemctl daemon-reload",
    ):
        assert step in out
    assert not [line for line in out.splitlines() if line.startswith("+ ")]
    assert "systemctl enable" not in out
    assert str(tmp_path) not in out and "<home>" in out
    user = _user_name()
    if user != "root":
        assert not re.search(rf"\b{re.escape(user)}\b", out)


@NEEDS_SCRIPT_TOOLS
@pytest.mark.parametrize(
    ("tamper", "reason"),
    [
        (lambda s: (s / "deploy/ciem-engine.logrotate").write_text("changed\n"), "checksums do not match"),
        (lambda s: (s / "wheels/extra-1.0-py3-none-any.whl").write_bytes(b"x"), "differ from the list"),
        (lambda s: (s / "deploy/link").symlink_to("/etc/hostname"), "contains a symlink"),
        (lambda s: (s / "SHA256SUMS").unlink(), "not a stage"),
    ],
    ids=["changed-file", "extra-wheel", "symlink", "no-checksums"],
)
def test_install_refuses_a_stage_that_does_not_match_its_checksums(tmp_path, tamper, reason):
    stage = _stage(tmp_path)
    tamper(stage)
    done = _script("install.sh", "--stage", stage, home=tmp_path)
    assert done.returncode != 0
    assert reason in done.stdout
    assert "would run" not in done.stdout


@NOT_ROOT
@NEEDS_SCRIPT_TOOLS
@pytest.mark.parametrize(
    ("name", "args"),
    [
        ("install.sh", ["--stage", "unused"]),
        ("install.sh", ["--enable-timers"]),
        ("uninstall.sh", []),
        ("uninstall.sh", ["--purge"]),
    ],
)
def test_go_refuses_without_root(tmp_path, name, args):
    done = _script(name, *args, home=tmp_path, go="1")
    assert done.returncode != 0
    assert done.stdout == "STOP: GO=1 needs root\n"


@NEEDS_SCRIPT_TOOLS
@pytest.mark.parametrize(
    ("name", "args", "go"),
    [
        ("install.sh", [], None),
        ("install.sh", ["--unknown"], None),
        ("install.sh", ["--stage"], None),
        ("uninstall.sh", ["--everything"], None),
        ("uninstall.sh", [], "yes"),
    ],
)
def test_scripts_refuse_unknown_arguments(tmp_path, name, args, go):
    done = _script(name, *args, home=tmp_path, go=go)
    assert done.returncode != 0
    assert "STOP:" in done.stdout
    assert "would run" not in done.stdout


@NEEDS_SCRIPT_TOOLS
def test_uninstall_keeps_the_user_logs_and_environment_file_by_default(tmp_path):
    done = _script("uninstall.sh", home=tmp_path)
    assert done.returncode == 0, done.stdout
    assert "kept: user ciem-engine, /var/log/ciem-engine" in done.stdout
    assert "/etc/ciem-engine/ciem-engine.env" in done.stdout
    assert "would run: rm -rf -- /var/log/ciem-engine" not in done.stdout
    assert "userdel" not in done.stdout


@NEEDS_SCRIPT_TOOLS
def test_purge_is_explicit_and_still_a_dry_run_without_go(tmp_path):
    done = _script("uninstall.sh", "--purge", home=tmp_path)
    assert done.returncode == 0, done.stdout
    assert "PURGE: permanently deletes /var/log/ciem-engine" in done.stdout
    assert "would run: rm -rf -- /var/log/ciem-engine /etc/ciem-engine" in done.stdout
    assert not [line for line in done.stdout.splitlines() if line.startswith("+ ")]


@NOT_ROOT
@NEEDS_SCRIPT_TOOLS
@pytest.mark.parametrize(
    ("out", "reason"),
    [(REPO / "stage-inside-repo", "outside the repository"), (None, "not an empty directory")],
    ids=["inside-repo", "not-empty"],
)
def test_the_stage_builder_refuses_an_unsafe_output_directory(tmp_path, out, reason):
    if out is None:
        out = tmp_path / "used"
        out.mkdir()
        (out / "file").touch()
    done = _script("build-wheelhouse.sh", "--out", out, home=tmp_path)
    assert done.returncode != 0
    assert reason in done.stderr
    assert not (REPO / "stage-inside-repo").exists()


# --- the stage builder's manifest ---------------------------------------


def _source_repo(tmp_path):
    """A throwaway git repository with one commit, then a changed, an untracked
    and an ignored file. Its git ignores the user's configuration."""
    repo = tmp_path / "repo"
    (repo / "deploy" / "systemd").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / ".gitignore").write_text("ignored.txt\n")
    (repo / "deploy" / "systemd" / "a.service").write_text("committed unit\n")
    (repo / "tests" / "test_a.py").write_text("# committed test\n")
    env = {"PATH": SYSTEM_PATH, "HOME": str(tmp_path), "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
    identity = ["-c", "user.name=test", "-c", "user.email=test@example.invalid"]
    for args in (["init", "--quiet"], ["add", "-A"], [*identity, "commit", "--quiet", "-m", "one"]):
        subprocess.run(["git", "-C", str(repo), *args], env=env, check=True, capture_output=True)
    head = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], env=env, check=True, capture_output=True, text=True
    ).stdout.strip()
    (repo / "deploy" / "systemd" / "a.service").write_text("edited unit\n")
    (repo / "deploy" / "new.sh").write_text("untracked script\n")
    (repo / "deploy" / "ignored.txt").write_text("ignored\n")
    return repo, env, head


def _manifest(tmp_path, repo, env, worktree):
    dest = tmp_path / "export"
    dest.mkdir()
    freeze = tmp_path / "freeze.txt"
    freeze.write_text("ciem-engine @ file:///SYNTHETIC/path\nnumpy==0.0.0\n")
    script = (
        'source "$1"; line=$(export_source "$2" "$3" HEAD "$4"); '
        'write_manifest "$line" "$3" SYNTHETIC-FIXTURES-COMMIT 0.0.0 "$5"'
    )
    argv = ["/usr/bin/bash", "-c", script, "bash", DEPLOY / "build-wheelhouse.sh", repo, dest, worktree, freeze]
    done = subprocess.run(list(map(str, argv)), env=env, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    return done.stdout


def _sum_line(relative: str, content: str) -> str:
    return f"  {hashlib.sha256(content.encode()).hexdigest()}  {relative}\n"


@NEEDS_GIT
def test_a_worktree_manifest_names_no_source_commit_and_hashes_every_deploy_file(tmp_path):
    repo, env, head = _source_repo(tmp_path)
    manifest = _manifest(tmp_path, repo, env, 1)
    assert manifest.startswith("source=worktree (uncommitted)\n")
    assert head not in manifest and head[:7] not in manifest
    assert _sum_line("deploy/systemd/a.service", "edited unit\n") in manifest
    assert _sum_line("deploy/new.sh", "untracked script\n") in manifest
    assert _sum_line("tests/test_a.py", "# committed test\n") in manifest
    assert "ignored.txt" not in manifest
    assert "  ciem-engine (this source)\n" in manifest and "SYNTHETIC/path" not in manifest


@NEEDS_GIT
def test_a_clean_worktree_is_still_not_reported_as_a_commit(tmp_path):
    repo, env, head = _source_repo(tmp_path)
    subprocess.run(["git", "-C", str(repo), "checkout", "--quiet", "--", "."], env=env, check=True)
    (repo / "deploy" / "new.sh").unlink()
    manifest = _manifest(tmp_path, repo, env, 1)
    assert manifest.startswith("source=worktree (uncommitted)\n")
    assert head[:7] not in manifest


@NEEDS_GIT
def test_a_commit_manifest_names_the_commit_and_hashes_the_committed_files(tmp_path):
    repo, env, head = _source_repo(tmp_path)
    manifest = _manifest(tmp_path, repo, env, 0)
    assert manifest.startswith(f"source=commit {head}\n")
    assert _sum_line("deploy/systemd/a.service", "committed unit\n") in manifest
    assert "new.sh" not in manifest


@NEEDS_BASH
@pytest.mark.parametrize("inherited", [None, "false"])
def test_the_stage_builder_turns_the_pip_cache_off_for_its_child_processes(tmp_path, inherited):
    """A cached wheel would stand in for the clone of the pinned dependency."""
    env = {"PATH": SYSTEM_PATH, "HOME": str(tmp_path)}
    if inherited is not None:
        env["PIP_NO_CACHE_DIR"] = inherited
    argv = ["/usr/bin/bash", "-c", 'source "$1"; /usr/bin/env', "bash", str(DEPLOY / "build-wheelhouse.sh")]
    done = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    assert "PIP_NO_CACHE_DIR=1" in done.stdout.splitlines()


@NEEDS_SCRIPT_TOOLS
def test_the_stage_builder_takes_a_revision_or_the_worktree_not_both(tmp_path):
    done = _script("build-wheelhouse.sh", "--out", tmp_path / "stage", "--worktree", "--rev", "HEAD", home=tmp_path)
    assert done.returncode != 0
    assert "exclude each other" in done.stderr
    assert not (tmp_path / "stage").exists()
