"""
ciem-run-check.py -- pre-check, post-check and failure record for the
scheduled ciem-engine run (deploy/systemd/). That run is over synthetic
fixtures only and demonstrates a deployment pattern.

  pre INSTANCE     before the run: audit path and Pushgateway URL shape, a
                   bounded wait for the gateway, then the start time
  post INSTANCE    after the run: exactly one new, complete audit run, and a
                   push to the gateway newer than the start time
  failed INSTANCE  from the OnFailure= unit: one error-level journal line and
                   one record appended to failures-INSTANCE.jsonl

INSTANCE is aws or gcp. A run that passes is not a "clean" result, and a
missing record means "not evaluated".

Standard library only, and it runs no other program. It never prints the
Pushgateway URL: every message is written here, and for an unexpected error
only the exception class name is printed, never its text. Everything goes to
stderr, because the run unit discards stdout.
"""

import json
import os
import re
import stat
import sys
import time
import unicodedata
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlsplit

INSTANCES = ("aws", "gcp")
LOG_DIR = "/var/log/ciem-engine"
RUNTIME_BASE = "/run"
URL_ENV = "CIEM_PUSHGATEWAY_URL"
AUDIT_ENV = "CIEM_AUDIT_LOG_PATH"

# About five times the one measured boot, where the gateway was listening
# 12.4 s after network-online.target (docs/ARCHITECTURE.md, "Scheduled runs").
READY_WAIT_SECONDS = 60.0
READY_INTERVAL_SECONDS = 2.0
REQUEST_TIMEOUT_SECONDS = 5.0
PUSH_CHECK_ATTEMPTS = 3

# sd-daemon priority prefixes, honoured by journald on a service's stderr.
ERROR, WARNING, INFO = "<3>", "<4>", "<6>"


class CheckFailed(Exception):
    """A failed check. The message is safe to print: it is built here from
    literals, numbers, fixed paths and exception class names."""


def say(priority: str, instance: str, message: str) -> None:
    print(f"{priority}ciem-engine {instance}: {message}", file=sys.stderr, flush=True)


def audit_path(instance: str) -> str:
    return f"{LOG_DIR}/audit-{instance}.jsonl"


def failures_path(instance: str) -> str:
    return f"{LOG_DIR}/failures-{instance}.jsonl"


def start_path(instance: str) -> str:
    return f"{RUNTIME_BASE}/ciem-engine-{instance}/start"


def check_audit_env(instance: str) -> None:
    """The unit must hand the engine exactly this cloud's audit file. The
    audit writer refuses a symlink at the file itself but follows one in a
    parent directory, so the parents are checked here."""
    if os.environ.get(AUDIT_ENV) != audit_path(instance):
        raise CheckFailed(f"{AUDIT_ENV} is not {audit_path(instance)}")
    if os.path.realpath(LOG_DIR) != LOG_DIR:
        raise CheckFailed(f"{LOG_DIR} or one of its parents is a symlink")


def gateway_url() -> str:
    """The configured base URL, or CheckFailed. Never echoes the value."""
    url = os.environ.get(URL_ENV, "")
    if not url:
        raise CheckFailed(f"{URL_ENV} is not set or empty")
    if any(char.isspace() or unicodedata.category(char).startswith("C") for char in url):
        raise CheckFailed(f"{URL_ENV} contains whitespace or a control character")
    try:
        parts = urlsplit(url)
        host = parts.hostname
        parts.port  # raises ValueError for a port that is not a valid number
    except ValueError as exc:
        raise CheckFailed(f"{URL_ENV} does not parse ({type(exc).__name__})") from None
    if parts.scheme not in ("http", "https"):
        raise CheckFailed(f"{URL_ENV} must start with http:// or https://")
    if "@" in parts.netloc:
        raise CheckFailed(f"{URL_ENV} must not contain a user name or password")
    if not host:
        raise CheckFailed(f"{URL_ENV} has no host")
    if "?" in url or "#" in url:
        raise CheckFailed(f"{URL_ENV} must not contain a query or a fragment")
    return url.rstrip("/")


def fetch(url: str, timeout: float) -> bytes:
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return response.read()


def wait_for_gateway(base: str) -> str | None:
    """Polls /-/ready until it answers or the wait is used up. Returns None
    when ready, else the last exception class name."""
    deadline = time.monotonic() + READY_WAIT_SECONDS
    while True:
        remaining = max(deadline - time.monotonic(), 0.1)
        try:
            fetch(f"{base}/-/ready", min(REQUEST_TIMEOUT_SECONDS, remaining))
            return None
        except Exception as exc:
            error = type(exc).__name__
        if time.monotonic() + READY_INTERVAL_SECONDS >= deadline:
            return error
        time.sleep(READY_INTERVAL_SECONDS)


def pre(instance: str) -> int:
    check_audit_env(instance)
    base = gateway_url()
    error = wait_for_gateway(base)
    if error is None:
        say(INFO, instance, "pre-check passed; the gateway is ready")
    else:
        # A metrics outage must not stop the evaluation or its audit record.
        say(
            WARNING,
            instance,
            f"gateway not ready after {READY_WAIT_SECONDS:g} s (last error {error}); "
            "running anyway, the post-check decides",
        )
    with open(start_path(instance), "w", encoding="ascii") as handle:
        handle.write(repr(time.time()))
    return 0


def read_start(instance: str) -> float:
    try:
        with open(start_path(instance), encoding="ascii") as handle:
            return float(handle.read())
    except (OSError, ValueError) as exc:
        raise CheckFailed(f"no usable start time from the pre-check ({type(exc).__name__})") from None


def read_records(instance: str) -> list[dict]:
    """Records from the rotated file, if any, then the current one, so a
    rotation during a run does not split it from view."""
    records = []
    found = False
    for path in (f"{audit_path(instance)}.1", audit_path(instance)):
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                found = True
                for line in handle:
                    try:
                        record = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(record, dict):
                        records.append(record)
        except FileNotFoundError:
            continue
    if not found:
        raise CheckFailed("there is no audit log")
    return records


def _epoch(timestamp: object) -> float:
    try:
        return datetime.fromisoformat(str(timestamp)).timestamp()
    except ValueError:
        return float("-inf")


def check_audit(instance: str, started: float) -> dict[str, int]:
    records = read_records(instance)
    new_runs = [
        r
        for r in records
        if r.get("record_type") == "run_start"
        and r.get("cloud") == instance
        and _epoch(r.get("timestamp")) >= started
    ]
    if len(new_runs) != 1:
        raise CheckFailed(f"expected exactly one new run in the audit log, found {len(new_runs)}")
    own = [r for r in records if r.get("run_id") == new_runs[0].get("run_id")]
    ends = [r for r in own if r.get("record_type") == "run_end"]
    if len(ends) != 1:
        raise CheckFailed(f"expected one run_end record for the new run, found {len(ends)}")
    end = ends[0]
    if end.get("status") != "ok":
        raise CheckFailed("the new run did not end with status ok")
    decisions = [r for r in own if r.get("record_type") == "decision"]
    if end.get("decision_count") != len(decisions):
        raise CheckFailed(f"run_end does not match the {len(decisions)} decision records present")
    if not end.get("identities_evaluated"):
        raise CheckFailed("no requested identity was in the dataset")
    return {
        "requested": int(end.get("identities_requested") or 0),
        "in_dataset": int(end["identities_evaluated"]),
        "identities_with_decision": len({r.get("identity_id") for r in decisions}),
        "decision_records": len(decisions),
    }


def check_push(instance: str, base: str, started: float) -> None:
    job = f"ciem_engine_{instance}"
    for attempt in range(PUSH_CHECK_ATTEMPTS):
        if attempt:
            time.sleep(READY_INTERVAL_SECONDS)
        try:
            groups = json.loads(fetch(f"{base}/api/v1/metrics", REQUEST_TIMEOUT_SECONDS))["data"]
            pushed = [
                float(group["push_time_seconds"]["metrics"][0]["value"])
                for group in groups
                if {k: v for k, v in group.get("labels", {}).items() if v} == {"job": job}
            ]
        except Exception as exc:
            problem = f"cannot read the gateway ({type(exc).__name__})"
            continue
        if pushed and pushed[0] >= started:
            return
        problem = (
            f"the gateway's last push for job {job} is older than this run"
            if pushed
            else f"the gateway has no group for job {job}"
        )
    raise CheckFailed(f"push not verified: {problem}")


def post(instance: str) -> int:
    check_audit_env(instance)
    base = gateway_url()
    started = read_start(instance)
    counts = check_audit(instance, started)
    summary = " ".join(f"{key}={value}" for key, value in counts.items())
    say(INFO, instance, f"audit run complete: {summary}")
    check_push(instance, base, started)
    say(
        INFO,
        instance,
        "run over synthetic fixtures recorded and pushed. A successful run does not mean clean; "
        "a missing record means not evaluated.",
    )
    return 0


# What systemd puts in $MONITOR_* for an OnFailure= unit. Anything that does
# not match is recorded as null, so no unexpected text reaches the record.
_SERVICE_RESULTS = (
    "success|resources|protocol|timeout|exit-code|signal|core-dump|watchdog|"
    "start-limit-hit|oom-kill|exec-condition"
)
_MONITOR_FIELDS = {
    "service_result": ("MONITOR_SERVICE_RESULT", _SERVICE_RESULTS),
    "exit_code": ("MONITOR_EXIT_CODE", "exited|killed|dumped"),
    "exit_status": ("MONITOR_EXIT_STATUS", "[0-9]{1,3}|[A-Z][A-Z0-9+]{1,9}"),
    "invocation_id": ("MONITOR_INVOCATION_ID", "[0-9a-f]{32}"),
}


def append_record(path: str, record: dict) -> None:
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise CheckFailed(f"{path} is not a regular file")
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise CheckFailed(f"{path} is accessible to group or others")
        view = memoryview((json.dumps(record) + "\n").encode("ascii"))
        while view:
            view = view[os.write(fd, view) :]
        os.fsync(fd)
    finally:
        os.close(fd)


def failed(instance: str) -> int:
    record = {
        "record_type": "unit_failed",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "cloud": instance,
        "unit": f"ciem-engine@{instance}.service",
    }
    for field, (variable, pattern) in _MONITOR_FIELDS.items():
        value = os.environ.get(variable, "")
        record[field] = value if re.fullmatch(pattern, value) else None
    # The journal line goes first, so it exists even if the file cannot be written.
    say(
        ERROR,
        instance,
        f"scheduled run unit FAILED (service_result={record['service_result']} "
        f"exit_code={record['exit_code']} exit_status={record['exit_status']}). "
        "The audit log shows what, if anything, was recorded; a missing record means not evaluated.",
    )
    append_record(failures_path(instance), record)
    return 0


COMMANDS = {"pre": pre, "post": post, "failed": failed}


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] not in COMMANDS:
        print(f"{ERROR}usage: ciem-run-check.py pre|post|failed aws|gcp", file=sys.stderr)
        return 2
    command, instance = argv
    if instance not in INSTANCES:
        # Not echoed: this is arbitrary text from the command line.
        print(f"{ERROR}ciem-engine: instance must be aws or gcp", file=sys.stderr)
        return 1
    try:
        return COMMANDS[command](instance)
    except CheckFailed as exc:
        say(ERROR, instance, f"{command} step failed: {exc}")
    except Exception as exc:
        say(ERROR, instance, f"{command} step failed: {type(exc).__name__}")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
