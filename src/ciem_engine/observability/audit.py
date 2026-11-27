"""
audit.py -- structured per-decision audit log. metrics.py's counters are
aggregates; this is the record of each individual recommendation a run
returned.

JSON Lines, one object per line, three record types:

- run_start: written before ingestion, so an unwritable log stops a run
  before anything is computed.
- decision: one per Finding that run_pipeline() returns.
- run_end: status and counts.

No run_start means no run. run_start plus run_end with decision_count 0
is an empty run. run_start with no run_end is a run that was interrupted
or could not finish writing.

run_pipeline() is the only caller of AuditRun, so the CLI and any future
MCP layer write the same records by construction.

## Failing loud

Any failure to write raises AuditWriteError and the run returns no
findings. A recommendation with no record is what this log exists to
prevent, and the engine changes nothing in any cloud, so a rerun is cheap.

## What is never written

Rationale text, heuristic signals, activity events, display names,
requested ids that matched no identity, exception messages, ground truth.

Rotation is external (see docs/ARCHITECTURE.md). The file is reopened for
every record, so rename-and-create rotation needs no signal.
"""

import fcntl
import json
import os
import stat
import uuid
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from ciem_engine.findings import Finding
from ciem_engine.scoring.heuristic import HeuristicScore
from ciem_engine.simulation.simulate import SimulationResult

__all__ = [
    "AUDIT_LOG_PATH_ENV",
    "SCHEMA_VERSION",
    "AuditRun",
    "AuditWriteError",
    "Decision",
    "resolve_audit_log_path",
]

SCHEMA_VERSION = 1
AUDIT_LOG_PATH_ENV = "CIEM_AUDIT_LOG_PATH"

# O_RDWR rather than O_WRONLY only so the last byte can be checked; with
# O_APPEND every write still lands at the end. O_NONBLOCK keeps a FIFO at
# the path from hanging the run before it can be refused.
_OPEN_FLAGS = os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK


class AuditWriteError(RuntimeError):
    """The audit log could not be written. Never swallowed: a run that
    cannot be recorded returns nothing."""


@dataclass(frozen=True)
class Decision:
    """One returned Finding plus what run_pipeline() evaluated to produce
    it. `simulation.finding` is the candidate actually evaluated: for a
    shadowed finding that is removal of the broad grant ("*"), not the
    finding's own narrow permission."""

    finding: Finding
    simulation: SimulationResult
    score: HeuristicScore
    narrow_grant_source: str | None = None
    broad_grant_source: str | None = None


def resolve_audit_log_path() -> Path:
    """CIEM_AUDIT_LOG_PATH if set and non-empty, else
    ciem-engine/audit.jsonl under the user state directory
    ($XDG_STATE_HOME if absolute, else ~/.local/state). Read on every
    call, not at import."""
    configured = os.environ.get(AUDIT_LOG_PATH_ENV)
    if configured:
        return Path(configured)
    state_home = os.environ.get("XDG_STATE_HOME", "")
    base = Path(state_home) if os.path.isabs(state_home) else Path.home() / ".local" / "state"
    return base / "ciem-engine" / "audit.jsonl"


def _make_private_dirs(directory: Path) -> None:
    """Creates each missing directory with mode 0700. Directories that
    already exist are left as they are."""
    missing = []
    while not directory.exists():
        missing.append(directory)
        directory = directory.parent
    for path in reversed(missing):
        path.mkdir(mode=0o700, exist_ok=True)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written == 0:
            raise OSError("write made no progress")
        view = view[written:]


def _append_line(path: Path, line: bytes, *, sync: bool) -> None:
    try:
        _make_private_dirs(path.parent)
        fd = os.open(path, _OPEN_FLAGS, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise AuditWriteError(f"audit log {path} is not a regular file")
            mode = stat.S_IMODE(info.st_mode)
            if mode & 0o077:
                # Refused, not silently chmod-ed: an operator should know
                # the log was readable or writable by others.
                raise AuditWriteError(
                    f"audit log {path} has mode {mode:04o}; group and others must have no access (chmod 600)"
                )
            fcntl.flock(fd, fcntl.LOCK_EX)  # released by close()
            size = os.fstat(fd).st_size
            if size and os.pread(fd, 1, size - 1) != b"\n":
                line = b"\n" + line  # an earlier write was cut short; do not join onto it
            _write_all(fd, line)
            if sync:
                os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        raise AuditWriteError(f"cannot write audit log {path}: {exc}") from exc


def _simulation_outcome(simulation: SimulationResult) -> str:
    """Restates the SimulationResult as one word. None is "unverifiable",
    never "safe"."""
    if not simulation.verifiable or simulation.would_break_observed_usage is None:
        return "unverifiable"
    return "would_break" if simulation.would_break_observed_usage else "safe"


class AuditRun:
    """The records for one run_pipeline() call, tied together by run_id."""

    def __init__(self, cloud: str):
        self.path = resolve_audit_log_path()
        self.cloud = cloud
        self.run_id = uuid.uuid4().hex
        self._written_by_type: Counter[str] = Counter()
        self._null_confidence_count = 0

    def start(self, *, identities_requested: int) -> None:
        self._write("run_start", {"identities_requested": identities_requested})

    def decision(self, decision: Decision) -> None:
        finding = decision.finding
        self._write(
            "decision",
            {
                "identity_id": finding.identity_id,
                "finding_type": finding.finding_type.value,
                "permission": finding.permission,
                "evaluated_permission": decision.simulation.finding.permission,
                "narrow_grant_source": decision.narrow_grant_source,
                "broad_grant_source": decision.broad_grant_source,
                "simulation_outcome": _simulation_outcome(decision.simulation),
                "would_break_observed_usage": decision.simulation.would_break_observed_usage,
                "confidence": finding.confidence,
                "simulation_verifiable": decision.simulation.verifiable,
                "scoring_verifiable": decision.score.verifiable,
                "verified_safe": finding.verified_safe,
            },
        )
        self._written_by_type[finding.finding_type.value] += 1
        if finding.confidence is None:
            self._null_confidence_count += 1

    def end(
        self,
        *,
        status: str,
        identities_requested: int,
        identities_evaluated: int | None,
        identities_skipped: int | None,
        error_type: str | None = None,
    ) -> None:
        self._write(
            "run_end",
            {
                "status": status,
                "error_type": error_type,
                "identities_requested": identities_requested,
                "identities_evaluated": identities_evaluated,
                "identities_skipped": identities_skipped,
                "decision_count": sum(self._written_by_type.values()),
                "counts_by_finding_type": dict(self._written_by_type),
                "null_confidence_count": self._null_confidence_count,
            },
            sync=True,
        )

    def _write(self, record_type: str, fields: dict, *, sync: bool = False) -> None:
        record = {
            "schema_version": SCHEMA_VERSION,
            "record_type": record_type,
            "run_id": self.run_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "cloud": self.cloud,
            **fields,
        }
        try:
            line = json.dumps(record, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise AuditWriteError(f"audit record is not valid JSON: {exc}") from exc
        _append_line(self.path, (line + "\n").encode("utf-8"), sync=sync)
