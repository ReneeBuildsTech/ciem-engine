"""
cli.py -- real subcommands, wrapping pipeline.run_pipeline() and nothing
else. Session-1's stub said the real version would "run effective-
permissions computation against a dataset, print shadowed-grant
findings, etc." -- that's exactly what `run` below does, now that
pipeline.py's run_pipeline() exists to wrap (see BUILD_LOG.md, "Pipeline
Orchestrator + Real Observability").

`eval` wraps the evaluation harness the same way: it passes the `--all`
population for both clouds and writes the report. It exits 0 whatever the
scores are, and nonzero when the harness cannot trust its own inputs.

## Deliberately thin, on purpose

No detection/scoring/simulation logic lives here -- every real decision
(which grants are shadowed, whether a candidate is safe to remove, what
it scores) already happened inside run_pipeline() and the modules it
calls. This module only does argument parsing and output formatting.
That's not just tidiness: the deferred v2 MCP layer is scoped to call
the SAME underlying engine as the CLI/dashboard, never a parallel code
path (see docs/ARCHITECTURE.md's MCP section note added this session --
there was previously no MCP section in this document at all; that gap is
flagged there, not silently assumed away). A CLI that reimplemented any
of run_pipeline()'s logic instead of calling it would give MCP two
places to diverge from. `main()` calling `run_pipeline()` directly, with
no intermediate reimplementation, is what keeps that true by
construction rather than by convention.

## Identity population, not a fabricated one

`--all` enumerates every real identity_id this cloud's real ingested
dataset actually has (AWS: `roster.csv`'s `employee_id` column; GCP:
`gcp_iam_bindings.csv`'s distinct `principal_ref`, humans and service
accounts both) -- reading real data, not a hardcoded or synthetic list.
"""

import argparse
import json
import sys
from pathlib import Path

from ciem_engine.findings import Finding
from ciem_engine.ingestion import ingest_from_fixtures, ingest_gcp_from_fixtures
from ciem_engine.models import Cloud
from ciem_engine.pipeline import run_pipeline


def _all_identity_ids(cloud: Cloud) -> list[str]:
    if cloud == Cloud.AWS:
        dataset = ingest_from_fixtures()
        return dataset.identities["employee_id"].tolist()
    gcp_dataset = ingest_gcp_from_fixtures()
    return sorted(gcp_dataset.bindings["principal_ref"].unique().tolist())


def _finding_to_dict(finding: Finding) -> dict:
    return {
        "identity_id": finding.identity_id,
        "finding_type": finding.finding_type.value,
        "permission": finding.permission,
        "confidence": finding.confidence,
        "rationale": finding.rationale,
        "verified_safe": finding.verified_safe,
    }


def _print_human_readable(findings: list[Finding]) -> None:
    if not findings:
        print("No findings for the given identity_ids.")
        return
    for finding in findings:
        confidence = f"{finding.confidence:.2f}" if finding.confidence is not None else "n/a (unverifiable)"
        print(f"[{finding.finding_type.value}] {finding.identity_id}: {finding.permission}")
        print(f"    confidence={confidence}  verified_safe={finding.verified_safe}")
        print(f"    {finding.rationale}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ciem-engine",
        description="Least-privilege recommendation engine for cloud IAM (AWS + GCP, against identity-fixtures' synthetic dataset).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser(
        "run",
        help="Run the real pipeline (ingest -> effective-permissions -> detection -> simulation -> scoring) and print real findings.",
    )
    run_parser.add_argument("--cloud", choices=["aws", "gcp"], required=True)
    identity_group = run_parser.add_mutually_exclusive_group(required=True)
    identity_group.add_argument(
        "--identities",
        help="Comma-separated real identity_ids (employee_id for humans, sa_id for GCP service accounts).",
    )
    identity_group.add_argument(
        "--all",
        action="store_true",
        help="Run against every real identity_id this cloud's ingested dataset has.",
    )
    run_parser.add_argument("--json", action="store_true", help="Print findings as JSON instead of human-readable text.")

    eval_parser = subparsers.add_parser(
        "eval",
        help="Run both clouds roster-wide, then score detection against identity-fixtures' labels (synthetic data).",
    )
    eval_parser.add_argument(
        "--out-dir",
        required=True,
        type=Path,
        help="Directory for eval_report.json and eval_report.md. Created if missing; existing reports are overwritten.",
    )

    return parser


def _run_eval(out_dir: Path) -> None:
    # Imported here so that `run` never loads the evaluation package.
    from ciem_engine.evaluation import EvalIntegrityError, run_evaluation, write_reports

    population = {cloud: _all_identity_ids(cloud) for cloud in (Cloud.AWS, Cloud.GCP)}
    try:
        report = run_evaluation(population)
    except EvalIntegrityError as exc:
        print(f"ciem-engine eval: integrity failure, no report written: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    for path in write_reports(report, out_dir):
        print(path)


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])

    if args.command == "run":
        cloud = Cloud.AWS if args.cloud == "aws" else Cloud.GCP
        identity_ids = args.identities.split(",") if args.identities else _all_identity_ids(cloud)

        findings = run_pipeline(cloud, identity_ids)

        if args.json:
            print(json.dumps([_finding_to_dict(f) for f in findings], indent=2))
        else:
            _print_human_readable(findings)

    elif args.command == "eval":
        _run_eval(args.out_dir)


if __name__ == "__main__":
    main()
