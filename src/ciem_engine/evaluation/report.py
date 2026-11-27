"""
report.py -- renders a harness report as JSON and markdown.

Both outputs are a function of the report data alone: no run id, timestamp,
temp path or host name goes in, keys and lists are ordered, and ratios are
integers plus a fixed four-decimal string. Two runs over the same data give
byte-identical files.
"""

import json
from pathlib import Path

__all__ = ["JSON_NAME", "MARKDOWN_NAME", "render_json", "render_markdown", "write_reports"]

JSON_NAME = "eval_report.json"
MARKDOWN_NAME = "eval_report.md"

DEFINITIONS = (
    "Coverage tiers: requested (ids passed to the pipeline), in dataset (requested ids that exist in "
    "the cloud's data), decision record (at least one audit decision record). In ratio statuses, "
    "\"evaluated\" means the third tier.",
    "Unit: one identity per case type.",
    "Positive, shadowed types: at least one of the identity's records of the matching finding type is "
    "safe and verified_safe. The identity's records of that type must also agree on simulation_outcome, "
    "or the run fails as an integrity error, so in any report at least one safe means all are safe. They "
    "describe removal of the broad grant, not use of the narrow permission.",
    "Positive, unused service-account key: every record for the account is safe and verified_safe. "
    "The harness derives this account-level verdict; the pipeline emits per-permission records only. "
    "The rule was chosen with the records of sa-cicd-deploy already known.",
    "Confidence is not thresholded.",
    "TP: positive and labeled with the case type. FN: labeled with the case type and not positive; every "
    "planted case stays in the recall denominator. FP: positive and labeled clean.",
    "Unlabeled: positive on an identity with a different case label, never TP or FP. Permission-level "
    "service-account records have no labels.",
    "Precision is TP / (TP + FP), and is printed only when at least one clean unit of that type has a "
    "decision record. The clean denominator is the eligible population: AWS identities in dataset, GCP "
    "human principals for gcp_shadowed_binding, GCP service accounts for unused_service_account_key.",
    "Legit cohorts are derived, not labeled: broad-grant holders that are not planted cases. The "
    "false-positive rate is positive / evaluated members, and does not exist when none is evaluated.",
)


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n"


def _ratio(ratio: dict) -> str:
    if ratio["value"] is None:
        return ratio["status"]
    text = f"{ratio['numerator']}/{ratio['denominator']} ({ratio['value']})"
    return text if ratio["status"] == "measured" else f"{text}, {ratio['status']}"


def _table(headers: tuple, rows: list) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return lines + [""]


def _ids(values: list) -> str:
    return ", ".join(f"`{value}`" for value in values) if values else "none"


def render_markdown(report: dict) -> str:
    cases = report["case_types"]
    lines = [
        "# ciem-engine evaluation report",
        "",
        "Measured on synthetic fixtures generated for this project (identity-fixtures), not on real "
        "accounts.",
        "",
        "## Case types",
        "",
    ]
    lines += _table(
        ("Case type", "Cloud", "Planted", "TP", "FP", "Clean with record", "Precision", "Recall"),
        [
            (
                f"`{c['case_type']}`",
                c["cloud"],
                c["planted"],
                c["true_positive"],
                c["false_positive"],
                f"{c['clean_eligible_with_decision_record']} of {c['clean_eligible']}",
                _ratio(c["precision"]),
                _ratio(c["recall"]),
            )
            for c in cases
        ],
    )
    lines += _table(
        (
            "Case type",
            "Eligible",
            "Planted in dataset",
            "Planted with record",
            "FN: no record",
            "FN: record, not positive",
            "Unlabeled positive",
            "FP outside eligible",
            "Clean outside eligible with record",
            "Precision lower bound",
        ),
        [
            (
                f"`{c['case_type']}`",
                c["eligible_population"],
                c["planted_in_dataset"],
                c["planted_with_decision_record"],
                c["false_negative_no_decision_record"],
                c["false_negative_record_not_positive"],
                c["unlabeled_positive"],
                c["false_positive_outside_eligible"],
                c["clean_outside_eligible_with_decision_record"],
                "not applicable" if c["precision_lower_bound"] is None else _ratio(c["precision_lower_bound"]),
            )
            for c in cases
        ],
    )

    lines += ["## Legit cohorts", ""]
    lines += _table(
        ("Cohort", "Cloud", "Members", "In dataset", "With record", "Positive", "False-positive rate"),
        [
            (
                c["cohort"],
                c["cloud"],
                c["members"],
                c["in_dataset"],
                c["with_decision_record"],
                c["positive"],
                _ratio(c["false_positive_rate"]),
            )
            for c in report["legit_cohorts"]
        ],
    )

    coverage = sorted(report["coverage"].items())
    lines += ["## Coverage", ""]
    lines += _table(
        ("Cloud", "Requested", "In dataset", "Not in dataset", "With record", "Decision records"),
        [
            (
                cloud,
                c["requested"],
                c["in_dataset"],
                c["not_in_dataset"],
                c["with_decision_record"],
                c["decision_records"],
            )
            for cloud, c in coverage
        ],
    )
    lines += _table(
        ("Cloud", "Finding type", "Records", "Identities"),
        [
            (cloud, f"`{finding_type}`", counts["records"], counts["identities"])
            for cloud, c in coverage
            for finding_type, counts in sorted(c["records_by_finding_type"].items())
        ],
    )
    lines += _table(
        ("Cloud", "Principal type", "In dataset", "With record"),
        [
            (cloud, principal_type, counts["in_dataset"], counts["with_decision_record"])
            for cloud, c in coverage
            for principal_type, counts in sorted(c["principal_types"].items())
        ],
    )
    lines += _table(
        ("Cloud", "Admin-level holders", "With record", "Without record", "Without record, no narrow grant"),
        [
            (
                cloud,
                c["admin_level_holders"]["total"],
                c["admin_level_holders"]["with_decision_record"],
                c["admin_level_holders"]["without_decision_record"],
                c["admin_level_holders"]["without_decision_record_and_no_narrow_grant"],
            )
            for cloud, c in coverage
        ],
    )

    sensitivity = report["unused_key_sensitivity"]
    lines += [
        "## Unused service-account key: sensitivity to the account rule (counts only)",
        "",
    ]
    lines += _table(
        ("Rule", "Positive", "TP", "FP", "FN", "Unlabeled"),
        [
            (
                label,
                s["positive_identities"],
                s["true_positive"],
                s["false_positive"],
                s["false_negative"],
                s["unlabeled_positive"],
            )
            for label, s in (
                ("every record safe (primary)", sensitivity["primary_rule"]),
                ("any record safe (sensitivity only)", sensitivity["sensitivity_rule"]),
            )
        ],
    )
    lines += [
        f"Accounts the sensitivity rule moves to positive: {_ids(sensitivity['accounts_moved_to_positive'])}.",
        "The primary rule was chosen with the records of `sa-cicd-deploy` already known.",
        "",
    ]

    permissions = report["service_account_permission_records"]
    lines += ["## Service-account permission records (no permission-level labels)", ""]
    lines += _table(
        ("Count", "Records"),
        [
            ("all", permissions["records"]),
            ("safe", permissions["safe"]),
            ("safe, on accounts positive at account level", permissions["safe_on_positive_accounts"]),
            ("safe, on other accounts: unlabeled", permissions["safe_on_other_accounts_unlabeled"]),
            ("would_break: evaluated, not recommended", permissions["would_break_evaluated_not_recommended"]),
            ("unverifiable", permissions["unverifiable"]),
        ],
    )
    lines += _table(
        ("Account", "Account label", "Account positive", "Records", "Safe", "would_break", "Unverifiable"),
        [
            (
                f"`{a['identity_id']}`",
                f"`{a['account_label']}`",
                "yes" if a["account_positive"] else "no",
                a["records"],
                a["safe"],
                a["would_break"],
                a["unverifiable"],
            )
            for a in permissions["accounts"]
        ],
    )

    lines += ["## Out of scope (counted, not scored)", ""]
    lines += _table(
        ("Cloud", "Case type", "Labeled", "In dataset", "With record"),
        [
            (o["cloud"], f"`{o['case_type']}`", o["labeled"], o["in_dataset"], o["with_decision_record"])
            for o in report["out_of_scope"]
        ],
    )

    observation = report["module_level_observation"]
    lines += [
        f"## {observation['label']}",
        "",
        "Direct calls to the AWS simulation and heuristic for a `\"*\"` removal candidate. Nothing here "
        "was recommended by a run, no audit record was written, and it is in no rate above.",
        "",
    ]
    lines += _table(
        ("Row", "Identities", "With record", "Simulation outcomes"),
        [
            (
                row["row"],
                row["identities"],
                row["with_decision_record"],
                ", ".join(f"{k}: {v}" for k, v in sorted(row["simulation_outcomes"].items())) or "none",
            )
            for row in observation["rows"]
        ],
    )
    lines += _table(
        ("Row", "Identity", "Simulation outcome", "Heuristic confidence"),
        [
            (row["row"], f"`{i['identity_id']}`", i["simulation_outcome"], i["confidence"] or "none")
            for row in observation["rows"]
            for i in row["per_identity"]
        ],
    )
    gcp = observation["gcp_legit_broad_access"]
    lines += [
        f"GCP: {gcp['holding_a_wildcard_permission']} of {gcp['members']} legit-broad-access principals "
        "hold a `\"*\"` permission, which the candidate needs.",
        "",
        "## Identities behind the counts",
        "",
    ]
    for c in cases:
        lines.append(f"- `{c['case_type']}`")
        for key, values in sorted(c["identities"].items()):
            if key != "true_positive":
                lines.append(f"  - {key.replace('_', ' ')}: {_ids(values)}")
    for c in report["legit_cohorts"]:
        lines.append(f"- {c['cohort']} ({c['cloud']})")
        lines.append(f"  - members: {_ids(c['identities']['members'])}")
        lines.append(f"  - positive: {_ids(c['identities']['positive'])}")
    lines += ["", "## Definitions", ""]
    lines += [f"- {definition}" for definition in DEFINITIONS]
    lines += ["", "## Data", "", "SHA-256 of the identity-fixtures files read:", ""]
    lines += _table(
        ("File", "SHA-256"),
        [(f"`{name}`", digest) for name, digest in sorted(report["data"]["sha256"].items())],
    )
    return "\n".join(lines).rstrip("\n") + "\n"


def write_reports(report: dict, out_dir: Path) -> tuple[Path, Path]:
    """Renders both before writing either."""
    outputs = ((JSON_NAME, render_json(report)), (MARKDOWN_NAME, render_markdown(report)))
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    for name, text in outputs:
        path = out_dir / name
        path.write_bytes(text.encode("utf-8"))
        paths.append(path)
    return paths[0], paths[1]
