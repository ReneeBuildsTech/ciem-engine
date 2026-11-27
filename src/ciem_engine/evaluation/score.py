"""
score.py -- pure scoring. No file, environment or fixture access: every
function takes decision records, labels and population sets, and returns
plain dicts.

A decision record is one audit-log `decision` record (see
observability/audit.py). Only identity_id, finding_type,
simulation_outcome and verified_safe are read.

Three tiers are used for coverage: requested (ids passed to
run_pipeline()), in dataset (requested ids that exist in the cloud's data)
and decision record (at least one decision record). In the ratio statuses
below, "evaluated" means the third tier.
"""

from collections.abc import Iterable, Mapping, Sequence, Set
from dataclasses import dataclass

from ciem_engine.findings import FindingType

__all__ = [
    "CASE_TYPES",
    "CLEAN",
    "CaseType",
    "EvalIntegrityError",
    "OUT_OF_SCOPE",
    "check_labels",
    "derive_cohort",
    "positive_identities",
    "score_case_type",
    "score_cohort",
    "sensitivity_any_record_safe",
    "service_account_permission_records",
]


class EvalIntegrityError(RuntimeError):
    """The harness cannot trust its own inputs. Never a statement about
    the scores: a bad score is a result, not an error."""


CLEAN = "clean"

# Positive rules.
BROAD_GRANT_SAFE = "broad_grant_safe"
"""Shadowed types: positive when at least one record for the identity is
safe and verified. Every record for one identity evaluates the same "*"
removal, so they must also agree (a disagreement is an integrity failure),
which makes "at least one" and "all" the same on every accepted input."""
EVERY_RECORD_SAFE = "every_record_safe"
"""Unused service-account key, primary: the whole account is positive only
when every one of its records is safe and verified."""
ANY_RECORD_SAFE = "any_record_safe"
"""Unused service-account key, sensitivity only: counts, never a ratio."""

_OUTCOMES = frozenset({"safe", "would_break", "unverifiable"})


@dataclass(frozen=True)
class CaseType:
    name: str
    """identity-fixtures' ground-truth case_type."""
    cloud: str
    finding_type: str
    principal_type: str
    """Which principals form the eligible population for the clean
    denominator."""
    rule: str


CASE_TYPES = (
    CaseType("shadow_permission", "aws", FindingType.SHADOWED_GRANT.value, "user", BROAD_GRANT_SAFE),
    CaseType("gcp_shadowed_binding", "gcp", FindingType.SHADOWED_BINDING.value, "user", BROAD_GRANT_SAFE),
    CaseType(
        "unused_service_account_key",
        "gcp",
        FindingType.UNUSED_SERVICE_ACCOUNT_KEY.value,
        "service_account",
        EVERY_RECORD_SAFE,
    ),
)

OUT_OF_SCOPE = {
    "aws": ("naming_drift", "orphaned_no_okta", "stale_identity_map", "unmapped_live_user"),
    "gcp": ("orphaned_service_account",),
}


def _measured(numerator: int, denominator: int, status: str = "measured") -> dict:
    return {
        "numerator": numerator,
        "denominator": denominator,
        "value": f"{numerator / denominator:.4f}",
        "status": status,
    }


def _not_measurable(reason: str) -> dict:
    return {"numerator": None, "denominator": None, "value": None, "status": f"not measurable: {reason}"}


def _is_safe(record: Mapping) -> bool:
    outcome = record["simulation_outcome"]
    if outcome not in _OUTCOMES:
        raise EvalIntegrityError(f"unknown simulation_outcome {outcome!r} for {record['identity_id']}")
    if (outcome == "safe") != (record["verified_safe"] is True):
        raise EvalIntegrityError(
            f"simulation_outcome and verified_safe disagree for {record['identity_id']}"
        )
    return outcome == "safe"


def _by_identity(records: Iterable[Mapping], finding_type: str) -> dict[str, list[Mapping]]:
    grouped: dict[str, list[Mapping]] = {}
    for record in records:
        if record["finding_type"] == finding_type:
            grouped.setdefault(record["identity_id"], []).append(record)
    return grouped


def positive_identities(records: Iterable[Mapping], finding_type: str, rule: str) -> set[str]:
    """The identities that count as a positive recommendation of
    finding_type under rule. A record existing is never enough."""
    positive: set[str] = set()
    for identity_id, rows in _by_identity(records, finding_type).items():
        safe = [_is_safe(row) for row in rows]
        if rule == BROAD_GRANT_SAFE:
            if len({row["simulation_outcome"] for row in rows}) > 1:
                raise EvalIntegrityError(
                    f"{finding_type} records for {identity_id} disagree on the broad-grant outcome"
                )
            is_positive = safe[0]
        elif rule == EVERY_RECORD_SAFE:
            is_positive = all(safe)
        elif rule == ANY_RECORD_SAFE:
            is_positive = any(safe)
        else:
            raise ValueError(f"unknown positive rule {rule!r}")
        if is_positive:
            positive.add(identity_id)
    return positive


def check_labels(cloud: str, labels: Mapping[str, str], required_ids: Iterable[str]) -> None:
    """Every id the run touched has a label, every label is a known case
    type for this cloud, and every in-scope type is planted at least once."""
    unlabeled = sorted(set(required_ids) - set(labels))
    if unlabeled:
        raise EvalIntegrityError(
            f"labels missing on {cloud} for {len(unlabeled)} identities, first {unlabeled[0]}"
        )
    in_scope = {case.name for case in CASE_TYPES if case.cloud == cloud}
    unknown = sorted(set(labels.values()) - in_scope - set(OUT_OF_SCOPE[cloud]) - {CLEAN})
    if unknown:
        raise EvalIntegrityError(f"unknown case types on {cloud}: {', '.join(unknown)}")
    absent = sorted(in_scope - set(labels.values()))
    if absent:
        raise EvalIntegrityError(f"labels missing on {cloud}: nothing planted for {', '.join(absent)}")


def derive_cohort(
    name: str,
    candidates: Iterable[str],
    labels: Mapping[str, str],
    planted_case_type: str,
    expected_size: int,
) -> frozenset[str]:
    """A legit cohort has no label of its own: it is the broad-grant
    holders (candidates, from input data) that are not planted cases."""
    candidates = set(candidates)
    unlabeled = sorted(candidates - set(labels))
    if unlabeled:
        raise EvalIntegrityError(f"labels missing for {name} candidates, first {unlabeled[0]}")
    members = frozenset(c for c in candidates if labels[c] != planted_case_type)
    if len(members) != expected_size:
        raise EvalIntegrityError(f"{name} cohort has {len(members)} members, expected {expected_size}")
    return members


def score_case_type(
    case: CaseType,
    records: Sequence[Mapping],
    labels: Mapping[str, str],
    in_dataset: Set[str],
    eligible: Set[str],
) -> dict:
    """records and labels are one cloud's. eligible is the part of
    in_dataset whose principal type matches the case type."""
    with_record = set(_by_identity(records, case.finding_type))
    unlabeled_records = sorted(with_record - set(labels))
    if unlabeled_records:
        raise EvalIntegrityError(f"labels missing for {unlabeled_records[0]}")

    positive = positive_identities(records, case.finding_type, case.rule)
    planted = {i for i, label in labels.items() if label == case.name}
    clean = {i for i, label in labels.items() if label == CLEAN}

    true_positive = positive & planted
    false_positive = positive & clean
    # One label per identity, so a different case label says nothing about
    # this type: neither right nor wrong.
    unlabeled = positive - planted - clean
    missed = planted - positive

    clean_eligible = clean & set(eligible)
    clean_with_record = clean_eligible & with_record
    clean_outside_with_record = (clean - set(eligible)) & with_record

    tp, fp, u = len(true_positive), len(false_positive), len(unlabeled)
    if not clean_with_record and not clean_outside_with_record:
        precision = _not_measurable(f"0 of {len(clean_eligible)} evaluated")
    elif not tp + fp:
        precision = _not_measurable("no positive identities")
    else:
        precision = _measured(tp, tp + fp)
    # A lower bound is a number only beside a measured precision.
    lower_bound = None
    if u:
        lower_bound = precision if precision["value"] is None else _measured(tp, tp + fp + u)

    return {
        "case_type": case.name,
        "cloud": case.cloud,
        "finding_type": case.finding_type,
        "positive_rule": case.rule,
        "eligible_population": len(eligible),
        "planted": len(planted),
        "planted_in_dataset": len(planted & set(in_dataset)),
        "planted_with_decision_record": len(planted & with_record),
        "identities_with_decision_record": len(with_record),
        "positive_identities": len(positive),
        "true_positive": tp,
        "false_positive": fp,
        # Included in false_positive; shown separately because these units
        # are not part of the clean denominator.
        "false_positive_outside_eligible": len(false_positive - set(eligible)),
        "false_negative": len(missed),
        "false_negative_no_decision_record": len(missed - with_record),
        "false_negative_record_not_positive": len(missed & with_record),
        "unlabeled_positive": u,
        "clean_eligible": len(clean_eligible),
        "clean_eligible_with_decision_record": len(clean_with_record),
        "clean_outside_eligible_with_decision_record": len(clean_outside_with_record),
        "precision": precision,
        "precision_lower_bound": lower_bound,
        "recall": _measured(tp, len(planted)) if planted else _not_measurable("0 planted"),
        "identities": {
            "true_positive": sorted(true_positive),
            "false_positive": sorted(false_positive),
            "false_negative_no_decision_record": sorted(missed - with_record),
            "false_negative_record_not_positive": sorted(missed & with_record),
            "unlabeled_positive": sorted(unlabeled),
        },
    }


def score_cohort(
    name: str,
    cloud: str,
    members: Set[str],
    in_dataset: Set[str],
    records: Sequence[Mapping],
) -> dict:
    """A cohort member is a false positive when it is positive for any
    in-scope type on its cloud. With no member evaluated there is no rate:
    0 of 0 is not 0%."""
    members = set(members)
    with_record = members & {record["identity_id"] for record in records}
    positive: set[str] = set()
    for case in CASE_TYPES:
        if case.cloud == cloud:
            positive |= positive_identities(records, case.finding_type, case.rule) & members

    n, m = len(members), len(with_record)
    if m == 0:
        rate = _not_measurable(f"0 of {n} evaluated")
    elif m < n:
        rate = _measured(len(positive), m, f"measured on {m} of {n} evaluated")
    else:
        rate = _measured(len(positive), m)

    return {
        "cohort": name,
        "cloud": cloud,
        "members": n,
        "in_dataset": len(members & set(in_dataset)),
        "with_decision_record": m,
        "positive": len(positive),
        "false_positive_rate": rate,
        "identities": {"members": sorted(members), "positive": sorted(positive)},
    }


def sensitivity_any_record_safe(
    case: CaseType, records: Sequence[Mapping], labels: Mapping[str, str]
) -> dict:
    """The same counts under the primary rule and under "any record safe".
    Counts only, so the alternative cannot be quoted as a score."""
    planted = {i for i, label in labels.items() if label == case.name}
    clean = {i for i, label in labels.items() if label == CLEAN}

    def counts(positive: set[str]) -> dict:
        return {
            "positive_identities": len(positive),
            "true_positive": len(positive & planted),
            "false_positive": len(positive & clean),
            "false_negative": len(planted - positive),
            "unlabeled_positive": len(positive - planted - clean),
        }

    primary = positive_identities(records, case.finding_type, case.rule)
    alternative = positive_identities(records, case.finding_type, ANY_RECORD_SAFE)
    return {
        "case_type": case.name,
        "primary_rule": {"rule": case.rule, **counts(primary)},
        "sensitivity_rule": {"rule": ANY_RECORD_SAFE, **counts(alternative)},
        "accounts_moved_to_positive": sorted(alternative - primary),
    }


def service_account_permission_records(
    case: CaseType, records: Sequence[Mapping], labels: Mapping[str, str]
) -> dict:
    """Ground truth labels whole accounts, so no permission-level record is
    ever right or wrong. They are counted as unlabeled."""
    grouped = _by_identity(records, case.finding_type)
    positive = positive_identities(records, case.finding_type, case.rule)
    accounts = []
    for identity_id in sorted(grouped):
        rows = grouped[identity_id]
        outcomes = [row["simulation_outcome"] for row in rows]
        accounts.append(
            {
                "identity_id": identity_id,
                "account_label": labels.get(identity_id),
                "account_positive": identity_id in positive,
                "records": len(rows),
                "safe": outcomes.count("safe"),
                "would_break": outcomes.count("would_break"),
                "unverifiable": outcomes.count("unverifiable"),
            }
        )

    def total(key: str) -> int:
        return sum(account[key] for account in accounts)

    safe_on_positive = sum(a["safe"] for a in accounts if a["account_positive"])
    return {
        "records": total("records"),
        "safe": total("safe"),
        "safe_on_positive_accounts": safe_on_positive,
        "safe_on_other_accounts_unlabeled": total("safe") - safe_on_positive,
        "would_break_evaluated_not_recommended": total("would_break"),
        "unverifiable": total("unverifiable"),
        "accounts": accounts,
    }
