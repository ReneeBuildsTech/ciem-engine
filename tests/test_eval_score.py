"""
Known-answer tests for the evaluation scorer. Every identity, label and
record here is synthetic, and every expected number was worked out by hand
from the tables in the comments. Nothing in this file reads a fixture
dataset or runs the pipeline. The last section checks report assembly the
same way, because it chooses each type's denominator population.
"""

import itertools

import pytest

from ciem_engine.evaluation import ground_truth, harness, render_markdown
from ciem_engine.evaluation.score import (
    CASE_TYPES,
    EvalIntegrityError,
    check_labels,
    derive_cohort,
    positive_identities,
    score_case_type,
    score_cohort,
    sensitivity_any_record_safe,
    service_account_permission_records,
)

SHADOW, GCP_SHADOW, UNUSED = CASE_TYPES


def _record(identity_id, finding_type, outcome="safe"):
    return {
        "identity_id": identity_id,
        "finding_type": finding_type,
        "simulation_outcome": outcome,
        "verified_safe": outcome == "safe",
    }


def _shadow(identity_id, outcome="safe"):
    return _record(identity_id, "shadowed_grant", outcome)


def _binding(identity_id, outcome="safe"):
    return _record(identity_id, "shadowed_binding", outcome)


def _key(identity_id, outcome="safe"):
    return _record(identity_id, "unused_service_account_key", outcome)


def _exact(numerator, denominator, value, status="measured"):
    return {"numerator": numerator, "denominator": denominator, "value": value, "status": status}


def _none(reason):
    return {"numerator": None, "denominator": None, "value": None, "status": f"not measurable: {reason}"}


# shadow_permission, hand-worked
#
#  id   label              in dataset  records               counts as
#  A01  shadow_permission  yes         safe, safe            TP (two records, one identity)
#  A02  shadow_permission  yes         safe                  TP
#  A03  shadow_permission  yes         would_break           FN, record but not positive
#  A04  shadow_permission  yes         none                  FN, no record
#  X01  shadow_permission  no          none                  FN, no record
#  A05  clean              yes         safe                  FP
#  A06  clean              yes         would_break           clean with record, not positive
#  A07  clean              yes         none
#  A08  clean              yes         none
#  A09  naming_drift       yes         safe                  unlabeled
#  A10  clean              yes         none
#
#  TP 2, FP 1, FN 3, unlabeled 1, clean with record 2 of 5
#  precision 2/(2+1)   = 0.6667
#  lower bound 2/(2+1+1) = 0.5000
#  recall 2/5          = 0.4000
AWS_LABELS = {
    "A01": "shadow_permission",
    "A02": "shadow_permission",
    "A03": "shadow_permission",
    "A04": "shadow_permission",
    "X01": "shadow_permission",
    "A05": "clean",
    "A06": "clean",
    "A07": "clean",
    "A08": "clean",
    "A09": "naming_drift",
    "A10": "clean",
}
AWS_DATASET = frozenset(AWS_LABELS) - {"X01"}
AWS_RECORDS = [
    _shadow("A01"),
    _shadow("A01"),
    _shadow("A02"),
    _shadow("A03", "would_break"),
    _shadow("A05"),
    _shadow("A06", "would_break"),
    _shadow("A09"),
]


def test_known_answer_shadow_precision_and_recall():
    result = score_case_type(SHADOW, AWS_RECORDS, AWS_LABELS, AWS_DATASET, AWS_DATASET)

    assert (result["planted"], result["planted_in_dataset"], result["planted_with_decision_record"]) == (5, 4, 3)
    assert (result["true_positive"], result["false_positive"], result["false_negative"]) == (2, 1, 3)
    assert result["false_negative_no_decision_record"] == 2
    assert result["false_negative_record_not_positive"] == 1
    assert result["unlabeled_positive"] == 1
    assert result["identities_with_decision_record"] == 6
    assert result["positive_identities"] == 4
    assert (result["clean_eligible_with_decision_record"], result["clean_eligible"]) == (2, 5)
    assert result["precision"] == _exact(2, 3, "0.6667")
    assert result["precision_lower_bound"] == _exact(2, 4, "0.5000")
    assert result["recall"] == _exact(2, 5, "0.4000")
    assert result["identities"] == {
        "true_positive": ["A01", "A02"],
        "false_positive": ["A05"],
        "false_negative_no_decision_record": ["A04", "X01"],
        "false_negative_record_not_positive": ["A03"],
        "unlabeled_positive": ["A09"],
    }


# gcp_shadowed_binding with no clean human evaluated
#
#  B01, B02  gcp_shadowed_binding  user  safe   TP
#  B03, B04  clean                 user  none
#  S01       clean                 service account, unused-key record only
#
#  The clean denominator is the two humans; S01 is not part of it.
#  precision not measurable: 0 of 2 evaluated; recall 2/2 = 1.0000
def test_precision_is_not_measurable_when_no_clean_unit_is_evaluated():
    labels = {
        "B01": "gcp_shadowed_binding",
        "B02": "gcp_shadowed_binding",
        "B03": "clean",
        "B04": "clean",
        "S01": "clean",
    }
    records = [_binding("B01"), _binding("B02"), _key("S01")]

    result = score_case_type(GCP_SHADOW, records, labels, set(labels), {"B01", "B02", "B03", "B04"})

    assert result["precision"] == _none("0 of 2 evaluated")
    assert result["precision_lower_bound"] is None
    assert (result["true_positive"], result["false_positive"]) == (2, 0)
    assert (result["clean_eligible_with_decision_record"], result["clean_eligible"]) == (0, 2)
    assert result["recall"] == _exact(2, 2, "1.0000")


def test_lower_bound_follows_precision_when_it_is_not_measurable():
    labels = {"B01": "gcp_shadowed_binding", "B02": "clean", "B03": "orphaned_service_account"}
    records = [_binding("B01"), _binding("B03")]

    result = score_case_type(GCP_SHADOW, records, labels, set(labels), set(labels))

    assert result["unlabeled_positive"] == 1
    assert result["precision"] == _none("0 of 1 evaluated")
    assert result["precision_lower_bound"] == _none("0 of 1 evaluated")


def test_no_lower_bound_number_without_a_measured_precision():
    # A clean unit is evaluated, nothing is TP or FP, and one identity with
    # another case label is positive.
    labels = {"B01": "clean", "B02": "orphaned_service_account"}
    records = [_binding("B01", "would_break"), _binding("B02")]

    result = score_case_type(GCP_SHADOW, records, labels, set(labels), set(labels))

    assert result["unlabeled_positive"] == 1
    assert result["precision"] == _none("no positive identities")
    assert result["precision_lower_bound"] == _none("no positive identities")


def test_false_positive_outside_the_eligible_population_is_never_hidden():
    # A flagged clean service account is outside the human denominator but
    # is still a false positive: TP 1, FP 1, precision 1/2.
    labels = {"B01": "gcp_shadowed_binding", "B02": "clean", "S01": "clean"}
    records = [_binding("B01"), _binding("S01")]

    result = score_case_type(GCP_SHADOW, records, labels, set(labels), {"B01", "B02"})

    assert result["false_positive"] == 1
    assert result["false_positive_outside_eligible"] == 1
    assert result["clean_eligible_with_decision_record"] == 0
    assert result["clean_outside_eligible_with_decision_record"] == 1
    assert result["precision"] == _exact(1, 2, "0.5000")


def test_a_false_positive_never_coexists_with_not_measurable():
    # Every combination of "no record", "safe" and "would_break" over a
    # planted human, a clean human, a clean service account (outside the
    # human denominator) and an identity with another case label.
    labels = {
        "H1": "gcp_shadowed_binding",
        "H2": "clean",
        "S1": "clean",
        "O1": "orphaned_service_account",
    }
    humans = {"H1", "H2"}
    only_outside_false_positive = 0

    for states in itertools.product((None, "safe", "would_break"), repeat=len(labels)):
        records = [_binding(i, state) for i, state in zip(labels, states) if state]
        result = score_case_type(GCP_SHADOW, records, labels, set(labels), humans)
        if not result["false_positive"]:
            continue
        printed = [result["precision"], result["precision_lower_bound"]]
        for ratio in filter(None, printed):
            assert ratio["value"] is not None, states
            assert "not measurable" not in ratio["status"], states
        if result["false_positive"] == result["false_positive_outside_eligible"]:
            if result["clean_eligible_with_decision_record"] == 0:
                only_outside_false_positive += 1

    # The case that matters was reached: the only clean unit with a record
    # is the one outside the eligible population.
    assert only_outside_false_positive > 0


def test_an_outside_false_positive_alone_gives_a_printed_zero_precision():
    labels = {"H1": "gcp_shadowed_binding", "H2": "clean", "S1": "clean"}

    result = score_case_type(GCP_SHADOW, [_binding("S1")], labels, set(labels), {"H1", "H2"})

    assert (result["true_positive"], result["false_positive"]) == (0, 1)
    assert result["false_positive_outside_eligible"] == 1
    assert result["precision"] == _exact(0, 1, "0.0000")


def test_precision_is_not_measurable_with_no_positive_identity():
    labels = {"SH01": "shadow_permission", "C01": "clean"}

    result = score_case_type(
        SHADOW, [_shadow("C01", "would_break")], labels, set(labels), set(labels)
    )

    assert result["precision"] == _none("no positive identities")
    assert result["recall"] == _exact(0, 1, "0.0000")


# unused_service_account_key, hand-worked
#
#  account  label                       records                   every safe   any safe
#  U1       unused_service_account_key  safe safe                 TP           TP
#  U2       unused_service_account_key  safe would_break          FN           TP
#  U3       unused_service_account_key  none                      FN           FN
#  C1       clean                       safe safe would_break     -            FP
#  C2       clean                       safe safe                 FP           FP
#  C3       clean                       would_break               -            -
#
#  every safe: TP 1, FP 1, FN 2, precision 1/2 = 0.5000, recall 1/3 = 0.3333
#  any safe:   TP 2, FP 2, FN 1; moved to positive: C1, U2
#  permission records: 10, safe 7, would_break 3,
#  safe on positive accounts (U1, C2) 4, safe elsewhere 3
SA_LABELS = {
    "U1": "unused_service_account_key",
    "U2": "unused_service_account_key",
    "U3": "unused_service_account_key",
    "C1": "clean",
    "C2": "clean",
    "C3": "clean",
}
SA_RECORDS = [
    _key("U1"),
    _key("U1"),
    _key("U2"),
    _key("U2", "would_break"),
    _key("C1"),
    _key("C1"),
    _key("C1", "would_break"),
    _key("C2"),
    _key("C2"),
    _key("C3", "would_break"),
]


def test_known_answer_unused_key_uses_the_every_record_rule():
    result = score_case_type(UNUSED, SA_RECORDS, SA_LABELS, set(SA_LABELS), set(SA_LABELS))

    assert (result["true_positive"], result["false_positive"], result["false_negative"]) == (1, 1, 2)
    assert result["false_negative_no_decision_record"] == 1
    assert result["false_negative_record_not_positive"] == 1
    assert (result["clean_eligible_with_decision_record"], result["clean_eligible"]) == (3, 3)
    assert result["precision"] == _exact(1, 2, "0.5000")
    assert result["recall"] == _exact(1, 3, "0.3333")


def test_known_answer_sensitivity_row_is_counts_only():
    result = sensitivity_any_record_safe(UNUSED, SA_RECORDS, SA_LABELS)

    assert result["primary_rule"] == {
        "rule": "every_record_safe",
        "positive_identities": 2,
        "true_positive": 1,
        "false_positive": 1,
        "false_negative": 2,
        "unlabeled_positive": 0,
    }
    assert result["sensitivity_rule"] == {
        "rule": "any_record_safe",
        "positive_identities": 4,
        "true_positive": 2,
        "false_positive": 2,
        "false_negative": 1,
        "unlabeled_positive": 0,
    }
    assert result["accounts_moved_to_positive"] == ["C1", "U2"]


def test_known_answer_permission_records_are_unlabeled_counts():
    result = service_account_permission_records(UNUSED, SA_RECORDS, SA_LABELS)

    assert (result["records"], result["safe"], result["would_break_evaluated_not_recommended"]) == (10, 7, 3)
    assert result["safe_on_positive_accounts"] == 4
    assert result["safe_on_other_accounts_unlabeled"] == 3
    assert result["unverifiable"] == 0
    assert [a["identity_id"] for a in result["accounts"]] == ["C1", "C2", "C3", "U1", "U2"]


@pytest.mark.parametrize(
    "members, with_record, positive, rate",
    [
        ({"A07", "A08"}, 0, 0, _none("0 of 2 evaluated")),
        ({"A05", "A06", "A07"}, 2, 1, _exact(1, 2, "0.5000", "measured on 2 of 3 evaluated")),
        ({"A05", "A06"}, 2, 1, _exact(1, 2, "0.5000")),
    ],
)
def test_known_answer_cohort_rate_is_never_a_vacuous_zero(members, with_record, positive, rate):
    result = score_cohort("synthetic", "aws", members, AWS_DATASET, AWS_RECORDS)

    assert (result["members"], result["with_decision_record"], result["positive"]) == (
        len(members),
        with_record,
        positive,
    )
    assert result["false_positive_rate"] == rate


def test_shadow_records_for_one_identity_must_agree():
    with pytest.raises(EvalIntegrityError, match="disagree"):
        positive_identities(
            [_shadow("A01"), _shadow("A01", "would_break")], "shadowed_grant", SHADOW.rule
        )


def test_outcome_and_verified_safe_must_agree():
    record = {**_shadow("A01", "would_break"), "verified_safe": True}
    with pytest.raises(EvalIntegrityError, match="verified_safe"):
        positive_identities([record], "shadowed_grant", SHADOW.rule)


def test_unknown_outcome_is_an_integrity_failure():
    with pytest.raises(EvalIntegrityError, match="unknown simulation_outcome"):
        positive_identities([_shadow("A01", "probably")], "shadowed_grant", SHADOW.rule)


def test_unverifiable_is_never_positive():
    for rule in ("broad_grant_safe", "every_record_safe", "any_record_safe"):
        assert positive_identities([_key("U1", "unverifiable")], "unused_service_account_key", rule) == set()


def test_a_record_for_an_unlabeled_identity_is_an_integrity_failure():
    with pytest.raises(EvalIntegrityError, match="labels missing"):
        score_case_type(SHADOW, [_shadow("Z99")], AWS_LABELS, AWS_DATASET, AWS_DATASET)


def test_check_labels_accepts_a_complete_label_set():
    check_labels("aws", AWS_LABELS, AWS_DATASET)


@pytest.mark.parametrize(
    "labels, required, message",
    [
        ({"A01": "shadow_permission"}, {"A01", "A02"}, "labels missing"),
        ({"A01": "shadow_permission", "A02": "brand_new_case"}, {"A01"}, "unknown case types"),
        ({"A01": "clean"}, {"A01"}, "nothing planted"),
        # A GCP case type on the AWS side is unknown there.
        ({"A01": "shadow_permission", "A02": "gcp_shadowed_binding"}, {"A01"}, "unknown case types"),
    ],
)
def test_check_labels_failures(labels, required, message):
    with pytest.raises(EvalIntegrityError, match=message):
        check_labels("aws", labels, required)


def test_cohort_is_broad_holders_minus_planted_cases():
    members = derive_cohort("synthetic", {"A01", "A05", "A09"}, AWS_LABELS, "shadow_permission", 2)
    assert members == {"A05", "A09"}


@pytest.mark.parametrize("expected_size", [1, 3])
def test_cohort_size_mismatch_is_an_integrity_failure(expected_size):
    with pytest.raises(EvalIntegrityError, match="expected"):
        derive_cohort("synthetic", {"A05", "A09"}, AWS_LABELS, "shadow_permission", expected_size)


def test_cohort_candidate_without_a_label_is_an_integrity_failure():
    with pytest.raises(EvalIntegrityError, match="labels missing"):
        derive_cohort("synthetic", {"Z99"}, AWS_LABELS, "shadow_permission", 1)


# Report assembly: which population each denominator uses, hand-worked
#
#  AWS   SH1 planted, safe record     N1 clean          L1-L6 legit admins (clean)
#        O1 clean admin holder        D1 naming_drift   Z1 clean, not in dataset
#  GCP   users: G1 planted, safe record; G2 clean; B1-B5 legit broad (clean)
#        service accounts: S1 planted, safe twice; S2 clean, safe and would_break
#        S3 orphaned: labeled, never requested
#
#  shadow_permission: clean AWS identities in dataset = N1, L1-L6, O1 = 8
#  gcp_shadowed_binding: clean humans = G2, B1-B5 = 6 (S2 is not counted)
#  unused key: service accounts in dataset = 2, clean 1, precision 1/1
def _synthetic_report():
    admins = [f"L{n}" for n in range(1, 7)]
    broad = [f"B{n}" for n in range(1, 6)]
    aws_ids = ["SH1", "N1", *admins, "O1", "D1"]
    gcp_types = {**{i: "user" for i in ["G1", "G2", *broad]}, "S1": "service_account", "S2": "service_account"}
    facts = {
        "aws": harness._CloudFacts(
            principal_types={i: "user" for i in aws_ids},
            admin_holders=frozenset(["SH1", "O1", *admins]),
            admin_holders_without_narrow_grant=frozenset(["O1", *admins]),
            cohort_candidates=frozenset(["SH1", *admins]),
            wildcard_holders=frozenset(["SH1", "O1", *admins]),
        ),
        "gcp": harness._CloudFacts(
            principal_types=gcp_types,
            admin_holders=frozenset(["G1"]),
            admin_holders_without_narrow_grant=frozenset(),
            cohort_candidates=frozenset(broad),
            wildcard_holders=frozenset(["G1"]),
        ),
    }
    labels = ground_truth.Labels(
        aws={
            **{i: "clean" for i in aws_ids},
            "Z1": "clean",
            "SH1": "shadow_permission",
            "D1": "naming_drift",
        },
        gcp={
            **{i: "clean" for i in gcp_types},
            "G1": "gcp_shadowed_binding",
            "S1": "unused_service_account_key",
            "S3": "orphaned_service_account",
        },
    )
    decisions = {
        "aws": [_shadow("SH1")],
        "gcp": [_binding("G1"), _key("S1"), _key("S1"), _key("S2"), _key("S2", "would_break")],
    }
    observations = {i: {"simulation_outcome": "safe", "confidence": "1.0000"} for i in ["SH1", "O1", *admins]}
    population = {"aws": [*aws_ids, "Z1"], "gcp": list(gcp_types)}
    return harness._build_report(population, facts, decisions, observations, labels, {"synthetic": "0" * 64})


def test_known_answer_denominators_per_case_type():
    report = _synthetic_report()
    shadow, binding, unused = report["case_types"]

    assert (shadow["eligible_population"], shadow["clean_eligible"]) == (10, 8)
    assert shadow["precision"] == _none("0 of 8 evaluated")
    assert (binding["eligible_population"], binding["clean_eligible"]) == (7, 6)
    assert binding["precision"] == _none("0 of 6 evaluated")
    assert (unused["eligible_population"], unused["clean_eligible"]) == (2, 1)
    assert unused["precision"] == _exact(1, 1, "1.0000")
    assert unused["recall"] == _exact(1, 1, "1.0000")


def test_known_answer_coverage_cohorts_and_observation_rows():
    report = _synthetic_report()

    aws = report["coverage"]["aws"]
    assert (aws["requested"], aws["in_dataset"], aws["not_in_dataset"], aws["with_decision_record"]) == (11, 10, 1, 1)
    assert aws["admin_level_holders"] == {
        "total": 8,
        "with_decision_record": 1,
        "without_decision_record": 7,
        "without_decision_record_and_no_narrow_grant": 7,
    }
    assert [c["false_positive_rate"] for c in report["legit_cohorts"]] == [
        _none("0 of 6 evaluated"),
        _none("0 of 5 evaluated"),
    ]
    rows = report["module_level_observation"]["rows"]
    assert [r["identities"] for r in rows] == [6, 1]
    assert [i["identity_id"] for i in rows[1]["per_identity"]] == ["O1"]
    assert report["unused_key_sensitivity"]["accounts_moved_to_positive"] == ["S2"]


def test_rendered_markdown_shows_counts_beside_not_measurable():
    text = render_markdown(_synthetic_report())

    assert (
        "| `shadow_permission` | aws | 1 | 1 | 0 | 0 of 8 | not measurable: 0 of 8 evaluated | 1/1 (1.0000) |"
        in text
    )
    assert "| legit-admin | aws | 6 | 6 | 0 | 0 | not measurable: 0 of 6 evaluated |" in text
    assert "0.00%" not in text and "0/0" not in text
