"""
CLI tests. main() is a thin wrapper around pipeline.run_pipeline() (see
cli.py's module docstring on why that matters for the deferred MCP
layer) -- these tests exercise it against real identity-fixtures data
through the real argv/stdout surface, not by calling run_pipeline()
directly and skipping the parser.
"""

import json

from ciem_engine.cli import main


def test_run_aws_human_readable_output_for_a_known_real_finding(capsys):
    main(["run", "--cloud", "aws", "--identities", "EMP0146"])

    out = capsys.readouterr().out
    assert "[shadowed_grant] EMP0146:" in out
    assert "confidence=1.00" in out
    assert "verified_safe=True" in out


def test_run_reports_no_findings_for_an_identity_with_none(capsys):
    main(["run", "--cloud", "aws", "--identities", "EMP0001"])

    out = capsys.readouterr().out
    assert "No findings" in out


def test_run_json_output_is_valid_json_matching_the_real_finding(capsys):
    main(["run", "--cloud", "gcp", "--identities", "EMP0011", "--json"])

    out = capsys.readouterr().out
    parsed = json.loads(out)

    assert len(parsed) == 1
    assert parsed[0]["identity_id"] == "EMP0011"
    assert parsed[0]["finding_type"] == "shadowed_binding"
    assert parsed[0]["confidence"] == 1.0
    assert parsed[0]["verified_safe"] is True


def test_run_all_gcp_service_accounts_produces_unused_service_account_key_findings(capsys):
    # --all should enumerate every real GCP principal_ref, not a
    # hardcoded or synthetic list -- confirms at least sa-cicd-deploy's
    # 10 real permission findings are in there among everything else.
    main(["run", "--cloud", "gcp", "--all", "--json"])

    out = capsys.readouterr().out
    parsed = json.loads(out)

    sa_findings = [
        f for f in parsed
        if f["identity_id"] == "sa-cicd-deploy@eng-prod-5f2a1.iam.gserviceaccount.com"
    ]
    assert len(sa_findings) == 10


def test_multiple_comma_separated_identities_are_all_processed(capsys):
    main(["run", "--cloud", "aws", "--identities", "EMP0146,EMP0001", "--json"])

    out = capsys.readouterr().out
    parsed = json.loads(out)

    assert {f["identity_id"] for f in parsed} == {"EMP0146"}  # EMP0001 has no finding
