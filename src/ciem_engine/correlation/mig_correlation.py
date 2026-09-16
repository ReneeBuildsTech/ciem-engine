"""
mig_correlation.py -- non-negotiable #4: reuse MIG's ITDR Sub-wave 3
cross-project correlation pattern (shared Athena/Glue data lake, findings
from separate tools joined by identity, surfaced as one stronger
correlated finding rather than two separate weaker ones -- see MIG's
ADR-008 and the P3/P4 cross-project correlation work in its BUILD_LOG).

## Investigated before writing anything: MIG's real pattern, and a real blocker

Inspected MIG's actual code (not just its ADR prose): `scripts/
s3_ingest.py::export_to_shared_lake()` writes one JSON object per finding
to `s3://org-siem-logs/source=mcig_governance/year=Y/month=M/day=D/
run_<ts>.jsonl`; `terraform/shared_lake_export.tf` registers that as Glue
table `okta_siem_db.mcig_governance_findings`
(`run_timestamp, finding_id, finding_type, identity, okta_username,
detail, remediated`). When `iam-auditor-ai` (P4) needed the same shared
catalog, it got its OWN sibling table (`iam_auditor_findings`) rather
than being forced into MIG's row shape, because P4's real export is
array-per-scan-run, not row-per-finding -- ADR-008 documents that as a
deliberate, permanent difference. This module follows the same
established precedent: `to_shared_lake_record()` below shapes
ciem-engine's findings into their OWN row-per-finding record (mirroring
MIG's simpler shape, since ciem-engine's `Finding` is naturally one row
per finding too, dropping `okta_username` -- there is no Okta angle to
ciem-engine's findings) for a future `okta_siem_db.ciem_engine_findings`
sibling table. That table doesn't exist yet -- provisioning it is real
infra work (Terraform + a live S3 write path) explicitly out of scope
this session, so `to_shared_lake_record()` stops at producing the exact
row dict; no boto3 call lives here yet. Building a live write path aimed
at a Glue table that doesn't exist would be exactly the kind of
"looks live but isn't" gap this portfolio's verification standard exists
to catch.

**The real blocker found before designing the join itself**: checked
whether MIG's real fixture identities (`config/identity_map.json`:
`admin-user`, `guest-eve`, `guest-frank`, `orphan-drift-user`,
`orphan-svc`, plus the live ungoverned GCP SA
`DENYLIST_ENTRY_29@DENYLIST_ENTRY_28.iam.gserviceaccount.com`) share ANY key
with identity-fixtures' population (500 EMP-numbered employees, 12
`sa-*@<project>.iam.gserviceaccount.com` service accounts) that
ciem-engine actually consumes. Checked every plausible join field
(`employee_id`, `aws_iam_user`, `okta_username`, `full_name`, GCP
`principal_ref`, GCP `sa_id`) against MIG's identity set: zero overlap on
all of them. This is the exact same situation MIG's own Grafana panel
already documents honestly for its P4 join (`k8s/grafana/dashboard.json`):
"the join capability is real and tested... but... returns zero rows in
production" because the two systems' flagged identities don't correspond
to the same real population. `correlate_with_mig_findings()` below is
real, working join logic, proven against a real ciem-engine finding --
but proving it end-to-end against MIG's ACTUAL exported findings is
blocked on a real, separate scoping decision (MIG adopting
identity-fixtures' roster, ciem-engine adopting MIG's fixture identities,
or an explicit alias-mapping layer between the two) that this session
does not make. `tests/test_mig_correlation.py` says so plainly and uses
an explicitly-labeled SYNTHETIC MIG-findings fixture, never presented as
real MIG output.

## Signature note: mig_findings is now an explicit parameter

The original v0.1 stub's signature (`correlate_with_mig_findings(
ciem_findings)`) implicitly assumed the join would happen server-side, in
an Athena SQL query, the way MIG's real P3/P4 correlation dashboards
work. Building that requires the shared Glue table this module's
docstring already says doesn't exist yet for ciem-engine. Doing the join
in-process instead means this function needs MIG's findings as data, not
assumed to be queryable live -- so `mig_findings` is now a required
parameter, shaped like rows read from `mcig_governance_findings`
(dicts with at least `identity` and `finding_type`; `okta_username` is
accepted but ignored since it plays no role in this join).
"""

from dataclasses import dataclass

from ciem_engine.findings import Finding

__all__ = ["CorrelatedFinding", "correlate_with_mig_findings", "to_shared_lake_record"]

COMBINED_CONFIDENCE_BOOST = 0.25
"""A documented, deliberately simple placeholder -- not empirically
tuned. There is no real correlated data to calibrate a weighting against
(see this module's docstring on the identity-overlap blocker); revisit
once real correlated rows exist to learn from."""


@dataclass
class CorrelatedFinding:
    identity_id: str
    ciem_finding: Finding
    mig_finding_type: str
    """MIG's finding_type string for the same identity, e.g.
    'IDENTITY_MAP_DRIFT' or 'ORPHANED_ACCOUNT' -- pulled from
    mcig_governance_findings via the shared Athena join, not duplicated
    here."""
    combined_confidence: float | None
    """Higher than ciem_finding's standalone confidence when it has one
    -- the correlation itself is signal. None when ciem_finding.confidence
    is None (e.g. a SHADOWED_GRANT finding, never scored on the 0-1 scale
    by design -- see FindingType.SHADOWED_GRANT) rather than a fabricated
    number. The original stub declared this field as plain float; fixed
    while implementing, since a shadowed_grant correlation would
    otherwise have forced a made-up confidence onto a finding type that
    deliberately doesn't have one."""


def to_shared_lake_record(finding: Finding, run_timestamp: str) -> dict:
    """Shapes one ciem-engine Finding into the row dict a future
    okta_siem_db.ciem_engine_findings Glue table would read -- mirrors
    mcig_governance_findings' own row-per-finding shape (run_timestamp,
    finding_id, finding_type, identity, detail, remediated), minus
    okta_username (no Okta angle here) plus nothing else added. Pure
    shaping only -- no S3 write, no live table exists yet to write to
    (see this module's docstring)."""
    finding_id = f"{finding.identity_id}:{finding.finding_type.value}:{finding.permission}"
    return {
        "run_timestamp": run_timestamp,
        "finding_id": finding_id,
        "finding_type": finding.finding_type.value,
        "identity": finding.identity_id,
        "detail": {
            "permission": finding.permission,
            "confidence": finding.confidence,
            "rationale": finding.rationale,
            "verified_safe": finding.verified_safe,
        },
        "remediated": 0,
        # Always 0 -- ciem-engine has no remediation action yet, unlike
        # MIG's remediate.py. Kept as a real column (not omitted) so a
        # future Athena UNION-style query across both tables doesn't need
        # a schema-shape special case for this one field.
    }


def correlate_with_mig_findings(
    ciem_findings: list[Finding], mig_findings: list[dict]
) -> list[CorrelatedFinding]:
    """For every ciem-engine finding whose identity also appears in
    mig_findings (rows shaped like mcig_governance_findings), emit one
    CorrelatedFinding per matching MIG row -- an identity can have more
    than one MIG finding_type on record, and each is independently a
    stronger signal alongside the same ciem finding, mirroring how
    findings/shadowed.py emits one finding per covering broad grant
    rather than collapsing multiple real matches into one."""
    mig_findings_by_identity: dict[str, list[dict]] = {}
    for row in mig_findings:
        mig_findings_by_identity.setdefault(row["identity"], []).append(row)

    correlated: list[CorrelatedFinding] = []
    for ciem_finding in ciem_findings:
        for mig_row in mig_findings_by_identity.get(ciem_finding.identity_id, []):
            if ciem_finding.confidence is None:
                combined_confidence = None
            else:
                combined_confidence = min(1.0, ciem_finding.confidence + COMBINED_CONFIDENCE_BOOST)

            correlated.append(
                CorrelatedFinding(
                    identity_id=ciem_finding.identity_id,
                    ciem_finding=ciem_finding,
                    mig_finding_type=mig_row["finding_type"],
                    combined_confidence=combined_confidence,
                )
            )

    return correlated
