"""
mig_correlation.py -- non-negotiable #4: reuse MIG's ITDR Sub-wave 3
cross-project correlation pattern (shared Athena/Glue data lake, findings
from separate tools joined by identity, surfaced as one stronger
correlated finding rather than two separate weaker ones -- see MIG's
ADR-008 and the okta-aws-siem-stage2 / iam-auditor-ai cross-project
correlation work in its BUILD_LOG).

## Investigated before writing anything: MIG's real pattern, and a real blocker

Inspected MIG's actual code (not just its ADR prose): `scripts/
s3_ingest.py::export_to_shared_lake()` writes one JSON object per finding
to `s3://org-siem-logs/source=mcig_governance/year=Y/month=M/day=D/
run_<ts>.jsonl`; `terraform/shared_lake_export.tf` registers that as Glue
table `okta_siem_db.mcig_governance_findings`
(`run_timestamp, finding_id, finding_type, identity, okta_username,
detail, remediated`). When `iam-auditor-ai` needed the same shared
catalog, it got its OWN sibling table (`iam_auditor_findings`) rather
than being forced into MIG's row shape, because iam-auditor-ai's real export is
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
`<service-account-name>@<gcp-project-id>.iam.gserviceaccount.com`) share ANY key
with identity-fixtures' population (500 EMP-numbered employees, 12
`sa-*@<project>.iam.gserviceaccount.com` service accounts) that
ciem-engine actually consumes. Checked every plausible join field
(`employee_id`, `aws_iam_user`, `okta_username`, `full_name`, GCP
`principal_ref`, GCP `sa_id`) against MIG's identity set: zero overlap on
all of them. This is the exact same situation MIG's own Grafana panel
already documents honestly for its iam-auditor-ai join (`k8s/grafana/dashboard.json`):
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
an Athena SQL query, the way MIG's real cross-project correlation dashboards
work. Building that requires the shared Glue table this module's
docstring already says doesn't exist yet for ciem-engine. Doing the join
in-process instead means this function needs MIG's findings as data, not
assumed to be queryable live -- so `mig_findings` is now a required
parameter, shaped like rows read from `mcig_governance_findings`
(dicts with at least `identity` and `finding_type`; `okta_username` is
accepted but ignored since it plays no role in this join).

## Real identity-bridge translation (this session)

MIG's real findings key `identity` by MIG's own identity strings
(`admin-user`, `orphan-drift-user`, etc.) -- not by any identity-fixtures
identity_id. Session 10 above only ever demonstrated the join against
`SYNTHETIC_MIG_FINDINGS` that (necessarily, at the time) reused
identity-fixtures' own keys directly as a stand-in, since no real bridge
existed yet to translate between the two identity spaces.

identity-fixtures now ships a real, committed declared alias bridge,
loaded via `identity_fixtures.load_identity_bridge()` -- the package's
own real, `importlib.resources`-backed loader, proven against a fresh
non-editable install (see identity-fixtures' own BUILD_LOG.md). An
earlier version of this docstring pointed at a ciem-engine-side
`ingestion.load_identity_bridge()` wrapper working around a packaging
gap in identity-fixtures at the time; that gap is fixed at the source
now, so the wrapper was removed rather than kept as a second,
now-redundant code path. `correlate_with_mig_findings()` takes an
optional `identity_bridge` parameter: when given, each MIG finding's
`identity` is looked up in the bridge's `bridges[]` rows by
`mig_identity`, and translated to that row's real `fixture_identity`
before the join runs -- exactly the real, declared translation this
whole mechanism exists for. `identity_bridge=None` (the default)
preserves this function's original, pre-bridge behavior byte-for-byte,
so every existing caller/test that passes MIG-shaped rows already keyed
by a real identity-fixtures identity_id keeps working unchanged.

`CorrelatedFinding.match_quality` carries the bridge row's own
`exact`/`approximate` label through to the caller -- **never silently
dropped**. An `approximate` bridge-derived correlation (e.g. `orphan-svc`)
must stay distinguishable downstream from an `exact` one
(`orphan-drift-user`), not flattened into one confidence-free blob;
`None` only when no bridge was used at all (the pre-bridge behavior,
where there is no match-quality concept to report).

## The NHI/claude-code path is deliberately separate, not forced through this same join

`identity_bridge`'s `nhi_registry` section is structurally different
from `bridges[]`: a real, external, non-fixture identity (`claude-code`)
with no identity-fixtures identity_id to join against at all -- it
isn't part of identity-fixtures' AWS/GCP population, so there is no
`ciem_finding.identity_id` it could ever match. Forcing it through
`correlate_with_mig_findings()`'s identity-join model would mean
inventing a fake ciem-engine finding for an identity this engine has
never actually detected anything about. `resolve_nhi_identity()` below
is a genuinely different operation instead: it resolves a real registry
entry (proving the reference is real and where its real source of truth
lives), not joining two finding lists by a shared key.
"""

from dataclasses import dataclass

from ciem_engine.findings import Finding

__all__ = [
    "CorrelatedFinding",
    "correlate_with_mig_findings",
    "to_shared_lake_record",
    "NhiResolution",
    "resolve_nhi_identity",
    "nhi_resolution_to_shared_lake_record",
]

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
    """ciem_finding's confidence plus COMBINED_CONFIDENCE_BOOST, capped
    at 1.0 -- the correlation itself is signal. None when
    ciem_finding.confidence is None, rather than a fabricated number.
    The original stub declared this field as plain float.

    The reason once given here, that a SHADOWED_GRANT finding is never
    scored, is superseded. One straight from shadowed_grant_to_finding()
    still has None, but one returned by run_pipeline() carries the
    confidence in removing its broad grant, so it is boosted like any
    other (at 1.0 the cap leaves it unchanged)."""
    match_quality: str | None = None
    """The identity bridge's own 'exact'/'approximate' label for the
    translation that produced this correlation (see this module's
    docstring) -- never silently dropped, so an approximate-match
    correlation (e.g. orphan-svc) stays distinguishable downstream from
    an exact one (orphan-drift-user). None only when no identity_bridge
    was passed to correlate_with_mig_findings() at all -- there is no
    match-quality concept to report for a direct, un-translated join."""


def to_shared_lake_record(finding: Finding, run_timestamp: str, *, correlation_basis: str | None = None) -> dict:
    """Shapes one ciem-engine Finding into the row dict a future
    okta_siem_db.ciem_engine_findings Glue table would read -- mirrors
    mcig_governance_findings' own row-per-finding shape (run_timestamp,
    finding_id, finding_type, identity, detail, remediated), minus
    okta_username (no Okta angle here) plus nothing else added. Pure
    shaping only -- no S3 write, no live table exists yet to write to
    (see this module's docstring).

    `correlation_basis` (new this session): pass `"declared_alias"` when
    shaping a finding that reached the shared lake *through* the real
    identity bridge (e.g. `to_shared_lake_record(correlated.ciem_finding,
    ts, correlation_basis="declared_alias")`) -- the marker a downstream
    consumer (dashboard, shared lake) needs to distinguish a
    bridge-derived correlation from a future directly-matched one, once
    the real identity-population gap this bridge stands in for is
    someday closed for real. Omitted from the output dict entirely
    (not present, not merely null) when not given, so every existing
    caller shaping a plain, non-correlated Finding gets the exact same
    output shape as before this session -- zero regressions."""
    finding_id = f"{finding.identity_id}:{finding.finding_type.value}:{finding.permission}"
    record = {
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
    if correlation_basis is not None:
        record["correlation_basis"] = correlation_basis
    return record


def correlate_with_mig_findings(
    ciem_findings: list[Finding],
    mig_findings: list[dict],
    identity_bridge: dict | None = None,
) -> list[CorrelatedFinding]:
    """For every ciem-engine finding whose identity also appears in
    mig_findings (rows shaped like mcig_governance_findings), emit one
    CorrelatedFinding per matching MIG row -- an identity can have more
    than one MIG finding_type on record, and each is independently a
    stronger signal alongside the same ciem finding, mirroring how
    findings/shadowed.py emits one finding per covering broad grant
    rather than collapsing multiple real matches into one.

    `identity_bridge` (optional): identity-fixtures' real bridge data --
    see `identity_fixtures.load_identity_bridge()`, the sole real
    loader. When given, each mig_findings
    row's `identity` (a real MIG identity string, e.g.
    "orphan-drift-user") is translated through the bridge's `bridges[]`
    to its real `fixture_identity` before the join runs, and the
    matching row's `match_quality` ("exact"/"approximate") is carried
    onto every CorrelatedFinding produced from it -- never dropped. A
    MIG identity with no bridge row, or a bridge row with no
    fixture_identity (e.g. orphan-svc, whose alias lives in nhi_registry
    instead -- see resolve_nhi_identity()), contributes no correlation
    from this function; that's the NHI path's job, not this one's.

    `identity_bridge=None` (the default) preserves this function's
    original, pre-bridge behavior exactly: `mig_findings` rows are
    joined directly on `identity` as already being a real
    identity-fixtures identity_id, no translation attempted -- every
    existing caller keeps working unchanged."""
    if identity_bridge is not None:
        bridge_by_mig_id = {row["mig_identity"]: row for row in identity_bridge.get("bridges", [])}
        translated_mig_findings = []
        for row in mig_findings:
            bridge_row = bridge_by_mig_id.get(row["identity"])
            if bridge_row is None or bridge_row.get("fixture_identity") is None:
                continue
            translated = dict(row)
            translated["identity"] = bridge_row["fixture_identity"]
            translated["_match_quality"] = bridge_row["match_quality"]
            translated_mig_findings.append(translated)
        mig_findings = translated_mig_findings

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
                    match_quality=mig_row.get("_match_quality"),
                )
            )

    return correlated


@dataclass
class NhiResolution:
    """A resolved real entry from identity_bridge's nhi_registry --
    structurally distinct from CorrelatedFinding on purpose (see this
    module's docstring on why the NHI path doesn't share
    correlate_with_mig_findings()'s join model): there is no
    ciem_finding, mig_finding_type, or combined_confidence here, because
    there are no two finding lists being joined -- this is "is this a
    real, recognized NHI identity, and where does its real source of
    truth live," not a detection result."""

    nhi_id: str
    identity_name: str
    principal_type: str
    source_system: str
    source_of_truth_ref: str
    correlation_basis: str = "declared_alias"


def resolve_nhi_identity(identity_name: str, identity_bridge: dict) -> NhiResolution | None:
    """Looks up `identity_name` (e.g. "claude-code") in
    identity_bridge's nhi_registry.entries by identity_name. Returns
    None if not registered -- callers must not fabricate a resolution
    for an identity this registry doesn't actually recognize."""
    entries = identity_bridge.get("nhi_registry", {}).get("entries", [])
    for entry in entries:
        if entry["identity_name"] == identity_name:
            return NhiResolution(
                nhi_id=entry["nhi_id"],
                identity_name=entry["identity_name"],
                principal_type=entry["principal_type"],
                source_system=entry["source_system"],
                source_of_truth_ref=entry["source_of_truth_ref"],
            )
    return None


def nhi_resolution_to_shared_lake_record(resolution: NhiResolution, run_timestamp: str) -> dict:
    """Shapes a real NhiResolution into a shared-lake-compatible row --
    mirrors to_shared_lake_record()'s top-level shape (run_timestamp,
    finding_id, finding_type, identity, detail, remediated,
    correlation_basis), but for a resolved NHI reference, not a scored
    Finding: there is no confidence/rationale/verified_safe to shape
    here, since resolving a registry entry isn't a detection result."""
    return {
        "run_timestamp": run_timestamp,
        "finding_id": f"{resolution.identity_name}:nhi_registry_resolution",
        "finding_type": "nhi_registry_resolution",
        "identity": resolution.identity_name,
        "detail": {
            "nhi_id": resolution.nhi_id,
            "principal_type": resolution.principal_type,
            "source_system": resolution.source_system,
            "source_of_truth_ref": resolution.source_of_truth_ref,
        },
        "remediated": 0,
        "correlation_basis": resolution.correlation_basis,
    }
