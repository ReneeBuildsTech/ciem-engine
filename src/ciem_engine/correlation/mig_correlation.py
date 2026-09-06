"""
mig_correlation.py -- non-negotiable #4: reuse MIG's ITDR Sub-wave 3
cross-project correlation pattern (shared Athena/Glue data lake, findings
from separate tools joined by identity, surfaced as one stronger
correlated finding rather than two separate weaker ones -- see MIG's
ADR-008 and the P3/P4 cross-project correlation work in its BUILD_LOG).

Concretely, once this exists for real: ciem-engine's findings get written
to the same shared S3 data lake structure MIG already uses
(org-siem-logs-<account>/source=ciem_engine/year=Y/month=M/day=D/...),
partitioned and schema'd the same way MIG's own s3_ingest.py writes
mcig_governance_findings -- so an Athena query can join
ciem_engine findings against mcig_governance_findings on identity and
surface, for example: an identity MIG already flagged as
IDENTITY_MAP_DRIFT that ciem-engine also flags as a shadowed_grant
candidate -- two independent tools agreeing is a stronger signal than
either alone, which is exactly the ADR-008 premise.

Not implemented yet (next session, and depends on effective_permissions +
scoring existing first -- there's nothing to correlate yet). This module
exists now so the shared-lake write path is a first-class design
decision, not something bolted on after ciem-engine already has its own
incompatible findings format.
"""

from dataclasses import dataclass

from ciem_engine.findings import Finding


@dataclass
class CorrelatedFinding:
    identity_id: str
    ciem_finding: Finding
    mig_finding_type: str
    """MIG's finding_type string for the same identity, e.g.
    'IDENTITY_MAP_DRIFT' or 'ORPHANED_ACCOUNT' -- pulled from
    mcig_governance_findings via the shared Athena join, not duplicated
    here."""
    combined_confidence: float
    """Higher than either finding's standalone confidence -- the
    correlation itself is signal. Exact weighting is next-session work."""


def correlate_with_mig_findings(ciem_findings: list[Finding]) -> list[CorrelatedFinding]:
    raise NotImplementedError(
        "MIG correlation is next-session work, and depends on real "
        "ciem-engine findings existing first. See this module's "
        "docstring for the shared-data-lake mechanism it will use."
    )
