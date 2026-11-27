"""
types.py -- the shape of a ciem-engine recommendation. Two finding types
in v0.1: the normal case, and the one that needs its own category rather
than being scored like a normal one.

Logic that populates these (scoring, simulation) is next session's work --
this module exists now so that boundary is real, not implied.
"""

from dataclasses import dataclass
from enum import Enum

from ciem_engine.models import ShadowedGrantFinding


class FindingType(str, Enum):
    UNUSED_PERMISSION_CANDIDATE = "unused_permission_candidate"
    """A permission attached to an identity that activity data suggests
    is rarely/never used. The normal least-privilege tightening case --
    goes through heuristic + model confidence scoring and safe-simulation
    like anything else."""

    SHADOWED_GRANT = "shadowed_grant"
    """The permission being evaluated is already fully covered by a
    broader grant elsewhere on the same identity (e.g. a narrow policy's
    permission is a strict subset of what an AdministratorAccess group
    membership already grants). Removing the narrow attachment changes
    nothing about the identity's real effective permissions -- the actual
    risk is the broad grant, not the narrow one. Modeled directly on
    identity-fixtures' 18 planted shadow_permission cases, which are
    themselves modeled on the real platform-admins/AdministratorAccess
    finding in multicloud-identity-governance.

    Not scored on whether the narrow permission is used -- "is this used"
    is the wrong question for a shadowed grant. See docs/ARCHITECTURE.md,
    "Why shadowed_grant is its own finding type".

    The earlier rule that this type carries no confidence at all is
    superseded for pipeline results (owner confirmed the decision
    2026-11-26): run_pipeline() attaches the confidence for removing the
    broad grant the finding names. It is confidence in removing the broad
    grant, not in whether the narrow permission is used.
    """

    SHADOWED_BINDING = "shadowed_binding"
    """GCP's own name for the exact same shadowed-grant relationship
    (a narrow project/folder binding fully covered by a broader
    folder/org binding on the same identity) -- named separately from
    SHADOWED_GRANT because the rest of this codebase already treats them
    as parallel-but-distinct (findings/shadowed.py vs. gcp_shadowed.py,
    detect_shadowed_grants() vs. detect_shadowed_bindings(),
    identity-fixtures' own gcp_shadowed_binding ground-truth vocabulary),
    and pipeline.py's real per-cloud metrics need to tell the two apart.
    Added this session (pipeline/observability) -- until now,
    shadowed_grant_to_finding() mapped both clouds' ShadowedGrantFinding
    onto the same SHADOWED_GRANT value, since nothing yet needed to
    distinguish them by finding_type. Confidence means the same as on
    SHADOWED_GRANT: removing the broad binding (the earlier non-scored
    rule is superseded, see there)."""

    UNUSED_SERVICE_ACCOUNT_KEY = "unused_service_account_key"
    """GCP service-account key hygiene: a specific permission granted to
    a service account that real gcp_activity shows zero/rare use of.
    Borrows identity-fixtures' own ground-truth case_type name (see
    gcp_ground_truth.csv) rather than inventing new vocabulary. Populated
    purely from scoring/gcp_heuristic.py's existing per-permission
    service-account scoring (see session 8's investigation) -- no new
    detection algorithm, just a distinct label for a real, already-
    computable signal restricted to principal_type == "service_account".
    Deliberately NOT applied to a human's narrow permissions -- those stay
    unverifiable (see gcp_heuristic.py's docstring), so labeling them at
    all would misrepresent a real absence of evidence as a finding.
    Scored on the same 0.0-1.0 scale as UNUSED_PERMISSION_CANDIDATE.
    Confidence here is about this permission itself -- "is this used" is
    exactly the right question for this finding type, whereas a shadowed
    finding's confidence is about its broad grant.

    The name does not mean the permission is unused: run_pipeline() emits
    this type for every permission the account's own role grants,
    including ones in use (verified_safe False, low confidence)."""


@dataclass
class Finding:
    identity_id: str
    finding_type: FindingType
    permission: str
    """The specific IAM action/permission this finding is about,
    e.g. 's3:GetObject'."""
    confidence: float | None
    """0.0-1.0 confidence in removing the candidate that was scored, from
    scoring/. None when nothing has scored it or the candidate cannot be
    verified. For SHADOWED_GRANT/SHADOWED_BINDING results from
    run_pipeline() the scored candidate is the broad grant, not
    `permission`; the earlier "None for shadowed types" rule is
    superseded for those results."""
    rationale: str
    """Human-readable explanation -- what evidence led to this finding.
    Required for every finding; a recommendation without an explanation
    isn't a recommendation, it's a guess."""
    verified_safe: bool = False
    """Only True after simulation/simulate.py has run this recommendation
    against the identity's full effective permission set and found no
    regression. Never set directly by a scoring step."""


def shadowed_grant_to_finding(
    shadowed: ShadowedGrantFinding, finding_type: FindingType = FindingType.SHADOWED_GRANT
) -> Finding:
    """Adapter onto the generic Finding shape -- see this module's "Two
    representations exist side by side on purpose" note in
    docs/ARCHITECTURE.md. Needed because nothing upstream of this module
    ever actually constructs a Finding from a real detected result (only
    findings/shadowed.py's and findings/gcp_shadowed.py's detectors
    produce the richer ShadowedGrantFinding directly); correlation
    (correlation/mig_correlation.py) is the first real consumer that
    needs the generic shape, since that's what it was designed against.
    Cloud-agnostic: ShadowedGrantFinding is the same dataclass for AWS
    and GCP results, so one adapter covers both.

    `finding_type` defaults to SHADOWED_GRANT (this adapter's original
    behavior, unchanged for existing callers) -- pass
    FindingType.SHADOWED_BINDING explicitly for a GCP result.
    ShadowedGrantFinding itself carries no cloud/hierarchy information to
    infer this from, and last session's correlation work never needed the
    distinction; pipeline.py (this session) does, since its per-cloud
    metrics need `shadowed_grant` and `shadowed_binding` to be genuinely
    separate labels, not the same one twice.

    `permission` is the comma-joined `shadowed_actions` (what's actually
    redundant), not `broad_grant_source` -- a deliberate choice, since
    Finding.permission's own contract is "the specific action/permission
    this finding is about." `confidence` is None here: this adapter has
    no score to attach and must never invent one. The older statement
    that shadowed types never have a confidence is superseded:
    pipeline.py sets the broad-grant removal confidence after calling
    this adapter."""
    return Finding(
        identity_id=shadowed.identity_id,
        finding_type=finding_type,
        permission=", ".join(shadowed.shadowed_actions),
        confidence=None,
        rationale=(
            f"{shadowed.note} (narrow grant: {shadowed.narrow_grant_source}, "
            f"broad grant: {shadowed.broad_grant_source})"
        ),
    )
