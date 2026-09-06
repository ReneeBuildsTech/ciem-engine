"""
types.py -- the shape of a ciem-engine recommendation. Two finding types
in v0.1: the normal case, and the one that needs its own category rather
than being scored like a normal one.

Logic that populates these (scoring, simulation) is next session's work --
this module exists now so that boundary is real, not implied.
"""

from dataclasses import dataclass
from enum import Enum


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
    themselves modeled on the real infra-administrators/AdministratorAccess
    finding in multicloud-identity-governance.

    Deliberately NOT scored on the same confidence scale as
    UNUSED_PERMISSION_CANDIDATE -- "is this used" is the wrong question
    for a shadowed grant. See docs/ARCHITECTURE.md, "Why shadowed_grant
    is its own category."
    """


@dataclass
class Finding:
    identity_id: str
    finding_type: FindingType
    permission: str
    """The specific IAM action/permission this finding is about,
    e.g. 's3:GetObject'."""
    confidence: float | None
    """0.0-1.0, from scoring/heuristic.py + scoring/model.py. None for
    finding types (like SHADOWED_GRANT) that aren't scored on this scale."""
    rationale: str
    """Human-readable explanation -- what evidence led to this finding.
    Required for every finding; a recommendation without an explanation
    isn't a recommendation, it's a guess."""
    verified_safe: bool = False
    """Only True after simulation/simulate.py has run this recommendation
    against the identity's full effective permission set and found no
    regression. Never set directly by a scoring step."""
