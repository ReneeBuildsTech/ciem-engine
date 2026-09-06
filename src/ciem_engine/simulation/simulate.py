"""
simulate.py -- safe-simulation. Non-negotiable #2: a recommendation only
ever becomes Finding.verified_safe=True by passing through here, and this
always simulates against the identity's full EffectivePermissionSet
(every policy + group union), never against the single narrow policy the
recommendation happens to be about. A tightened policy can look safe in
isolation and still be safe only because a broader grant elsewhere was
covering the gap -- simulating against the narrow policy alone would miss
exactly that case, which is the same failure mode identity-fixtures'
shadow_permission cases are built to catch.

Not implemented yet (next session).
"""

from dataclasses import dataclass

from ciem_engine.effective_permissions import EffectivePermissionSet
from ciem_engine.findings import Finding


@dataclass
class SimulationResult:
    finding: Finding
    would_break_observed_usage: bool
    """True if any activity event this identity actually generated would
    have been denied under the proposed tightened permission set. If
    True, the finding must not be marked verified_safe -- observed usage
    is ground truth about what the identity needs, and simulation exists
    specifically to catch a heuristic/model recommendation that looks
    good on paper but would break something real."""
    checked_against_effective_set: bool
    """Sanity flag -- True only if this simulation ran against a full
    EffectivePermissionSet, not a single policy. A simulation module that
    can produce False here has a bug, not a finding."""


def simulate_tightened_policy(
    finding: Finding,
    effective_permissions: EffectivePermissionSet,
    activity_df,
) -> SimulationResult:
    raise NotImplementedError(
        "Safe-simulation is next-session work. See this module's "
        "docstring for why it must simulate against the full effective "
        "permission set, not the single policy being tightened."
    )
