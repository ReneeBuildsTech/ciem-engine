"""
hierarchy.py -- generic ancestor-walking over a resource hierarchy,
represented as a parent-pointer map: hierarchy_id -> immediate parent
hierarchy_id, with None at the root (e.g. the GCP org). Deliberately not
GCP-specific in shape (a plain dict[str, str | None]) even though GCP is
the only cloud that needs it today -- AWS has no equivalent concept, so
this lives as its own module rather than inside models.py or a GCP
ingestion module, matching the same cloud-agnostic-shapes/cloud-specific-
resolution split the rest of this engine already uses (see
effective_permissions/compute.py's docstring).

Real GCP IAM inheritance is "ancestor-or-self": a binding at hierarchy
node H covers H itself and everything beneath it. Walking that
relationship from the narrower node upward (is `candidate_id` on the
narrower node's ancestor chain, including itself?) is sufficient for
both directions this engine needs it: "does this broad grant's node
contain that narrow grant's node" and "does this grant's node contain
that specific project" are the same question asked from opposite ends.
"""

HierarchyParentMap = dict[str, str | None]

__all__ = ["HierarchyParentMap", "ancestors_including_self", "is_ancestor_or_self"]


def ancestors_including_self(hierarchy_id: str, parents: HierarchyParentMap) -> list[str]:
    """The chain from hierarchy_id up to the root, inclusive of
    hierarchy_id itself. Raises KeyError if hierarchy_id isn't in the
    map -- an unknown node is a data problem, not something to silently
    treat as having no ancestors."""
    chain = [hierarchy_id]
    current = hierarchy_id
    while (parent := parents[current]) is not None:
        chain.append(parent)
        current = parent
    return chain


def is_ancestor_or_self(candidate_id: str, of_id: str, parents: HierarchyParentMap) -> bool:
    """True if candidate_id is of_id itself or lies on of_id's ancestor
    chain -- i.e. a binding at candidate_id would (via real GCP
    downward-inheriting IAM) unconditionally cover of_id."""
    return candidate_id in ancestors_including_self(of_id, parents)
