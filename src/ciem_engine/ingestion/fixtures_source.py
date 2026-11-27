"""
fixtures_source.py -- the real ingestion boundary for v0.1: pulls
identities, the identity-map reconciliation table, and activity events
from the identity-fixtures package.

Deliberately does NOT expose ground_truth here. That file is
identity-fixtures' answer key (see its loaders.load_ground_truth
docstring) -- if it were importable through the same surface every other
module in this engine uses, it would be too easy for a future scoring
module to "cheat" by reading labels instead of computing them. Ground
truth is loaded separately, only where it's legitimate to use it (demo
scripts verifying the pipeline is wired correctly, and eventually test
harnesses scoring recommendation accuracy) -- see scripts/ingest_demo.py.

When this engine grows a live-AWS ingestion path (real boto3 IAM/Access
Analyzer calls against an actual account), it will live alongside this
module as a sibling source, not a replacement -- identity-fixtures stays
the source used for development, testing, and Canvas model training
regardless of what production ingestion looks like later.

GCP addendum (this session): identity_fixtures.generation.gcp_hierarchy
and .gcp_roles are imported here too, even though they're internal
modules not re-exported through identity_fixtures/__init__.py's public
loader surface. Two things ciem-engine's GCP effective-permissions
computation genuinely needs -- which folder each project rolls up under,
and each GCP role's real permission list -- exist nowhere else in the
package (gcp_iam_bindings.csv records a binding's own hierarchy_id, never
its parent). This is real, generator-authored structural data, not
invented content, and it's small and static (5 projects, 3 folders, 1
org) -- but it is a coupling to identity_fixtures' internals rather than
its curated API, flagged here rather than silently relied on. If
identity-fixtures ever restructures its GCP org tree or role catalog,
this import breaks loudly (ImportError/AttributeError) rather than
silently returning stale topology.
"""

from dataclasses import dataclass

import pandas as pd
from identity_fixtures import (
    load_roster,
    load_identity_map,
    load_activity,
    load_gcp_iam_bindings,
    load_gcp_service_accounts,
    load_gcp_activity,
)
from identity_fixtures.generation.gcp_hierarchy import ORG_ID, FOLDERS_BY_ID, PROJECTS_BY_ID
from identity_fixtures.generation.gcp_roles import GCP_ROLE_CATALOG, GCP_ADMIN_TELL_METHODS

from ciem_engine.hierarchy import HierarchyParentMap


@dataclass
class IngestedDataset:
    identities: pd.DataFrame
    identity_map: pd.DataFrame
    activity: pd.DataFrame

    def summary(self) -> dict:
        """A quick, real, non-placeholder summary -- used by
        scripts/ingest_demo.py to prove this module is actually pulling
        live data from identity-fixtures, not stubs."""
        aws_eligible = self.identities["aws_iam_user"].notna().sum()
        active_in_activity = self.activity["employee_id"].nunique()
        return {
            "total_identities": len(self.identities),
            "identities_with_aws_access": int(aws_eligible),
            "identities_in_identity_map": len(self.identity_map),
            "total_activity_events": len(self.activity),
            "activity_date_range": (
                self.activity["event_time"].min(),
                self.activity["event_time"].max(),
            ) if len(self.activity) else (None, None),
            "distinct_identities_with_activity": int(active_in_activity),
        }


def ingest_from_fixtures() -> IngestedDataset:
    """Loads the full identity-fixtures dataset. This module is the only
    place the detection path imports from identity_fixtures -- everything
    downstream (effective_permissions, scoring, etc.) consumes an
    IngestedDataset, not the fixtures package, so swapping in a real
    live-AWS source later doesn't require touching those modules. The one
    other importer in the ciem_engine package is the evaluation harness's
    label boundary, evaluation/ground_truth.py, which the detection path
    never imports."""
    return IngestedDataset(
        identities=load_roster(),
        identity_map=load_identity_map(),
        activity=load_activity(),
    )


@dataclass
class GcpIngestedDataset:
    bindings: pd.DataFrame
    service_accounts: pd.DataFrame
    roster: pd.DataFrame
    activity: pd.DataFrame
    role_catalog: dict[str, tuple[str, ...]]
    """role name -> real GCP IAM permission strings, from
    identity_fixtures.generation.gcp_roles.GCP_ROLE_CATALOG."""
    hierarchy_parents: HierarchyParentMap
    """Every known hierarchy_id (org, all folders, all projects) -> its
    immediate parent hierarchy_id, None at the org root. Built here (the
    sole identity_fixtures import boundary) from generation.gcp_hierarchy
    so downstream modules never import identity_fixtures themselves."""
    all_project_ids: frozenset[str]
    """Every known project hierarchy_id -- needed to expand a folder/org-
    level grant down to the concrete projects it covers."""
    admin_tell_methods: frozenset[str]
    """Real Cloud Audit Log method_name strings identity_fixtures.
    generation.gcp_roles.GCP_ADMIN_TELL_METHODS documents as genuinely
    administrative IAM actions -- the GCP analog of the AWS side's
    ADMIN_TELL_EVENT_NAMES, used by simulation/gcp_simulate.py to decide
    whether a wildcard-admin binding's removal would have blocked real
    observed activity."""

    def summary(self) -> dict:
        """Mirrors IngestedDataset.summary() -- a quick, real,
        non-placeholder proof this is pulling live GCP fixture data."""
        return {
            "total_bindings": len(self.bindings),
            "total_service_accounts": len(self.service_accounts),
            "bindings_by_hierarchy_level": self.bindings["hierarchy_level"].value_counts().to_dict(),
            "distinct_principals": self.bindings["principal_ref"].nunique(),
            "total_gcp_activity_events": len(self.activity),
            "known_projects": len(self.all_project_ids),
            "known_roles_in_catalog": len(self.role_catalog),
        }


def ingest_gcp_from_fixtures() -> GcpIngestedDataset:
    """Loads the full GCP identity-fixtures dataset plus the two internal-
    module reference structures (role catalog, hierarchy topology) this
    engine's GCP effective-permissions computation needs -- see this
    module's docstring for why those two aren't part of the public loader
    surface and what that coupling implies."""
    hierarchy_parents: HierarchyParentMap = {ORG_ID: None}
    for folder in FOLDERS_BY_ID.values():
        hierarchy_parents[folder.hierarchy_id] = ORG_ID
    for project in PROJECTS_BY_ID.values():
        hierarchy_parents[project.hierarchy_id] = project.folder_id

    return GcpIngestedDataset(
        bindings=load_gcp_iam_bindings(),
        service_accounts=load_gcp_service_accounts(),
        roster=load_roster(),
        activity=load_gcp_activity(),
        role_catalog=GCP_ROLE_CATALOG,
        hierarchy_parents=hierarchy_parents,
        all_project_ids=frozenset(PROJECTS_BY_ID.keys()),
        admin_tell_methods=GCP_ADMIN_TELL_METHODS,
    )


# load_identity_bridge() used to live here. identity-fixtures shipped
# its own real one (importlib.resources-backed, proven against a fresh
# non-editable install -- see its own BUILD_LOG.md) once the packaging
# gap this module's own prior version had to work around got fixed at
# the source. Two implementations of the same lookup would be exactly
# the "parallel code path" this build's own discipline elsewhere
# (zero-trust-mcp's v2 MCP layer, CIEM's hybrid-scoring no-blending
# rule) rejects -- callers now import identity_fixtures.load_identity_bridge
# directly. This module still stays the sole boundary for everything
# identity-fixtures ships that ciem-engine actually shapes into its own
# dataclasses (IngestedDataset, GcpIngestedDataset); the bridge is a
# plain, already-real dict identity-fixtures itself now owns end to
# end, so there's nothing left for this module to add.
