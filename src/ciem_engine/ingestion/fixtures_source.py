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

import json
from dataclasses import dataclass
from pathlib import Path

import identity_fixtures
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
    """Loads the full identity-fixtures dataset. This is the only place
    in the codebase that should import from identity_fixtures directly --
    everything downstream (effective_permissions, scoring, etc.) consumes
    an IngestedDataset, not the fixtures package, so swapping in a real
    live-AWS source later doesn't require touching those modules."""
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


def load_identity_bridge() -> dict:
    """Loads identity-fixtures' real, committed declared identity-alias
    bridge (`bridge/identity_bridge.json`) -- the mechanism
    `correlation/mig_correlation.py` uses to translate a real MIG
    identity string (e.g. `"orphan-drift-user"`) into a real
    identity-fixtures identity_id (e.g. `"EMP0004"`) before joining a
    real ciem-engine finding against a real MIG finding, since the two
    populations share zero identity keys directly.

    ## A real, flagged packaging gap -- this only works today because of *how* this host installs identity-fixtures

    Confirmed live before writing this (`pip show identity_fixtures` /
    `direct_url.json`): this environment installs identity-fixtures as
    an *editable* local-checkout install
    (`{"dir_info": {"editable": true}, "url": "file:///home/DENYLIST_ENTRY_19/
    identity-fixtures"}`), so `identity_fixtures.__file__` resolves
    into the real, live source checkout. `bridge/identity_bridge.json`
    lives at that checkout's repo root, a *sibling* of `src/`, not
    inside the installed package (`identity_fixtures.data`, shipped via
    `importlib.resources` the way `roster.csv` etc. are). That means
    this loader's path arithmetic below only resolves correctly for a
    local editable/source-checkout install -- **not** identity-fixtures'
    own documented real distribution mechanism (`pip install
    git+https://github.com/ReneeBuildsTech/identity-fixtures.git`),
    which only vendors the `src/identity_fixtures` tree and would never
    contain a repo-root `bridge/` directory at all. This is a real
    packaging gap in identity-fixtures (the bridge should move inside
    `src/identity_fixtures/data/` and get a real `load_identity_bridge()`
    of its own, loaded via `importlib.resources` like everything else)
    -- flagged here, not fixed: this session is ciem-engine-side
    consumption only, and identity-fixtures' own bridge/roster files are
    explicitly out of scope to touch. Raises a clear, specific
    `FileNotFoundError` rather than a bare path-lookup crash if this
    ever runs against a real non-editable install where the assumption
    doesn't hold, so the failure explains itself.
    """
    package_dir = Path(identity_fixtures.__file__).resolve().parent
    repo_root = package_dir.parent.parent
    bridge_path = repo_root / "bridge" / "identity_bridge.json"
    if not bridge_path.exists():
        raise FileNotFoundError(
            f"identity-fixtures' bridge/identity_bridge.json not found at {bridge_path!r} -- "
            "this loader only works against identity-fixtures' local editable/source-checkout "
            "install, not a real git-URL wheel install (see load_identity_bridge()'s own "
            "docstring for the real, flagged packaging gap this depends on)"
        )
    with open(bridge_path) as f:
        return json.load(f)
