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
"""

from dataclasses import dataclass

import pandas as pd
from identity_fixtures import load_roster, load_identity_map, load_activity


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
