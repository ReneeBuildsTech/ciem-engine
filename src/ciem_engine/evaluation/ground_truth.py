"""
ground_truth.py -- the label boundary: the only label reader in the
ciem_engine package.

The harness calls this module after detection has finished for both clouds.
Nothing in the detection path imports it. Only the id and case_type columns
leave it: the free-text notes column can carry usernames and is dropped
here.

It is also the evaluation package's only import of identity-fixtures, so it
hashes the data files too, which identifies the bytes a report was
computed from.
"""

import hashlib
from dataclasses import dataclass
from importlib import resources

import pandas as pd
from identity_fixtures import load_gcp_ground_truth, load_ground_truth

from .score import EvalIntegrityError

__all__ = ["Labels", "dataset_digests", "load_labels"]

_DIGEST_FILES = {
    "identity_fixtures.data": (
        "activity.parquet",
        "gcp_activity.parquet",
        "gcp_ground_truth.csv",
        "gcp_iam_bindings.csv",
        "gcp_service_accounts.csv",
        "ground_truth.csv",
        "identity_map.csv",
        "roster.csv",
    ),
    # Not data files, but detection reads the GCP role catalog and
    # hierarchy from them.
    "identity_fixtures.generation": ("gcp_hierarchy.py", "gcp_roles.py"),
}


@dataclass(frozen=True)
class Labels:
    aws: dict[str, str]
    """employee_id -> case_type."""
    gcp: dict[str, str]
    """principal_ref -> case_type."""


def _label_map(frame: pd.DataFrame, id_column: str) -> dict[str, str]:
    missing = {id_column, "case_type"} - set(frame.columns)
    if missing:
        raise EvalIntegrityError(f"labels missing columns: {', '.join(sorted(missing))}")
    pairs = frame[[id_column, "case_type"]]
    if pairs.isna().any().any():
        raise EvalIntegrityError(f"labels missing: empty {id_column} or case_type")
    if pairs[id_column].duplicated().any():
        raise EvalIntegrityError(f"labels are ambiguous: repeated {id_column}")
    return dict(zip(pairs[id_column].astype(str), pairs["case_type"].astype(str)))


def load_labels() -> Labels:
    return Labels(
        aws=_label_map(load_ground_truth(), "employee_id"),
        gcp=_label_map(load_gcp_ground_truth(), "principal_ref"),
    )


def dataset_digests() -> dict[str, str]:
    """SHA-256 of each identity-fixtures file the evaluation depends on."""
    return {
        name: hashlib.sha256(resources.files(package).joinpath(name).read_bytes()).hexdigest()
        for package, names in _DIGEST_FILES.items()
        for name in names
    }
