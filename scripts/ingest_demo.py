#!/usr/bin/env python3
"""
ingest_demo.py -- proves ciem-engine's dependency on identity-fixtures is
real, not stubbed: pulls actual data through ciem_engine.ingestion and
prints real numbers. Same discipline as identity-fixtures' own git-URL
install proof -- run this, see real counts, not an assumption from a
clean exit code.

Also loads identity_fixtures.load_ground_truth() directly here (NOT
through ciem_engine.ingestion, which deliberately doesn't expose it) to
show the shadow_permission count for dev visibility while this repo is
being built. Production scoring code must never do this -- see
ciem_engine/ingestion/fixtures_source.py's module docstring.
"""

from identity_fixtures import load_ground_truth

from ciem_engine.ingestion import ingest_from_fixtures


def main() -> None:
    print("Ingesting from identity-fixtures...")
    dataset = ingest_from_fixtures()
    summary = dataset.summary()

    print()
    print("=== Real numbers, pulled through ciem_engine.ingestion ===")
    for key, value in summary.items():
        print(f"  {key}: {value}")

    print()
    print("=== Dev-only visibility check (ground_truth, not part of the ingestion pipeline) ===")
    ground_truth = load_ground_truth()
    print(ground_truth["case_type"].value_counts().to_string())

    shadow_count = (ground_truth["case_type"] == "shadow_permission").sum()
    print()
    print(
        f"{shadow_count} shadow_permission identities are in the dataset -- "
        f"these are the acceptance target for effective_permissions.compute "
        f"and the shadowed_grant finding type once they're built."
    )


if __name__ == "__main__":
    main()
