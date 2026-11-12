# ciem-engine

Least-privilege recommendation engine for cloud IAM. Computes **effective**
permissions per identity (union of every attached policy + every group
membership -- not single-policy evaluation), compares against real
activity, and produces confidence-scored, safely-simulated recommendations
for tightening access. Platform sibling to
[`multicloud-identity-governance`](https://github.com/ReneeBuildsTech/multicloud-identity-governance),
not a module inside it.

## Status: v0.1, working pipeline on fixture data

Runs end to end against the synthetic data in `identity-fixtures`. It reads
fixture data only and does not call a live AWS or GCP account. What's real:

- **Ingestion** (AWS and GCP): pulls identities, the identity-map
  reconciliation table, and ~75k CloudTrail-style activity events from
  `identity-fixtures`
  (a private repository -- see [Private dependency](#private-dependency))
  as a real `pip` dependency (git URL, not vendored). Run
  `scripts/ingest_demo.py` to see real numbers, not stubs.
- **Effective-permissions computation**: the union of every attached policy
  and group membership. The GCP version is hierarchy-aware (project, folder
  and organization bindings).
- **Shadowed-grant and shadowed-binding detection**, plus the other finding
  types listed under [Finding types](#finding-types).
- **Safe-simulation** of removing a candidate permission, scoped to what the
  fixture data can actually verify.
- **Heuristic confidence scoring** (AWS and GCP).
- **MIG-findings correlation**: the join logic is real and tested through
  identity-fixtures' real identity bridge. The MIG findings in those tests
  are synthetic, because MIG has not produced a real finding for its lab
  identities (see `tests/test_mig_correlation.py`).
- **Pipeline and CLI**: `run_pipeline()` chains the steps above, and
  `ciem-engine run --cloud aws|gcp` is a thin wrapper around it.
- **Observability**: Prometheus metrics
  (`ciem_engine/observability/metrics.py`), mirroring MIG's own
  `metrics.py` pattern.

What's structure-only: the Canvas-model half of hybrid scoring.
`scoring/model.py::score_with_model` still raises `NotImplementedError`, on
purpose. A model was investigated for both AWS and GCP and deliberately not
trained, because the real labeled populations are too small or too
redundant with the heuristic's own feature to train against. Scoring
therefore runs heuristic-only. See `BUILD_LOG.md` for the findings and
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the design.

## Install

```bash
python -m venv venv && source venv/bin/activate
pip install -e ".[dev]"
```

This pulls `identity-fixtures` from its git URL as a real dependency --
nothing here is stubbed with placeholder data.

### Private dependency

`identity-fixtures` is a private repository. `pip install -e ".[dev]"` fetches it
over its git URL, so the install only works with read access to that
repository, and fails without it. The ingestion demo and the test suite
import it too. The figures quoted in this README (~75k activity events, 18
planted `shadow_permission` cases) come from it and can't be reproduced
without that access. `pyproject.toml` pins it to a specific commit so the
tests are reproducible; bump the pin on purpose when identity-fixtures changes.

It is private for now while its data goes through a pre-release review, and is planned to be released separately.

## Run the proof

```bash
python scripts/ingest_demo.py
```

Prints real counts pulled through `ciem_engine.ingestion`: total
identities, AWS-eligible identities, activity event count and date range,
plus (dev-only, loaded separately from the production ingestion path) the
`identity-fixtures` ground-truth breakdown for visibility while this repo
is being built.

## Test

```bash
pytest tests/ -q
```

Needs the [private dependency](#private-dependency) above.

Last full run (2026-11-12): `73 passed`.

## Finding types

`FindingType` has four values:

- `unused_permission_candidate` -- a permission that activity data suggests
  is rarely or never used; the normal least-privilege tightening case.
- `shadowed_grant` -- a permission that's already fully covered by a broader
  grant elsewhere on the same identity (modeled on identity-fixtures' 18
  planted `shadow_permission` cases, which are themselves modeled on a real
  `infra-administrators`/`AdministratorAccess` finding in MIG). Flagged as
  its own category rather than scored like a normal unused-permission
  candidate -- see `docs/ARCHITECTURE.md`.
- `shadowed_binding` -- GCP's name for the same relationship: a narrow
  project or folder binding fully covered by a broader folder or org binding
  on the same identity.
- `unused_service_account_key` -- GCP service-account key hygiene: a
  permission granted to a service account that real GCP activity shows zero
  or rare use of. Applied to service accounts only, not to a human's narrow
  permissions.
