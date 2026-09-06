# ciem-engine

Least-privilege recommendation engine for cloud IAM. Computes **effective**
permissions per identity (union of every attached policy + every group
membership -- not single-policy evaluation), compares against real
activity, and produces confidence-scored, safely-simulated recommendations
for tightening access. Platform sibling to
[`multicloud-identity-governance`](https://github.com/ReneeBuildsTech/multicloud-identity-governance),
not a module inside it.

## Status: v0.1 skeleton

A solid, provably-connected skeleton, not a working engine yet. What's
real:

- **Ingestion**: pulls identities, the identity-map reconciliation table,
  and ~75k CloudTrail-style activity events from
  [`identity-fixtures`](https://github.com/ReneeBuildsTech/identity-fixtures)
  as a real `pip` dependency (git URL, not vendored). Run
  `scripts/ingest_demo.py` to see real numbers, not stubs.
- **Observability**: Prometheus metrics registered and ready
  (`ciem_engine/observability/metrics.py`), mirroring MIG's own
  `metrics.py` pattern.

What's structure-only (real interfaces, `NotImplementedError` bodies --
next session's work): effective-permissions computation, safe-simulation,
hybrid heuristic+Canvas-model scoring, and MIG-findings correlation. See
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for what each piece will
do and why it's structured this way now rather than bolted on later.

## Install

```bash
python -m venv venv && source venv/bin/activate
pip install -e ".[dev]"
```

This pulls `identity-fixtures` from its git URL as a real dependency --
nothing here is stubbed with placeholder data.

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

## The one new finding type this version scaffolds

`FindingType.SHADOWED_GRANT` -- a permission that's already fully covered
by a broader grant elsewhere on the same identity (modeled on
identity-fixtures' 18 planted `shadow_permission` cases, which are
themselves modeled on a real `infra-administrators`/`AdministratorAccess`
finding in MIG). Flagged as its own category rather than scored like a
normal unused-permission candidate -- see `docs/ARCHITECTURE.md`.
