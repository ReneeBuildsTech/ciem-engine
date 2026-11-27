# ciem-engine

> **Portfolio context:** Part of the [ReneeBuilds Identity & Compliance Platform](https://reneebuilds.com).
> Platform sibling to [multicloud-identity-governance](https://github.com/ReneeBuildsTech/multicloud-identity-governance), not a module inside it: MIG reconciles identities across planes, ciem-engine recommends how to tighten what those identities can do, and the two are designed to correlate (the tests use synthetic MIG findings today).
> [zero-trust-mcp](https://github.com/ReneeBuildsTech/zero-trust-mcp)'s audit output is designed to pair with this repo's and MIG's findings (exporter-only).

---

## Portfolio Summary

Over-permissioned cloud access rarely comes from one bad policy. It comes from the *sum* of many: a few attached policies, a few group memberships, a broad grant sitting on top of a narrow one, a service-account key nobody uses. ciem-engine is a least-privilege recommendation engine for cloud IAM, a small cloud security tool aimed at that sum. It computes **effective** permissions per identity (the union of every attached policy and every group membership, not single-policy evaluation), compares them against activity, and produces confidence-scored, safely-simulated recommendations for tightening access.

**Status: v0.1, a working pipeline on fixture data.** It runs end to end against the synthetic data in `identity-fixtures` and reads fixture data only. It does not call a live AWS or GCP account.

**Scope:** AWS and GCP (`Cloud` has two members). Azure/Entra ID is not modeled.

**Key capabilities:**
- **Ingestion (AWS and GCP)**: pulls identities, the identity-map reconciliation table and about 75k CloudTrail-style activity events from `identity-fixtures` as a real `pip` dependency (a git URL, not vendored). `scripts/ingest_demo.py` prints real numbers, not stubs.
- **Effective-permissions computation**: the union of every attached policy and group membership. The GCP version is hierarchy-aware (project, folder and organization bindings).
- **Four finding types defined, three surfaced by a run**: `shadowed_grant`, `shadowed_binding` and `unused_service_account_key` come out of `run_pipeline()`. `unused_permission_candidate` is defined and can be simulated and scored one candidate at a time, but the pipeline does not enumerate it (see Known Limitations; definitions under [Threat Model](#threat-model)).
- **Safe-simulation**: removing a candidate permission is simulated, scoped to what the fixture data can actually verify (policy simulation for AWS and GCP).
- **Hybrid confidence scoring**: an always-present, explainable heuristic (AWS and GCP). The model half is structure-only by design (see Known Limitations).
- **MIG correlation**: the join logic is real and tested through `identity-fixtures`' real identity bridge. The MIG findings in those tests are synthetic.
- **Pipeline and CLI**: `run_pipeline()` is the orchestrator; `ciem-engine run --cloud aws|gcp`, with `--all` or `--identities`, is a thin wrapper around it.
- **Observability**: four Prometheus metrics with a best-effort Pushgateway push, following the pattern of MIG's own `metrics.py`. A run records three of the four (see Known Limitations).
- **Per-decision audit log**: every finding a run returns is also written to a local JSON Lines file, between run start and end records. A run that cannot write it returns nothing (see [Audit log](#audit-log)).

---

## Threat Model

There's no standalone threat model document for ciem-engine. This section is drawn from the finding types, `docs/ARCHITECTURE.md` and `BUILD_LOG.md`.

**Adversary:** not a single attacker, but *standing excess access*: an identity that can do far more than it ever does, so a compromised or misused identity reaches far more than it should.

**What the finding types address:**
- A permission the activity data suggests is rarely or never used, the normal least-privilege tightening case: `unused_permission_candidate`. Simulation and scoring handle it per candidate; the pipeline does not surface it on its own yet.
- A permission already fully covered by a broader grant elsewhere on the same identity: `shadowed_grant`. It is flagged as its own category, because the fix is different (see `docs/ARCHITECTURE.md`). Its confidence is confidence in removing the broad grant it names, not in whether the narrow permission is used. The type is modeled on a real `platform-admins` / `AdministratorAccess` finding in MIG.
- GCP's name for the same relationship, a narrow project or folder binding fully covered by a broader folder or organization binding on the same identity: `shadowed_binding`
- GCP service-account key hygiene, a permission granted to a service account that real GCP activity shows zero or rare use of: `unused_service_account_key`. It applies to service accounts only, not to a human's narrow permissions. The name does not mean a given result is unused: a run emits this type for every permission the account's role grants, and the ones in use come back with `verified_safe` false.

**Detection boundary:** AWS and GCP, on fixture data. Simulation is limited to what that data can verify, and scoring is heuristic-only. Does not cover: live accounts, Azure/Entra ID, a trained scoring model, or an MCP interface (deferred to v2, see `docs/ARCHITECTURE.md`).

---

## Operational Architecture

```
┌──────────────────────────────────────────────────────────────────────┐
│  identity-fixtures (private dependency, pinned by commit)            │
│  identities · identity map · ~75k CloudTrail-style events · GCP IAM  │
└───────────────────────────────┬──────────────────────────────────────┘
                                ▼
┌──────────────────────────────────────────────────────────────────────┐
│  ciem-engine   (stages as laid out in docs/ARCHITECTURE.md)          │
│                                                                      │
│  1 ingestion ──► effective permissions                               │
│       AWS: union of policies + groups                                │
│       GCP: hierarchy-aware (project / folder / organization)         │
│                       │                                              │
│                       ▼                                              │
│  findings: shadowed grants / bindings · unused service-account keys  │
│            (unused-permission candidates: per candidate, not scanned)│
│                       │                                              │
│  2 safe-simulation ◄──┘                                              │
│                       │                                              │
│  3 confidence scoring: heuristic (always on)                         │
│                        model half (structure only, not trained)      │
│                       │                                              │
│                       ▼                                              │
│            Finding: recommendation + confidence                      │
│                                                                      │
│  4 MIG correlation: separate module, not called by run_pipeline()    │
│  5 metrics: Prometheus, best-effort push (a run records three)       │
│  audit log: one JSON line per returned finding                       │
│                                                                      │
│  run_pipeline()  ◄── ciem-engine run --cloud aws|gcp --all [--json]  │
└──────────────────────────────────────────────────────────────────────┘
```

The five numbered stages are the "5 non-negotiables" in `docs/ARCHITECTURE.md`: effective permissions as a prerequisite, safe-simulation, hybrid (not blended) confidence scoring, compounding with MIG's findings, and observability parity from the start. `run_pipeline()` covers ingestion, effective permissions, detection, simulation and scoring, records the metrics and writes the audit log. MIG correlation is a separate module that the pipeline and the CLI do not call.

---

## Component Breakdown

- **Models** (`src/ciem_engine/models.py`) — the cloud-agnostic data model the rest of the engine uses: `Cloud` (`AWS`, `GCP`), `Effect` (`ALLOW`, `DENY`), `PolicyStatement`, `Grant`, `Identity`, `EffectivePermission`, `EffectivePermissionSet` and `ShadowedGrantFinding`.
- **Hierarchy** (`hierarchy.py`) — generic ancestor-walking over a resource hierarchy, used by the GCP computation.
- **Ingestion** (`ingestion/`) — `fixtures_source.py` is the real ingestion boundary for v0.1 (`ingest_from_fixtures`, `ingest_gcp_from_fixtures`); `aws_grants.py` and `gcp_grants.py` adapt `identity-fixtures`' roster and real GCP IAM bindings into `Identity` objects.
- **Effective permissions** (`effective_permissions/`) — `compute.py` resolves grants and computes the union for AWS; `gcp_compute.py` does the same with GCP's hierarchy (`covered_projects`).
- **Findings** (`findings/`) — `types.py` defines `FindingType` and `Finding`; `shadowed.py` and `gcp_shadowed.py` detect shadowed grants and bindings.
- **Safe-simulation** (`simulation/`) — `simulate_tightened_policy` (AWS) and `simulate_gcp_tightened_binding` (GCP) test the effect of tightening a policy or binding.
- **Scoring** (`scoring/`) — `heuristic.py` and `gcp_heuristic.py` are the explainable half. `model.py` is the Canvas-model half: `score_with_model` raises `NotImplementedError` on purpose.
- **MIG correlation** (`correlation/mig_correlation.py`) — `correlate_with_mig_findings`, `resolve_nhi_identity` and converters to the shared-lake record shape. The identity bridge it is tested through comes from `identity-fixtures`.
- **Pipeline and CLI** (`pipeline.py`, `cli.py`) — `run_pipeline(cloud, identity_ids)` runs ingestion, effective permissions, detection, simulation and heuristic scoring for the identities it is given and returns `Finding` objects. For AWS, and for GCP humans, each shadowed finding is simulated and scored by removing the broad grant (AWS) or broad binding (GCP) it names, using a `"*"` removal candidate. For GCP service accounts, every permission the account's own role grants is checked and labeled `unused_service_account_key`. It records each recommendation and each real simulation as a metric and calls `push_metrics` once per run, under a job name per cloud (`ciem_engine_aws`, `ciem_engine_gcp`); the push is a no-op when `CIEM_PUSHGATEWAY_URL` is unset. It also writes the audit log, and raises `AuditWriteError`, returning nothing, if it cannot. `ciem-engine run` wraps it and nothing else: `--cloud aws|gcp` is required, then either `--identities` (comma-separated `employee_id` values for humans, `sa_id` values for GCP service accounts) or `--all`, with an optional `--json`.
- **Observability** (`observability/metrics.py`) — `RECOMMENDATIONS_GENERATED` (counter), `RECOMMENDATION_CONFIDENCE` (histogram), `SIMULATION_OUTCOMES` (counter) and `SCORING_DISAGREEMENTS` (counter), recorded through `record_recommendation`, `record_simulation` and `record_scoring_disagreement`, plus `push_metrics` for the best-effort Pushgateway push. The pipeline calls the first two; nothing calls `record_scoring_disagreement` yet, because the model half of scoring is not trained. `observability/audit.py` is the per-decision audit log.
- **Demo** (`scripts/ingest_demo.py`) — proves the dependency on `identity-fixtures` by printing real counts pulled through `ciem_engine.ingestion`.
- **Canvas auto-shutdown** (`infra/canvas-auto-shutdown/`) — a cost guardrail for the SageMaker Canvas work: a CloudWatch alarm on time since last activity, an EventBridge rule and a Lambda that deletes the Canvas app after 30 idle minutes. `deploy.sh` takes a SageMaker domain and a user profile, and its own README records the 2026-09-06 deployment. The engine does not need it to run.

---

## Technology Stack

| Layer | Technology | Justification |
|---|---|---|
| Language | Python 3.11+ | `requires-python = ">=3.11"` |
| Data handling | pandas, pyarrow | the activity events are tabular data |
| Fixture data | `identity-fixtures` (private), pinned by commit in `pyproject.toml` | one shared synthetic dataset for ciem-engine and its siblings; the pin keeps the tests reproducible |
| Observability | `prometheus_client`, Pushgateway | metrics pushed best-effort, so a metrics outage cannot fail a run |
| CLI | `argparse` | `ciem-engine run`, a thin wrapper over `run_pipeline()` |
| Scoring | explainable heuristic; Amazon SageMaker Canvas model half (structure only) | a model was investigated and deliberately not trained (see Known Limitations) |
| Tests | pytest, pytest-cov | 106 tests in 12 files |
| Packaging | setuptools | `pip install -e ".[dev]"` |

---

## Security & Governance Controls

There's no formal compliance-framework mapping for ciem-engine. These are the controls the code implements, with the file each one lives in.

| Control | Implementation | File |
|---|---|---|
| Effective permissions before any recommendation | Every recommendation starts from the union of all attached policies and group memberships, never a single policy | `effective_permissions/compute.py`, `gcp_compute.py` |
| Safe-simulation of tightening | Removing a candidate permission is simulated, scoped to what the data can verify | `simulation/simulate.py`, `gcp_simulate.py` |
| Hybrid, not blended, scoring | The explainable heuristic is always present and the model half is kept separate. A disagreement between the two is meant to be surfaced for human review, not resolved automatically; a metric exists for it, and nothing emits it until the model half is trained | `scoring/heuristic.py`, `model.py`, `observability/metrics.py` |
| Shadowed access kept as its own category | A shadowed grant or binding is its own finding type; its confidence is for removing the broad grant, not for whether the narrow permission is used | `findings/shadowed.py`, `gcp_shadowed.py` |
| No live-account access | Ingestion reads packaged fixture data; the pipeline makes no AWS or GCP calls | `ingestion/fixtures_source.py` |
| Pinned dependency | The private `identity-fixtures` dependency is pinned to one commit | `pyproject.toml` |
| Observability parity | Four Prometheus metrics defined from the start; a run records three of them | `observability/metrics.py` |
| Per-decision audit trail | One record per returned finding, file created 0600, no names or activity events; a run that cannot be recorded returns nothing | `observability/audit.py` |

---

## Known Limitations

I'd rather list what isn't proven than let a passing test count imply it is.

- **Fixture data only.** Every result comes from the synthetic data in `identity-fixtures`. No live AWS or GCP account has been analyzed.
- **The Canvas-model half of scoring is structure-only.** `scoring/model.py::score_with_model` raises `NotImplementedError`, on purpose. A model was investigated for both AWS and GCP and deliberately not trained, because the real labeled populations are too small or too redundant with the heuristic's own feature. Scoring runs heuristic-only. `BUILD_LOG.md` has the findings.
- **One of the four metrics is not emitted yet.** `ciem_scoring_disagreements_total` is defined and has a recorder, but with no trained model score there is nothing for the heuristic to disagree with, so the pipeline never calls it.
- **MIG correlation is not part of `run_pipeline()` or the CLI.** It is a tested module you call yourself.
- **MIG correlation is tested with synthetic MIG findings.** The join logic is real and runs through `identity-fixtures`' real identity bridge, but MIG has not produced a real finding for its lab identities, so the findings in `tests/test_mig_correlation.py` are synthetic.
- **Simulation is scoped to what the fixture data can verify.** It does not claim to prove a change is safe in a live account. Where a candidate can't be verified, `verified_safe` and `confidence` stay unset rather than guessed.
- **A run checks bounded candidates, not everything.** It does not scan every narrow grant for `unused_permission_candidate`: which candidates are worth surfacing for an arbitrary identity isn't built yet. The per-candidate simulation and scoring functions exist and are tested; the pipeline simulates the broad grant behind each shadowed finding, and the permissions of each GCP service account's own role.
- **The data is private for now.** `identity-fixtures` is a private repository, so install, the ingestion demo and the test suite need read access to it, and the figures quoted here (about 75k activity events, 18 planted `shadow_permission` cases) can't be reproduced without it. It is planned to be released separately; until then, outsiders cannot install a fresh clone. See [Private dependency](#private-dependency).
- **The audit log is a plain local file.** It is opened append-only but is not tamper-evident. Rotation and retention are external, and the documented logrotate snippet is untested under the system logrotate service and SELinux.
- **Test results are dated.** The last full run (2026-11-26) was `106 passed`.
- **This repo ships metrics, not dashboards.** No dashboard or alerting rules are tracked here.
- **No MCP interface yet.** It is deferred to v2 (`docs/ARCHITECTURE.md`).
- **AWS and GCP only.** Azure/Entra ID is not modeled.

---

## Prerequisites

- Python 3.11 or newer, with pip and git
- Read access to the private `identity-fixtures` repository (see [Private dependency](#private-dependency))
- No AWS or GCP account is needed to run the engine; it reads fixture data only
- Optional: a Prometheus Pushgateway, only if you want the metric push (it is best-effort)
- Optional: an AWS account, only for `infra/canvas-auto-shutdown/`, which the engine does not need

---

## Deployment

```bash
# 1. Clone
git clone https://github.com/ReneeBuildsTech/ciem-engine.git
cd ciem-engine

# 2. Virtual environment and install (pulls identity-fixtures from its git URL)
python -m venv venv && source venv/bin/activate
pip install -e ".[dev]"

# 3. Run the proof: real counts pulled through ciem_engine.ingestion
python scripts/ingest_demo.py

# 4. Run the pipeline
ciem-engine run --help
ciem-engine run --cloud aws --all            # every identity in the AWS dataset
ciem-engine run --cloud gcp --all --json     # JSON instead of text
ciem-engine run --cloud gcp --identities IDS # IDS: comma-separated employee_id / sa_id values
```

### Audit log

Every run appends to a JSON Lines audit log:

- `CIEM_AUDIT_LOG_PATH`, if set and non-empty
- otherwise `$XDG_STATE_HOME/ciem-engine/audit.jsonl`
- otherwise `~/.local/state/ciem-engine/audit.jsonl`

The file is created with mode 0600. A run fails if it cannot write the log, including when the path is a symlink or the file is accessible to group or others. A record with `simulation_outcome` of `would_break` means "evaluated, not recommended for removal". The schema, the identity field per cloud and a logrotate snippet are in `docs/ARCHITECTURE.md`, "Per-decision audit log".

**A missing record means "not evaluated", not "checked and clean".** Narrow grants the pipeline cannot verify (every AWS narrow grant, and every GCP human's) are never candidates and never get a record of their own. Shadowed findings are evaluated only through the broad grant: the record names the narrow grant but says nothing about whether it is used. For AWS identities and GCP humans, a broad grant with no narrow grant beneath it is not evaluated either.

### Private dependency

`identity-fixtures` is a private repository. `pip install -e ".[dev]"` fetches it over its git URL, so the install only works with read access to that repository, and fails without it. The ingestion demo and the test suite import it too. The figures quoted in this README (~75k activity events, 18 planted `shadow_permission` cases) come from it and can't be reproduced without that access. `pyproject.toml` pins it to a specific commit so the tests are reproducible; bump the pin on purpose when identity-fixtures changes.

It is private for now while its data goes through a pre-release review, and is planned to be released separately.

---

## Verification

```bash
# Full test suite: 106 tests (needs the private dependency above)
source venv/bin/activate && pytest tests/ -q

# Count the tests without running them
pytest --collect-only -q | tail -n 1

# Ingestion proof
python scripts/ingest_demo.py
```

Last full run (2026-11-26): `106 passed`.

---

## Repository Structure

```
ciem-engine/
├── src/ciem_engine/
│   ├── models.py                    # Cloud-agnostic data model
│   ├── hierarchy.py                 # Generic ancestor-walking over a resource hierarchy
│   ├── pipeline.py                  # run_pipeline(): the orchestrator
│   ├── cli.py                       # `ciem-engine run`, a thin wrapper over run_pipeline()
│   ├── config.py                    # Minimal shared config
│   ├── ingestion/                   # fixtures_source, aws_grants, gcp_grants
│   ├── effective_permissions/       # compute (AWS), gcp_compute (hierarchy-aware)
│   ├── findings/                    # types, shadowed, gcp_shadowed
│   ├── simulation/                  # simulate (AWS), gcp_simulate
│   ├── scoring/                     # heuristic, gcp_heuristic, model (structure only)
│   ├── correlation/                 # mig_correlation
│   └── observability/               # metrics (Prometheus, best-effort push), audit (JSON Lines)
├── scripts/
│   └── ingest_demo.py               # Real counts through ciem_engine.ingestion
├── tests/                           # 106 tests in 12 files: ingestion, effective permissions
│                                    # (AWS, GCP), simulation (AWS, GCP), scoring (AWS, GCP),
│                                    # MIG correlation, real-bridge correlation, pipeline, CLI,
│                                    # audit log
├── infra/
│   └── canvas-auto-shutdown/        # SageMaker Canvas idle auto-shutdown (deploy.sh, its own README)
├── docs/
│   └── ARCHITECTURE.md              # Design: the 5 non-negotiables, CLI, audit log, what v0.1 proves
├── BUILD_LOG.md                     # Chronological build history
├── CLAUDE.md                        # Project instructions and conventions
├── pyproject.toml                   # Packaging, dependencies, the identity-fixtures pin
├── .env.example                     # Config template
├── LICENSE.md                       # MIT
└── README.md
```

---

## Related Projects

| Project | Repo | Relationship |
|---|---|---|
| multicloud-identity-governance | [ReneeBuildsTech/multicloud-identity-governance](https://github.com/ReneeBuildsTech/multicloud-identity-governance) | Platform sibling: reconciles identities across Okta, AWS and GCP. ciem-engine's correlation logic joins against its findings (tests use synthetic findings today), and `observability/metrics.py` follows MIG's `metrics.py` pattern. |
| zero-trust-mcp | [ReneeBuildsTech/zero-trust-mcp](https://github.com/ReneeBuildsTech/zero-trust-mcp) | Platform sibling: zero-trust access-control proxy for MCP servers; its audit output is designed to pair with this repo's and MIG's findings (exporter-only). |
| identity-fixtures | private repository | The synthetic dataset this engine ingests and its tests run against; pinned by commit, private for now, planned for separate release. |

**Note on repository history:** History was rewritten before public release to remove environment-specific identifiers. Placeholders in the docs and the build log stand in for removed values.

**Author:** [ReneeBuilds.com](https://reneebuilds.com)
