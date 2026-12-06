# ciem-engine

> **Portfolio context:** Part of the [ReneeBuilds Identity & Compliance Platform](https://reneebuilds.com).
> Platform sibling to [multicloud-identity-governance](https://github.com/ReneeBuildsTech/multicloud-identity-governance), not a module inside it: MIG reconciles identities across planes, ciem-engine recommends how to tighten what those identities can do, and the two are designed to correlate (the tests use synthetic MIG findings today).
> [zero-trust-mcp](https://github.com/ReneeBuildsTech/zero-trust-mcp)'s audit output is designed to pair with this repo's and MIG's findings (exporter-only).

---

## Portfolio Summary

Over-permissioned cloud access rarely comes from one bad policy. It comes from the *sum* of many: a few attached policies, a few group memberships, a broad grant sitting on top of a narrow one, a service-account key nobody uses. ciem-engine is a least-privilege recommendation engine for cloud IAM, a small cloud security tool aimed at that sum. It computes **effective** permissions per identity (the union of every attached policy and every group membership, not single-policy evaluation), compares them against activity, and produces confidence-scored, safely-simulated recommendations for tightening access.

**Status: v1, a working pipeline on fixture data.** It runs end to end against the synthetic data in `identity-fixtures` and reads fixture data only. It does not call a live AWS or GCP account. What v1 leaves undone is listed under [Known Limitations](#known-limitations) and in `docs/ARCHITECTURE.md`, "What v1 does not prove"; route B and the GCP legit-broad cohort are planned for v2.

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
- **Evaluation harness**: `ciem-engine eval` scores a roster-wide run of both clouds against `identity-fixtures`' labels and writes a JSON and a markdown report (see [Evaluation Results](#evaluation-results) for what it can and cannot measure).
- **Scheduled runs (a deployment pattern, over synthetic data)**: systemd units for a daily run per cloud, with a failure signal and a guarded installer. Installed and run under systemd on one development host from 2026-11-27 to 2026-11-29; on 2026-11-29 a forced test (size threshold lowered) rotated the logs under the system logrotate service (see [Scheduled runs](#scheduled-runs)).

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
│  eval harness    ◄── ciem-engine eval: run_pipeline(), then labels   │
└──────────────────────────────────────────────────────────────────────┘
```

The five numbered stages are the "5 non-negotiables" in `docs/ARCHITECTURE.md`: effective permissions as a prerequisite, safe-simulation, hybrid (not blended) confidence scoring, compounding with MIG's findings, and observability parity from the start. `run_pipeline()` covers ingestion, effective permissions, detection, simulation and scoring, records the metrics and writes the audit log. MIG correlation is a separate module that the pipeline and the CLI do not call. The evaluation harness sits outside that path: `ciem-engine eval` calls `run_pipeline()` for both clouds and loads labels only after both runs have finished.

---

## Component Breakdown

- **Models** (`src/ciem_engine/models.py`) — the cloud-agnostic data model the rest of the engine uses: `Cloud` (`AWS`, `GCP`), `Effect` (`ALLOW`, `DENY`), `PolicyStatement`, `Grant`, `Identity`, `EffectivePermission`, `EffectivePermissionSet` and `ShadowedGrantFinding`.
- **Hierarchy** (`hierarchy.py`) — generic ancestor-walking over a resource hierarchy, used by the GCP computation.
- **Ingestion** (`ingestion/`) — `fixtures_source.py` is the real ingestion boundary for v1 (`ingest_from_fixtures`, `ingest_gcp_from_fixtures`); `aws_grants.py` and `gcp_grants.py` adapt `identity-fixtures`' roster and real GCP IAM bindings into `Identity` objects.
- **Effective permissions** (`effective_permissions/`) — `compute.py` resolves grants and computes the union for AWS; `gcp_compute.py` does the same with GCP's hierarchy (`covered_projects`).
- **Findings** (`findings/`) — `types.py` defines `FindingType` and `Finding`; `shadowed.py` and `gcp_shadowed.py` detect shadowed grants and bindings.
- **Safe-simulation** (`simulation/`) — `simulate_tightened_policy` (AWS) and `simulate_gcp_tightened_binding` (GCP) test the effect of tightening a policy or binding.
- **Scoring** (`scoring/`) — `heuristic.py` and `gcp_heuristic.py` are the explainable half. `model.py` is the Canvas-model half: `score_with_model` raises `NotImplementedError` on purpose.
- **MIG correlation** (`correlation/mig_correlation.py`) — `correlate_with_mig_findings`, `resolve_nhi_identity` and converters to the shared-lake record shape. The identity bridge it is tested through comes from `identity-fixtures`.
- **Pipeline and CLI** (`pipeline.py`, `cli.py`) — `run_pipeline(cloud, identity_ids)` runs ingestion, effective permissions, detection, simulation and heuristic scoring for the identities it is given and returns `Finding` objects. For AWS, and for GCP humans, each shadowed finding is simulated and scored by removing the broad grant (AWS) or broad binding (GCP) it names, using a `"*"` removal candidate. For GCP service accounts, every permission the account's own role grants is checked and labeled `unused_service_account_key`. It records each recommendation and each real simulation as a metric and calls `push_metrics` once per run, under a job name per cloud (`ciem_engine_aws`, `ciem_engine_gcp`); the push is a no-op when `CIEM_PUSHGATEWAY_URL` is unset. It also writes the audit log, and raises `AuditWriteError`, returning nothing, if it cannot. `ciem-engine run` wraps it and nothing else: `--cloud aws|gcp` is required, then either `--identities` (comma-separated `employee_id` values for humans, `sa_id` values for GCP service accounts) or `--all`, with an optional `--json`. `ciem-engine eval --out-dir DIR` wraps the evaluation harness.
- **Evaluation** (`evaluation/`) — `harness.py` runs both clouds against a temporary audit log, then loads labels through `ground_truth.py`, the only label reader in the `ciem_engine` package. `score.py` is pure scoring and `report.py` renders JSON and markdown.
- **Observability** (`observability/metrics.py`) — `RECOMMENDATIONS_GENERATED` (counter), `RECOMMENDATION_CONFIDENCE` (histogram), `SIMULATION_OUTCOMES` (counter) and `SCORING_DISAGREEMENTS` (counter), recorded through `record_recommendation`, `record_simulation` and `record_scoring_disagreement`, plus `push_metrics` for the best-effort Pushgateway push. The pipeline calls the first two; nothing calls `record_scoring_disagreement` yet, because the model half of scoring is not trained. `observability/audit.py` is the per-decision audit log.
- **Scheduled runs** (`deploy/`) — template systemd units for `aws` and `gcp`, a standard-library pre-check, post-check and failure handler (`bin/ciem-run-check.py`), a logrotate stanza and guarded build, install and uninstall scripts. The engine does not need it to run.
- **Demo** (`scripts/ingest_demo.py`) — proves the dependency on `identity-fixtures` by printing real counts pulled through `ciem_engine.ingestion`.
- **Canvas auto-shutdown** (`infra/canvas-auto-shutdown/`) — reusable infrastructure code for a cost guardrail on SageMaker Canvas: a CloudWatch alarm on time since last activity, an EventBridge rule and a Lambda that deletes the Canvas app after 30 idle minutes. `deploy.sh` takes an existing SageMaker domain ID and user profile name; creating the domain is not in this repo. It is not deployed at present: the stack, the Canvas space and the user profile were removed on 2026-12-02 to cut cost (the earlier 2026-09-06 deployment is superseded). Known limitation: it stops idle app-hours but does not cover the space's provisioned storage, which was the whole Canvas cost line. The engine does not need it to run.

---

## Technology Stack

| Layer | Technology | Justification |
|---|---|---|
| Language | Python 3.11+ | `requires-python = ">=3.11"` |
| Data handling | pandas, pyarrow | the activity events are tabular data |
| Fixture data | `identity-fixtures` (private), pinned by commit in `pyproject.toml` | one shared synthetic dataset for ciem-engine and its siblings; the pin keeps the tests reproducible |
| Observability | `prometheus_client`, Pushgateway | metrics pushed best-effort, so a metrics outage cannot fail a run (still true of the engine; superseded for [scheduled runs](#scheduled-runs), where the unit fails) |
| Scheduling | systemd service and timer, logrotate | a deployment pattern for a daily run; optional |
| CLI | `argparse` | `ciem-engine run` and `ciem-engine eval`, thin wrappers over `run_pipeline()` and the evaluation harness |
| Scoring | explainable heuristic; Amazon SageMaker Canvas model half (structure only) | a model was investigated and deliberately not trained (see Known Limitations) |
| Tests | pytest, pytest-cov | 360 tests in 16 files |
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
| Labels kept out of the run | No label is read at run time of detection: the evaluation harness loads labels after both clouds' runs have finished, through one module | `evaluation/ground_truth.py`, `harness.py` |

---

## Evaluation Results

`ciem-engine eval`, run once on 2026-12-04 over both clouds roster-wide, against `identity-fixtures` at commit `5cd28ea`. **These are measurements on synthetic fixtures generated for this project, not on real accounts.**

The earlier run (2026-11-26, at `0e8f170`) is superseded for AWS. It could not measure AWS shadowed-type precision or the AWS legit-admin false-positive rate, because no clean AWS identity had a decision record. The GCP figures below did not change.

Recall is measurable for all three planted case types. Precision is measurable for two of them. The AWS legit-admin false-positive rate is measurable on 5 of the 6 cohort members; the GCP legit-broad rate is not measurable.

**Measurable**

| Measure | Result |
|---|---|
| Recall, `shadow_permission` (AWS) | 18/18 |
| Recall, `gcp_shadowed_binding` (GCP) | 15/15 |
| Recall, `unused_service_account_key` (GCP) | 5/5 |
| Precision, `shadow_permission` (AWS) | 18/20 (0.9000), with 5 of 173 clean AWS identities holding a decision record; the 2 false positives are `EMP0435` and `EMP0495` (superseded 2026-12-04: the earlier "not measurable" for AWS) |
| Precision, `unused_service_account_key` | 5/5, with 7 of 7 clean service accounts holding a decision record |
| False-positive rate, AWS legit-admin cohort | 2 of 5 evaluated (0.4000); `EMP0430` is not evaluated, it has no decision record (superseded 2026-12-04: the earlier "not measurable" for AWS). See [AWS legit-admin cohort](#aws-legit-admin-cohort-2026-12-04) |

**Not measurable**

| Measure | Result |
|---|---|
| Precision, `gcp_shadowed_binding` | not measurable: 0 of 172 clean GCP human principals have a decision record |
| False-positive rate, GCP legit-broad cohort | not measurable: 0 of 5 have a decision record |

- Shadowed recall reflects agreement with the fixture generator.
- The GCP legit-broad cohort never reaches the scorer: no member gets a candidate, so nothing is simulated or scored for them. Superseded for AWS (2026-12-04): five of the six legit admins now get a candidate and a decision record; `EMP0430` still does not.
- All data is synthetic.

**Counts**

| | `shadow_permission` | `gcp_shadowed_binding` | `unused_service_account_key` |
|---|---|---|---|
| Planted | 18 | 15 | 5 |
| True positive / false positive / false negative | 18 / 2 / 0 | 15 / 0 / 0 | 5 / 0 / 0 |
| Unlabeled positive | 0 | 0 | 0 |
| Clean units with a decision record | 5 of 173 | 0 of 172 | 7 of 7 |

| Cloud | Requested | In dataset | With a decision record |
|---|---|---|---|
| AWS | 500 | 243 | 23 (36 records) |
| GCP | 199 | 199 | 27 (74 records) |

Counted but not scored, because they are identity-reconciliation cases or accounts with no binding: `naming_drift` 20, `stale_identity_map` 16, `orphaned_no_okta` 14, `unmapped_live_user` 12 and `orphaned_service_account` 8.

#### AWS legit-admin cohort (2026-12-04)

Five of the six legit AWS admins hold `platform-admins` plus one narrow policy; `EMP0430` is unchanged. The cohort is still 6, and the GCP files are unchanged. Each of the five gets one `shadowed_grant` finding against `AdministratorAccess`; `EMP0430` gets none, because `IAMAdminScopedPolicy` is classed admin-level by name and leaves it with no narrow grant.

| Id | Narrow policy held | Decision record | Probe outcome | Probe confidence | Counted as |
|---|---|---|---|---|---|
| `EMP0430` | none (`IAMAdminScopedPolicy`, admin-level by name) | no | `would_break` (probe only) | 0.0056 | not evaluated |
| `EMP0431` | `ITSupportIAMReadOnly` | yes, 1 | `would_break` | 0.0083 | not positive |
| `EMP0433` | `ITSupportIAMReadOnly` | yes, 1 | `would_break` | 0.0056 | not positive |
| `EMP0434` | `ComplianceAuditReadOnly` | yes, 1 | `would_break` | 0.4222 | not positive |
| `EMP0435` | `ComplianceAuditReadOnly` | yes, 1 | `safe` | 1.0 | false positive |
| `EMP0495` | `ComplianceAuditReadOnly` | yes, 1 | `safe` | 1.0 | false positive |

- The false-positive rate is 2 of 5 evaluated (0.4000), and `EMP0430` is not evaluated. Shadowed-type precision for AWS is 18 of 20 (0.9000): the 18 planted cases plus the 2 false positives.
- The probe outcome and probe confidence columns come from one place in `eval_report.json`: `module_level_observation`, rows `per_identity`. That is the harness calling the simulation and the heuristic directly with a `"*"` removal candidate, not a read of the decision records. The report holds no per-decision confidence, so it does not show that the five decision records carry the same values. The confidence values were not derived separately.
- The finding counts, which identities are positive, and the 2-of-5 and 18-of-20 figures were derived separately from the fixture data and the engine's rules, and agree with the report. For the six legit admins the safe or `would_break` outcomes were derived separately too, and agree with the probe outcome column.
- Both numbers match the predictions written before the run (2 of 5 and 18 of 20).
- `EMP0435` and `EMP0495` are positive because neither shows an admin action in the 180-day window (the proxy's known gap, see [Module-level probe](#module-level-probe-not-pipeline-output)). This does not show that they need no broad grant.
- It is one run on synthetic data, with 5 evaluated members. GCP and route B (bringing admin-level holders with no narrow grant into engine scope) are dated future work for v2, not done: route B is planned and scoped on these measured results, and GCP needs an engine classification decision as well as a fixtures change, shipping together under one pin bump.

The definitions are in `docs/ARCHITECTURE.md`, "Evaluation". The limits that go with these numbers are under [What the evaluation cannot show](#what-the-evaluation-cannot-show).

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
- **The data is private for now.** `identity-fixtures` is a private repository, so install, the ingestion demo, the evaluation and the test suite need read access to it, and the figures quoted here (about 75k activity events, 18 planted `shadow_permission` cases, the evaluation results) can't be reproduced without it. It is planned to be released separately; until then, outsiders cannot install a fresh clone. See [Private dependency](#private-dependency).
- **The audit log is a plain local file.** It is opened append-only but is not tamper-evident. Rotation and retention are external. The logrotate stanza was tested as an unprivileged user (2026-11-26). On one host under the system logrotate service, the daily run of 2026-11-29 00:02:59 EST was a correct no-op (files below `size 10M`), and a forced test that day (threshold set to 1 byte, service started by hand) rotated them. Not shown: a rotation caused by reaching 10M; the timer starting a rotation; a second same-day rotation and compression; the SELinux domain of the logrotate process (computed, not observed). Zero denial records does not show that nothing was refused.
- **Scheduled runs are over synthetic fixtures only.** They demonstrate a deployment pattern and produce no real findings; they never read a real account. A run that succeeds does not mean "clean"; a missing record means "not evaluated".
- **The live proof covers one development host (2026-11-27 to 2026-11-29).** Catch-up was shown only by backdating the timer's stamp file. It is unproven after a real power-off, and also after a virtual machine is paused and resumed.
- **A dead timer is not detected, and a stale push looks current unless its age is read (2026-11-28).** After each induced failure the Pushgateway still showed the last good push, with its push-failure time at zero, and a job's series stayed through an uninstall and reinstall. No alerting rule on age or absence is shipped. The gateway used here keeps no state across pod restarts (read 2026-11-26; no restart was exercised in the live proof), so an `absent()` rule would also fire after each restart.
- **SELinux: no denial naming ciem-engine recorded, and no confinement claimed (2026-11-28 and 2026-11-29).** The host read Enforcing (2026-11-28). Checks after the triggered runs of 2026-11-28 found zero AVC or SECCOMP records naming ciem-engine (23 checks). On 2026-11-29 the check covering the daily logrotate run found records from other domains, none naming ciem-engine, and the checks over the forced rotation test and its two hand-started runs found zero AVC or SECCOMP records. That does not show that nothing was refused: `dontaudit` rules and address-family refusals leave no record. The first scheduled runs were not checked. No SELinux policy is shipped.
- **A failed scheduled run notifies nobody, and a failed catch-up is not retried until the next slot.**
- **Dependencies are not pinned**, apart from `identity-fixtures`. Two installs can resolve different versions.
- **Test results are dated.** The last full run (2026-12-04, in the development working tree, not a clean checkout) was `360 passed`.
- **This repo ships metrics, not dashboards.** No dashboard or alerting rules are tracked here.
- **No MCP interface yet.** It is deferred to v2 (`docs/ARCHITECTURE.md`).
- **AWS and GCP only.** Azure/Entra ID is not modeled.

### What the evaluation cannot show

- **No real-world accuracy claim.** All data is synthetic, generated for this project.
- **GCP shadowed-type precision and the GCP legit-broad rate are not measurable.** The pipeline creates a shadowed candidate only after the detector fires, and on these fixtures no clean GCP identity holds both an admin-level grant and a narrow grant as the engine classes them. So 0 of 172 clean GCP human principals and 0 of 5 legit-broad principals have a decision record. Making them measurable is dated future work for v2: it needs an engine classification decision (the legit-broad role, `roles/iam.securityAdmin`, is not classed admin-level) and a fixtures change, and both ship under one pin bump. It is not done.
- **AWS shadowed-type precision and the AWS legit-admin rate: the "not measurable" statement is superseded for AWS (2026-12-04).** At `0e8f170` it held: 0 of 173 clean AWS identities and 0 of 6 legit admins had a decision record. At `5cd28ea`, five of the six legit admins hold a narrow policy, 5 of 173 clean AWS identities have a decision record, and both quantities are measured: see [AWS legit-admin cohort](#aws-legit-admin-cohort-2026-12-04). The measurement covers 5 of the 6 admins (`EMP0430` has no record), is one run, and is on synthetic data. Route B, which brings admin-level holders that have no narrow grant into engine scope, is planned for v2 and scoped on these measured results. It is not done.
- **No label is read at run time, but design inputs were chosen with labels in view:**
  - (a) `IAMAdminScopedPolicy` and `SecurityToolingPolicy` are classed admin-level by name. This was chosen with the cohort split in view (`BUILD_LOG.md`, "Real Dataset Wired Into Effective-Permissions Tests", 2026-09-15). At `0e8f170` it was why the whole AWS legit cohort had no decision record (superseded 2026-12-04). At `5cd28ea` it still explains why `EMP0430`, the one cohort member that holds `IAMAdminScopedPolicy`, has none; the other five now hold `ITSupportIAMReadOnly` or `ComplianceAuditReadOnly`, which the engine does not class as admin-level, so they are evaluated. Which five are evaluated is set by the fixtures, not by an engine change.
  - (b) The `platform-admins` to `AdministratorAccess` link was taken from the prose of the answer key's notes. The fixture generator's source holds the same pair.
  - (c) The AWS admin-tell actions equal the generator's planting set, and the GCP admin-tell methods are the generator's own object. The measured AWS false-positive rate (2 of 5 evaluated) is a result of this signal: `EMP0435` and `EMP0495` have no admin-tell event in the window.
  - (d) A design-time inspection with labels found one feature separating 22 of the 24 AWS wildcard candidates. No model was trained.
  - (e) There is no record of the heuristic formula being fitted, and what preceded the commit that created it is not recorded.
- **GCP legit-broad principals are outside `gcp_shadowed_binding` by classification.** They hold `roles/iam.securityAdmin`, which is not classed admin-level.
- **Service-account labels are whole-account only.** The primary rule calls an account unused only when all its records are safe. The harness derives that verdict (the pipeline emits one record per permission), and the rule was chosen with `sa-cicd-deploy`'s records already known. Under "any record safe" the same run gives 5 true positives and 7 false positives.
- **The margin is one record.** Each of the 7 clean accounts has exactly 1 `would_break` record, from the one permission it uses; its other records, 1 to 9 of them, are safe.
- **Permission-level results are unlabeled.** Of 59 service-account records, 52 are safe (29 of them on accounts not called unused) and 7 are `would_break`. Nothing says which of the 52 are right.
- **No key data is read.** `unused_service_account_key` findings are driven by permission activity: no pipeline step reads a service account's key dates, and the case-type name comes from the fixture label. 2 of the 7 clean service accounts (`sa-workload-identity-eng` and `sa-workload-identity-finance`) are keyless and receive the same records, one per permission of their role.
- **Small n, and the split is built in.** 5 planted and 7 clean service accounts. The planted accounts have zero events by construction. Each clean account is generated on a daily schedule and has activity on 86 to 102 of the 180 days.

#### Module-level probe (not pipeline output)

The harness also calls the AWS simulation and heuristic directly, asking about removal of the broad grant for every AWS admin-level holder. Nothing here is recommended by a run, written to the audit log or counted in any rate above. As of 2026-12-04 the legit-admin row is no longer a group with no decision record: 5 of its 6 members have one (see [AWS legit-admin cohort](#aws-legit-admin-cohort-2026-12-04)), and the earlier description of that row as holders with no narrow grant and no record is superseded. The other row is still holders with no record.

| Group | Holders | With a decision record | Safe | `would_break` |
|---|---|---|---|---|
| Legit-admin cohort | 6 | 5 | 2: `EMP0435` and `EMP0495`, confidence 1.0 | 4, confidence 0.0056 to 0.4222 |
| Other admin-level holders | 13 | 0 | 12, confidence 1.0 | 1 |

The holder counts, the safe and `would_break` counts and the confidence values in this table are the same as this README stated for the 2026-11-26 run; the "With a decision record" column is new. All of them come from the `module_level_observation` section of the eval report. The confidence values were not derived separately. For the six legit admins only, the safe or `would_break` outcomes were derived separately from the fixture data and agree; the 13 other holders' outcomes were not derived separately. 4 of the 6 legit admins score low. `EMP0435` and `EMP0495` score safe at 1.0 because no admin action of theirs falls in the activity window. In total 14 of 19 would pass the simulation gate under the probe. This is why admin-level holders with no narrow grant stay out of v1 pipeline scope; the scope decision (route B) is planned for v2 on the evidence now measured. There is no GCP equivalent to probe: none of the 5 legit-broad principals holds a wildcard permission.

---

## Prerequisites

- Python 3.11 or newer, with pip and git
- Read access to the private `identity-fixtures` repository (see [Private dependency](#private-dependency))
- No AWS or GCP account is needed to run the engine; it reads fixture data only
- Optional: a Prometheus Pushgateway, only if you want the metric push (it is best-effort in the engine; scheduled runs require one)
- Optional: a Linux host with systemd and root access, only for scheduled runs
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

# 5. Score a roster-wide run of both clouds against the fixture labels
ciem-engine eval --out-dir DIR               # writes eval_report.json and eval_report.md
```

`eval` exits 0 whatever the scores are, and 1, writing no report, when it cannot trust its own inputs (see `docs/ARCHITECTURE.md`, "Evaluation").

### Audit log

Every run appends to a JSON Lines audit log:

- `CIEM_AUDIT_LOG_PATH`, if set and non-empty
- otherwise `$XDG_STATE_HOME/ciem-engine/audit.jsonl`
- otherwise `~/.local/state/ciem-engine/audit.jsonl`

`ciem-engine eval` points the log at a temporary file for its own runs, leaves the Pushgateway URL unset and removes the file afterwards.

The file is created with mode 0600. A run fails if it cannot write the log, including when the path is a symlink or the file is accessible to group or others. A record with `simulation_outcome` of `would_break` means "evaluated, not recommended for removal". The schema, the identity field per cloud and a logrotate snippet are in `docs/ARCHITECTURE.md`, "Per-decision audit log".

**A missing record means "not evaluated", not "checked and clean".** Narrow grants the pipeline cannot verify (every AWS narrow grant, and every GCP human's) are never candidates and never get a record of their own. Shadowed findings are evaluated only through the broad grant: the record names the narrow grant but says nothing about whether it is used. For AWS identities and GCP humans, a broad grant with no narrow grant beneath it is not evaluated either.

### Scheduled runs

A systemd timer for each cloud runs `ciem-engine run --cloud aws|gcp --all` daily at 06:20 UTC. **Every run is over synthetic fixtures: this demonstrates a deployment pattern (service and timer, environment file, audit log, Pushgateway, failure signal) and produces no real findings.** A run that succeeds does not mean "clean"; a missing record means "not evaluated".

Status (2026-12-01): installed and run under systemd on one development host. The timers were left disabled on 2026-11-29 and enabled on 2026-11-30 (10:25 EST). Shown there on 2026-11-27 and 2026-11-28: manual and timer-started runs, three kinds of induced failure with the failure handler, catch-up by stamp backdating, and uninstall and reinstall. Shown on 2026-11-29: the daily logrotate run at 00:02:59 EST was a correct no-op, and a forced test with the size threshold set to 1 byte rotated the live audit logs under the system logrotate service, after which each cloud's service ran once by hand and wrote to the new file. At the end of that test each live audit log held one run; the earlier runs are in the `.1` files. Shown on 2026-12-01: the first scheduled runs after the timers were enabled. The aws timer fired at 01:23:37 EST and the gcp timer at 01:24:23 EST, each once and inside its 06:20 to 06:25 UTC window, with no catch-up run; each service finished successfully in about one second; each live audit log gained one run (33 lines for aws, 76 for gcp); the failure logs stayed empty and the failure handler did not start.

The unit fails if the run fails, if the audit log does not hold exactly one complete new run, or if no push newer than the start reaches the gateway. A failure is written to the journal and to a file by a handler that runs on the system Python, outside the run's virtual environment; nobody is notified. A failed unit can still hold a complete audit record. In the failure record, go by `service_result`: a failed post-check shows `service_result` `exit-code` with `exit_status` `"0"`.

```bash
deploy/build-wheelhouse.sh --out STAGE_DIR                # as yourself; needs the private dependency
sudo STAGE_DIR/deploy/install.sh --stage STAGE_DIR        # dry run; add GO=1 after sudo to act
sudoedit /etc/ciem-engine/ciem-engine.env                 # set CIEM_PUSHGATEWAY_URL
sudo GO=1 STAGE_DIR/deploy/install.sh --enable-timers
sudo STAGE_DIR/deploy/uninstall.sh                        # dry run; keeps the user, logs and env file
```

Keep `STAGE_DIR`: installing, enabling and uninstalling run its copies of the scripts. Design, checks, hardening and known gaps: `docs/ARCHITECTURE.md`, "Scheduled runs".

### Private dependency

`identity-fixtures` is a private repository. `pip install -e ".[dev]"` fetches it over its git URL, so the install only works with read access to that repository, and fails without it. The ingestion demo and the test suite import it too. The figures quoted in this README (~75k activity events, 18 planted `shadow_permission` cases) come from it and can't be reproduced without that access. `pyproject.toml` pins it to a specific commit so the tests are reproducible; bump the pin on purpose when identity-fixtures changes.

It is private for now while its data goes through a pre-release review, and is planned to be released separately.

---

## Verification

```bash
# Full test suite: 360 tests (needs the private dependency above)
source venv/bin/activate && pytest tests/ -q

# Count the tests without running them
pytest --collect-only -q | tail -n 1

# Ingestion proof
python scripts/ingest_demo.py
```

Last full run (2026-12-04, in the development working tree, not a clean checkout): `360 passed`.

Some tests of the deploy files need tools such as `logrotate`, or a non-root user; without them they are skipped and the reason is printed.

---

## Repository Structure

```
ciem-engine/
├── src/ciem_engine/
│   ├── models.py                    # Cloud-agnostic data model
│   ├── hierarchy.py                 # Generic ancestor-walking over a resource hierarchy
│   ├── pipeline.py                  # run_pipeline(): the orchestrator
│   ├── cli.py                       # `ciem-engine run` and `ciem-engine eval`
│   ├── config.py                    # Minimal shared config
│   ├── ingestion/                   # fixtures_source, aws_grants, gcp_grants
│   ├── effective_permissions/       # compute (AWS), gcp_compute (hierarchy-aware)
│   ├── findings/                    # types, shadowed, gcp_shadowed
│   ├── simulation/                  # simulate (AWS), gcp_simulate
│   ├── scoring/                     # heuristic, gcp_heuristic, model (structure only)
│   ├── correlation/                 # mig_correlation
│   ├── evaluation/                  # harness, ground_truth (label boundary), score, report
│   └── observability/               # metrics (Prometheus, best-effort push), audit (JSON Lines)
├── scripts/
│   └── ingest_demo.py               # Real counts through ciem_engine.ingestion
├── tests/                           # 360 tests in 16 files: ingestion, effective permissions
│                                    # (AWS, GCP), simulation (AWS, GCP), scoring (AWS, GCP),
│                                    # MIG correlation, real-bridge correlation, pipeline, CLI,
│                                    # audit log, evaluation (scoring, harness), scheduled runs
│                                    # (check script, deploy files)
├── deploy/                          # Scheduled runs: systemd units, check script, logrotate
│                                    # stanza, guarded build, install and uninstall scripts
├── infra/
│   └── canvas-auto-shutdown/        # SageMaker Canvas idle auto-shutdown (deploy.sh, its own README)
├── docs/
│   └── ARCHITECTURE.md              # Design: the 5 non-negotiables, CLI, audit log, what v1 proves and does not prove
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
