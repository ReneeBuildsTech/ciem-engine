# Architecture (v0.1 -- pipeline built on fixture data; Canvas-model scoring deliberately not trained)

ciem-engine is a least-privilege recommendation engine for cloud IAM: it
ingests identity/permission/activity data, computes **effective**
permissions (not single-policy evaluation), compares against actual
usage, and produces confidence-scored, safely-simulated recommendations.
Standalone repo, platform sibling to `multicloud-identity-governance`
(consumes it via correlation, doesn't live inside it).

## The 5 non-negotiables, and where each one lives

### 1. Effective-permissions computation as a prerequisite

`ciem_engine/effective_permissions/compute.py`, built on the
cloud-agnostic `Grant`/`PolicyStatement`/`Identity` shapes in
`ciem_engine/models.py`. Every identity's effective permission set (union
of every attached policy + every group's policies) is computed *before*
scoring or simulation ever runs on that identity -- not derived ad hoc
inside a scoring function. `resolve_grants()` combines direct grants with
every group-inherited grant (re-tagged `via_group` for provenance);
`compute_effective_permissions()` unions every (action, resource) pair
across all of them, with an explicit Deny anywhere overriding an Allow
for the same pair. `findings/shadowed.py`'s `detect_shadowed_grants()` is
built directly on this output -- see "Why shadowed_grant is its own
finding type" below.

**Real now, proven against inline fixtures** (`tests/test_effective_permissions.py`):
union of direct + group-inherited grants with provenance, explicit-Deny-
overrides-Allow, and the real-world shadowed-grant case (a narrow,
individually-correct grant fully covered by a group's `AdministratorAccess`).

**Acceptance target -- met, verified against the real dataset**: all 18
`identity-fixtures` `shadow_permission` identities resolve to a
shadowed-grant finding against their `AdministratorAccess`-equivalent
group membership, and (checked across all 243 AWS identities in the
dataset) nobody else does, the 6-person "legit admin" cohort included.

**Superseded reading of that zero (2026-11-26).** Zero false positives on
the cohort held when this was written (2026-09-15) and holds now. This
paragraph described the cohort as existing to catch an overly aggressive
detector; on this pipeline it does not test that. The exclusion is by
classification, not by a detector comparison:
`IAMAdminScopedPolicy` and `SecurityToolingPolicy` are classed admin-level
by name, so a cohort member holds no narrow grant, the detector emits
nothing for them and none gets a decision record. The cohort's
false-positive rate is not measurable (see "Evaluation").

See `ciem_engine/ingestion/aws_grants.py` for the
roster->`Identity`/`Grant` adapter (identity-fixtures only names
policies/groups, it never defines real IAM statement content, so two
naming-based interpretation calls were made there rather than fabricating
a policy catalog -- documented in that module's docstring and in
`BUILD_LOG.md`'s second session entry). `tests/test_effective_permissions.py`
is the proof: `python -m pytest tests/ -q` -> `9 passed`.

**GCP side -- real now, hierarchy-aware, not a flat-union reuse.** Real
GCP IAM inheritance flows downward through org -> folder -> project
(and, structurally, resource), the opposite direction of AWS's flat
identity->group union, so this got a parallel resolution path rather
than a shim over `compute.py`: `ciem_engine/effective_permissions/
gcp_compute.py`'s `compute_gcp_effective_permissions()` expands every
grant from its own hierarchy node down to every project it actually
reaches, using a generic ancestor/descendant walk
(`ciem_engine/hierarchy.py`'s `is_ancestor_or_self()`) over a plain
parent-pointer map built from `identity_fixtures.generation.
gcp_hierarchy` (see `ciem_engine/ingestion/fixtures_source.py`'s
`ingest_gcp_from_fixtures()` -- that module and `generation.gcp_roles`
are internal identity-fixtures modules, not part of its public loader
surface, imported anyway because the org/folder/project topology and the
real role-permission catalog exist nowhere else; flagged plainly in that
file's docstring). `Grant` gained a `hierarchy_id` field to pair with the
pre-existing `hierarchy_level`. `ciem_engine/findings/gcp_shadowed.py`'s
`detect_shadowed_bindings()` mirrors `shadowed.py`'s admin/narrow split
via the same `Grant.is_admin_level()`, with one addition GCP's structure
requires: a narrow grant is only shadowed by a broad grant whose
hierarchy node actually contains it (ancestor-or-self), not by any
admin-level grant anywhere on the identity -- a broad grant on an
unrelated branch of the org tree must not shadow a narrow grant
elsewhere, even though this fixture's planted cases never happen to
exercise that distinction (a synthetic regression test covers it, since
the real data can't).

**Acceptance target -- met, verified against the real dataset**: all 15
`gcp_shadowed_binding` identities resolve to a shadowed-binding finding
against their folder-level `roles/editor` grant, and nobody else does
across every real GCP identity (human and service account); the 5-person
"legit broad access" cohort (org-level `roles/iam.securityAdmin`)
produces zero false positives.
`tests/test_gcp_effective_permissions.py` is the proof:
`python -m pytest tests/test_gcp_effective_permissions.py -q` ->
`5 passed`. (This GCP work landed in a prior session but its
`BUILD_LOG.md`/`docs/ARCHITECTURE.md` entries were missed at the time --
backfilled here rather than left undocumented.)

**Superseded explanation (2026-11-26).** Zero false positives on that cohort
held when this was written (2026-09-16) and holds now. The exclusion is by
classification, not by a detector comparison:
`roles/iam.securityAdmin` is not classed admin-level, and
`detect_shadowed_bindings()` never compares one role's permissions with
another's. This paragraph gave "real enumerated permissions with no overlap
with the narrow roles it coexists with"; the absence of overlap is true,
but it was not the mechanism. No cohort member gets a decision record, so
the cohort's false-positive rate is not measurable (see "Evaluation").

### 2. Safe-simulation

`ciem_engine/simulation/simulate.py`. A recommendation only becomes
`Finding.verified_safe = True` after `simulate_tightened_policy()` checks
the proposed tightening against the identity's **full effective
permission set**, not the single policy being tightened, and confirms no
observed activity event would have been denied. This is the same
principle as non-negotiable #1 applied to the "does this change break
anything" question -- a policy can look safe to tighten in isolation and
only actually be safe because a group membership was covering the gap.

**Real now, with a documented v1 boundary**: verified against the real
identity-fixtures dataset (`tests/test_simulation.py`), but only for
**wildcard admin-level grants** (`action="*"`, e.g. the
`platform-admins` -> `AdministratorAccess` mapping). identity-fixtures
gives real granular IAM action strings in `activity.parquet`
(`permission_used`) but never defines what real actions a narrow named
policy (`EngineeringS3ReadWrite`, etc.) actually covers -- there is no
policy-to-action catalog anywhere in the package (same gap as the
effective-permissions session, now hitting a different consumer).
Checked empirically: zero overlap between any policy name and any real
`permission_used` string. Simulating a narrow grant's removal against
real activity is therefore undecidable without fabricating IAM content
identity-fixtures never provides -- `SimulationResult.verifiable=False`
reports this honestly rather than a false "safe to remove".

For the wildcard-admin path, the real distinguishing signal used is
identity-fixtures' own documented "admin-tell" actions (`docs/SCHEMA.md`):
`CreateRole`, `AttachRolePolicy`, `PutUserPolicy`, `DeleteRole`,
`CreateUser`, `TerminateInstances` -- actions the `shadow_permission`
cohort is built to never emit, and its 6-person legit-admin cohort is
built to occasionally emit instead. This proxy is real but imperfect: 2
of those 6 legit-admin identities happen to show zero admin-tell activity
in the real 180-day window (one has only 1 total activity row), so
simulation reports them as "safe to tighten" too -- a genuine limitation
of a short observation window, documented and tested as a known gap
rather than smoothed over. Extending real IAM action-level simulation to
narrow grants is future work, gated on identity-fixtures (or a live-AWS
source) eventually providing real policy-to-action content, e.g. via
Access Advisor-style data.

Full policy-to-real-action mapping this would need to bridge narrow-grant
simulation to real data does not exist today -- adding it (either in
identity-fixtures as a v2 dataset addition, or as a ciem-engine-side AWS
managed-policy reference) is a decision for a future session, not
guessed at here.

**GCP side -- investigated rather than assumed to share AWS's gap, and
it doesn't split the same way.** `ciem_engine/simulation/gcp_simulate.py`'s
`simulate_gcp_tightened_binding()`. Checked `gcp_activity.parquet`'s real
shape (677 rows) before writing anything: verifiability turns out to
depend on *which kind of principal* holds the grant, not just whether the
permission is wildcard or narrow.

- **Humans stay unverifiable for narrow grants, but for a different
  reason than AWS.** Only 5 of 677 rows are `principal_type == "user"`,
  and all 5 are Admin-Activity `method_name`s (`google.iam.admin.v1.
  SetIamPolicy`, etc.) -- gcp_activity structurally never logs a human's
  data-plane permission usage, matching real GCP's default audit-log
  scope (`docs/SCHEMA.md`), not a missing policy-to-action catalog. A
  narrow permission held by a human (e.g. a `gcp_shadowed_binding`
  identity's own `roles/storage.objectViewer`) reports
  `verifiable=False`, same honesty rule as AWS, different root cause --
  kept distinct in the module's docstring since the two "fixes" (a
  catalog vs. a log category the fixture doesn't model) aren't the same
  thing.
- **Service accounts ARE genuinely verifiable at the real per-permission
  level -- the capability AWS's fictional policy names couldn't
  support.** The other 672 rows all carry a real GCP permission string as
  `method_name` (confirmed always a subset of that SA's own bound role's
  `GCP_ROLE_CATALOG` entry, never something outside it), so a specific
  candidate permission can be checked against real observed usage
  directly. `Identity` gained a `principal_type` field (from
  `gcp_iam_bindings.csv`'s own column) so this function can tell which
  schema it's reading before deciding verifiability.
- **Wildcard-admin removal (`permission="*"`)** uses the same admin-tell
  mechanism as AWS, real methods this time
  (`GCP_ADMIN_TELL_METHODS`, threaded through `GcpIngestedDataset` rather
  than imported again downstream). Real finding, reported not smoothed
  over: unlike AWS (where `platform-admins` -> `AdministratorAccess`
  is shared by both the shadow and legit-admin cohorts, giving a natural
  safe/unsafe pair), GCP's two broad-grant cohorts hold *different* roles
  -- the 15 `gcp_shadowed_binding` humans hold folder-level `roles/editor`
  (a real wildcard), the 5-person legit-broad-access cohort holds
  org-level `roles/iam.securityAdmin` (real enumerated permissions, never
  literally `"*"`). Confirmed empirically: none of the 15 wildcard
  holders show any `gcp_activity` at all, so there is no real planted
  "wildcard grant actually exercised -> unsafe" case in this dataset.
  The safe-removal path is proven against all 15 real cases; the
  unsafe-removal branch is covered by one synthetic identity/activity
  pair instead (documented as synthetic in the test, same rationale as
  `test_effective_permissions.py`'s inline Deny-overrides-Allow case).

**Acceptance target -- met, verified against the real dataset**: all 15
`gcp_shadowed_binding` identities simulate their `roles/editor` grant
safe to remove; a human's narrow project-level permission reports
`verifiable=False`; a service account's actually-exercised permission
(`sa-cicd-deploy`'s `storage.objects.get`) simulates unsafe, while a
different permission its same role grants but never uses
(`storage.objects.delete`) simulates safe -- real per-permission
verification, not just per-role; all 5 `unused_service_account_key` SAs
(zero `gcp_activity` rows each) simulate safe.
`tests/test_gcp_simulation.py` is the proof:
`python -m pytest tests/test_gcp_simulation.py -q` -> `8 passed`.

### 3. Confidence-scored recommendations -- hybrid, not blended

`ciem_engine/scoring/heuristic.py` + `ciem_engine/scoring/model.py`.

- **Heuristic** (always present, explainable): last-used timestamp, usage
  frequency, role-baseline deviation. Runs regardless of whether a Canvas
  model exists. `HeuristicScore.signals` keeps the named sub-signals
  inspectable -- a confidence number with no signals behind it isn't
  explainable, it's just a number.

  **Real now, with the same v1 boundary as safe-simulation**: verified
  against real identity-fixtures data (`tests/test_scoring.py`), but
  last-used/usage-frequency are only decidable for a wildcard
  admin-level candidate (`permission="*"`), using the same "admin-tell
  actions" signal `simulation/simulate.py` uses. A narrow named-policy
  candidate reports `verifiable=False`, `confidence=None` -- not a false
  low-confidence "safe to remove" -- for the identical reason
  narrow-grant simulation is unverifiable: no policy-to-real-action
  catalog exists anywhere in identity-fixtures. Role-baseline deviation
  is computed differently: it's a comparison of this identity's overall
  real-activity volume against `role_title` peers, which never needs to
  match a specific permission to a specific real action, so it's
  reported (in `signals`, not folded into `confidence`) for both
  candidate types whenever at least 2 peers share the role_title.
**GCP side -- investigated rather than assumed to share AWS's narrow-grant
boundary, and it doesn't (same split found in safe-simulation).**
`ciem_engine/scoring/gcp_heuristic.py`'s `score_gcp_heuristic()`, reusing
`HeuristicScore` unchanged (imported, not redefined).

- **Humans stay unverifiable for narrow permissions**, same
  `verifiable=False`/`confidence=None` as AWS, same root cause already
  found in safe-simulation: `gcp_activity` carries zero data-plane events
  for humans (Admin-Activity scope only).
- **Service accounts are genuinely verifiable at the real per-permission
  level.** `method_name` in their activity rows literally is the real
  GCP permission exercised, so `last_used`/`usage_frequency` compute for
  a *specific* candidate permission, not just a wildcard --
  `sa-cicd-deploy`'s granted-but-never-used `storage.objects.delete`
  scores `confidence=1.0` while its genuinely-exercised
  `storage.objects.get` scores `<=0.5`. This is the capability AWS's
  fictional policy names structurally couldn't support, now real on both
  the simulation and scoring sides.
- **Role-baseline deviation needed a different peer key per principal
  type, checked rather than assumed.** Humans still use `roster.csv`'s
  `role_title` (same field AWS uses), but checked the real numbers first:
  of 187 GCP-eligible humans, only 3 show any `gcp_activity` at all, so
  this signal is nearly degenerate for humans -- it separates "one of the
  3 active outliers" from an otherwise flat baseline, not the spread-out
  distribution AWS's busier dataset supports. Service accounts have no
  `role_title` field at all (`gcp_service_accounts.csv` carries no job-
  title-equivalent column), so their peer key is their own bound GCP IAM
  role instead (`gcp_iam_bindings.csv`'s `role` column) -- the closest
  real analog to a job title for a non-human principal. Checked real
  group sizes (`roles/bigquery.dataViewer`: 4, `roles/storage.
  objectAdmin`: 3, `roles/storage.objectViewer`: 3, `roles/logging.
  viewer`: 2, all >=2) and confirmed this version is genuinely
  informative, unlike the human one: each role group mixes actively-used
  SAs (~85-100 real events) with dormant planted-unused-key ones (0
  events), so the percentile actually spreads out.
- **Wildcard-admin path** uses the same `GCP_ADMIN_TELL_METHODS` signal
  as `simulate_gcp_tightened_binding()`, with the same dataset-level
  caveat already documented there: all 15 real wildcard-grant holders
  show zero `gcp_activity`, so every real case scores `confidence=1.0` --
  no real "genuinely used" wildcard case exists to score low. Covered by
  one synthetic case in the test file, same rationale as the safe-
  simulation session's equivalent gap.

**Acceptance target -- met, verified against the real dataset**: all 15
`gcp_shadowed_binding` identities score `confidence=1.0` on their
`roles/editor` grant; a human's narrow permission reports
`verifiable=False`; a service account's actually-exercised permission
scores `<=0.5` while a granted-but-unused permission on the same SA
scores `1.0`; all 5 `unused_service_account_key` SAs score `1.0`; the
human role-baseline signal is present/absent matching the AWS session's
same peer-count pattern (`EMP0146`/QA Engineer has peers, `EMP0495`/sole
CISO doesn't); the service-account role-baseline signal spreads out
across an active/dormant peer pair within the same bound role.
`tests/test_gcp_scoring.py` is the proof:
`python -m pytest tests/test_gcp_scoring.py -q` -> `9 passed`.

- **Model** (SageMaker Canvas, trained on identity-fixtures' activity
  data): `score_with_model()` returns a `ScoringOutcome` carrying both
  scores plus a `disagreement` flag.

  **Still a stub -- investigated, and deliberately not trained this
  session, not merely deferred.** The follow-up session this was split
  to found that heuristic scoring's real-data-verifiable population
  (wildcard admin-level candidates) is exactly 24 real identities (18
  `shadow_permission` + 6 legit-admin). Checked empirically before
  writing any training code: a single feature (real admin-tell-action
  count) already separates `ground_truth.case_type` for 22 of those 24,
  with the other 2 being the exact same short-observation-window gap
  already documented for the heuristic. That means n=24 is too small for
  a statistically meaningful trained model, and the feature/label
  relationship is a near-deterministic threshold this dataset already
  encodes -- a trained model here would just re-derive the heuristic's
  own rule, so any "disagreement" would be overfitting noise on 24 rows,
  not a real second opinion. Separately confirmed the live AWS infra
  (Domain `<sagemaker-domain-id>` `InService`, execution role, S3 bucket,
  auto-shutdown Lambda -- all still present, no Canvas app currently
  running, no cost being incurred) and that SageMaker Canvas itself is a
  point-and-click Studio web UI with no scriptable training API, so
  training it programmatically as an agent isn't possible even setting
  the sample-size problem aside. Per this repo's verification standard:
  don't claim something is done or meaningful without live evidence
  backing it -- so this stays an honestly-documented stub rather than a
  forced, statistically-meaningless model. Revisit once identity-fixtures'
  admin-cohort sample size grows (a dataset change) or a different,
  larger-population target variable is identified. See
  `scoring/model.py`'s docstring and `BUILD_LOG.md` for the full
  investigation.

  **GCP investigated separately (session 9) -- checked rather than
  assumed to share AWS's answer, and it's an even clearer "no".** GCP's
  two `score_gcp_heuristic()`-verifiable populations were each quantified
  before concluding anything:
  - The wildcard-admin population is 15 (not 24) and has **zero feature
    variance** -- all 15 real `roles/editor` holders show
    `admin_tell_event_count == 0`; the 5-person legit-broad-access
    cohort holds a different, non-wildcard role and never enters this
    path at all, contributing zero trainable rows.
  - The service-account narrow-permission population looks larger
    nominally (59 (SA, granted-permission) candidate pairs across 12
    SAs) but is **perfectly bimodal and 100% redundant** with the
    heuristic's own feature: exactly 7 pairs show real, steady usage
    (~86-102 events each, 0-2 days since last use) and 52 show zero, with
    no ambiguous cases at all (unlike AWS's 2/24 short-window
    exceptions) and no independent ground-truth label finer than "does
    this exact permission have any activity" to train against. A model
    here would be fit to reproduce its own input feature.

  Live AWS infra re-checked as part of this investigation: unchanged
  since the original check (Domain `InService`, zero active Canvas apps,
  S3 bucket empty, auto-shutdown Lambda `Active`/alarm `OK`, zero
  models/endpoints/training jobs/AutoML jobs/model package groups) -- no
  drift, no cost incurred. Same conclusion as AWS, reached independently
  with GCP's own numbers, not by assuming the answer would carry over.

**Why disagreement isn't auto-resolved**: averaging or preferring one
score over the other throws away the information that the two methods
saw the situation differently. That disagreement is itself a signal worth
a human's attention -- silently blending it away would make the hybrid
design strictly worse than either method alone for the cases where they
actually matter.

### 4. Compounds with MIG's findings

`ciem_engine/correlation/mig_correlation.py`. Reuses MIG's ITDR Sub-wave
3 pattern: an identity flagged by both tools (e.g. MIG's
`IDENTITY_MAP_DRIFT` + ciem-engine's `shadowed_grant`) becomes one
`CorrelatedFinding` with higher combined confidence, per MIG's ADR-008
premise.

**Real now: the join mechanism, proven against real ciem-engine findings
-- but not demonstrable end-to-end against real MIG findings, for a real,
investigated reason.** Inspected MIG's actual code before building
anything (not just its ADR prose): `scripts/s3_ingest.py::
export_to_shared_lake()` writes one JSON object per finding to
`s3://org-siem-logs/source=mcig_governance/...`, registered as Glue table
`okta_siem_db.mcig_governance_findings`
(`run_timestamp, finding_id, finding_type, identity, okta_username,
detail, remediated`); when `iam-auditor-ai` needed the same shared
catalog it got its own sibling table rather than being forced into MIG's
row shape, since `iam-auditor-ai`'s real export is array-per-scan-run, not
row-per-finding. `to_shared_lake_record()` follows that same precedent --
shapes a ciem-engine `Finding` into its own row-per-finding record
(mirroring MIG's simpler shape, minus `okta_username`) for a future
`okta_siem_db.ciem_engine_findings` sibling table. That table doesn't
exist yet; provisioning it (Terraform + a live S3 write path) is real
infra work, deliberately out of scope this session -- `to_shared_lake_record()`
stops at producing the exact row dict, no boto3 call.

**The real blocker, checked rather than assumed**: MIG's actual fixture
identities (`config/identity_map.json`: `admin-user`, `guest-eve`,
`guest-frank`, `orphan-drift-user`, `orphan-svc`, plus the live ungoverned
GCP SA `<service-account-name>@<gcp-project-id>.iam.gserviceaccount.com`) share zero
keys with identity-fixtures' population (500 EMP-numbered employees, 12
GCP service accounts) -- checked every plausible join field
(`employee_id`, `aws_iam_user`, `okta_username`, `full_name`, GCP
`principal_ref`, GCP `sa_id`) and found no overlap on any of them. This is
the exact situation MIG's own Grafana panel already documents for its `iam-auditor-ai`
join (`k8s/grafana/dashboard.json`): "the join capability is real and
tested... but... returns zero rows in production" because the two
systems' flagged identities don't correspond to the same real population.
`correlate_with_mig_findings()` is real, working join logic -- proven
against a real ciem-engine `ShadowedGrantFinding` (both AWS and GCP,
via the new `shadowed_grant_to_finding()` adapter in `findings/types.py`)
correlated against an explicitly-labeled SYNTHETIC MIG-findings fixture
in `tests/test_mig_correlation.py` (never presented as real MIG output).
Proving it against MIG's ACTUAL exported findings is blocked on a real,
separate scoping decision -- MIG adopting identity-fixtures' roster,
ciem-engine adopting MIG's fixture identities, or an explicit
alias-mapping layer between the two -- not made or improvised this
session.

**A second gap found and fixed along the way**: nothing upstream ever
actually constructed a generic `Finding` from a real detected result
(only `ShadowedGrantFinding`/GCP's version existed); `shadowed_grant_to_finding()`
is the first real producer of that shape. Also caught while implementing:
the original stub declared `CorrelatedFinding.combined_confidence` as a
plain `float` -- since `SHADOWED_GRANT` findings are never confidence-scored
by design, correlating one would have forced a fabricated number onto a
finding type that deliberately doesn't have one. Changed to `float | None`,
`None` exactly when the underlying ciem finding's confidence is `None`.
(The "never confidence-scored" premise is superseded for pipeline
results: a shadowed finding returned by `run_pipeline()` carries a
confidence and is boosted like any other, so at 1.0 the cap leaves it
unchanged. One straight from the adapter still has `None`. See "Why
`shadowed_grant` is its own finding type" below.)
The boost applied to a real, confidence-bearing finding
(`COMBINED_CONFIDENCE_BOOST = 0.25`) is a documented, deliberately simple
placeholder, not empirically tuned -- there is no real correlated data to
calibrate it against yet.

`tests/test_mig_correlation.py` is the proof:
`python -m pytest tests/test_mig_correlation.py -q` -> `6 passed`.

### Real identity-bridge correlation (session, real bridge now exists)

identity-fixtures now ships a real, committed **declared** identity-alias
bridge (real package data, `identity_fixtures.load_identity_bridge()`)
between MIG's real `config/identity_map.json` identities and
identity-fixtures' own population -- built specifically to unblock the
identity-overlap gap above. "Declared" matters: every row is a chosen
test alias (the bridge's own top-level `_description` says the same),
never a claim that, say, `orphan-drift-user` and `EMP0004` are
"the same identity" in any real-world sense. This does **not** mean the
real MIG-output gap above is closed -- MIG still has never produced a
real finding for any of its 5 lab identities, so `mig_findings` inputs
remain necessarily synthetic (see `tests/test_mig_correlation.py`'s own
docstring, unchanged). What changed: the **translation step** between
the two identity spaces is now real, not a stand-in.

**`identity_fixtures.load_identity_bridge()` is the one real loader --
import it directly, not through a ciem-engine wrapper.** A prior
session found a real packaging gap here: identity-fixtures' bridge file
lived at its repo root, a sibling of `src/`, not inside the package's
own `importlib.resources`-served data directory, so it was only
reachable via a local editable install -- not identity-fixtures' own
documented real distribution mechanism (`pip install
GIT_URL`). A
ciem-engine-side `ingestion.load_identity_bridge()` was built as a
stopgap around that, with its own path arithmetic against
`identity_fixtures.__file__`.

**That gap is fixed at the source now** (identity-fixtures moved the
bridge into its own package data and shipped a real
`load_identity_bridge()` of its own -- see identity-fixtures'
`BUILD_LOG.md`, proven there against a fresh non-editable wheel
install, not just `pip install -e .`). This session removed
ciem-engine's own now-superseded wrapper rather than keep it as a
second, parallel code path -- the same "no parallel code path"
discipline this build already applies elsewhere (zero-trust-mcp's v2
MCP layer, the hybrid-scoring no-blending rule above). Confirmed before
removing anything, not assumed equivalent: diffed both
implementations' real output against the same real bridge data first,
and found ciem-engine's own copy was actually **broken**, not merely
redundant -- it hardcoded the bridge's old, pre-fix path, which
identity-fixtures' packaging correction had already moved. `ingestion.py`
no longer imports or re-exports `load_identity_bridge` at all; every
caller (`correlate_with_mig_findings()`'s callers,
`tests/test_real_bridge_correlation.py`) imports
`identity_fixtures.load_identity_bridge` directly.

**`correlate_with_mig_findings()` gained an optional `identity_bridge`
parameter.** When given, each `mig_findings` row's `identity` (a real
MIG identity string) is translated through the bridge's `bridges[]` to
its real `fixture_identity` before the join runs, instead of assuming
MIG's identity string already equals a ciem-engine `identity_id`
directly. `identity_bridge=None` (the default) preserves the function's
original, pre-bridge behavior exactly -- every existing caller keeps
working unchanged, zero regressions. `CorrelatedFinding.match_quality`
carries the bridge row's own `exact`/`approximate` label onto every
correlation produced through it -- **never silently dropped**: an
`approximate` correlation (e.g. `orphan-svc`) stays distinguishable
downstream from an `exact` one (`orphan-drift-user`), not flattened
into one confidence-free blob. `None` only when no bridge was used at
all.

**`correlation_basis` -- what it means and where it lives.**
`to_shared_lake_record()` gained an optional `correlation_basis`
keyword (default `None`, omitted from the output dict entirely when not
given -- the exact same output shape as before this session for every
plain, non-correlated `Finding` export). Pass `correlation_basis=
"declared_alias"` when shaping a finding that reached the shared lake
*through* the identity bridge -- the marker a downstream consumer
(dashboard, shared lake) needs to tell a bridge-derived correlation
apart from a future directly-matched one, once the real
identity-population gap is someday closed for real and MIG's own
identities line up with identity-fixtures' directly. Today, every
correlation produced through `identity_bridge` should carry this marker
when exported; a plain, non-bridge finding export should not.

**The NHI/`claude-code` path is deliberately separate, not forced
through the same join.** The bridge's `nhi_registry` section is
structurally different from `bridges[]`: a real, external, non-fixture
identity (`claude-code`, zero-trust-mcp's real agent identity) with no
identity-fixtures `identity_id` to join against at all -- it was never
part of identity-fixtures' AWS/GCP population, so there is no
`ciem_finding` for it. `resolve_nhi_identity(identity_name,
identity_bridge)` resolves a real registry entry (or `None` if
unregistered) instead of joining two finding lists --
`nhi_resolution_to_shared_lake_record()` shapes it into the same
top-level row contract (`run_timestamp, finding_id, finding_type,
identity, detail, remediated, correlation_basis`), always carrying
`correlation_basis="declared_alias"`, but with no `confidence`/
`rationale`/`verified_safe` in `detail` -- resolving a registry entry
isn't a detection result.

**Proven live against the real bridge, not mocked
(`tests/test_real_bridge_correlation.py`)**:
1. `orphan-drift-user` -> `EMP0004` (exact match): a real heuristic
   score against real activity data, correlated through the real,
   loaded bridge against a MIG finding keyed by MIG's own real identity
   string.
2. `admin-user` -> `EMP0430` (approximate match): same mechanism,
   confirms `match_quality` differs correctly from the exact case
   above and isn't dropped.
3. `orphan-svc` -> `sa-poc-ml-pipeline@...` (approximate match, GCP
   side): the bridge row's `fixture_identity` is a real GCP
   service-account id. identity-fixtures re-pointed this row from
   `sa-finance-adhoc-export` (its commit `57f2b22`) after the first
   version of this proof was written. The new target is an orphaned
   service account with zero live bindings, so `run_pipeline()`
   correctly finds nothing to flag and the join returns zero
   correlated findings; the test pins that behaviour. The earlier
   version joined 4 real `UNUSED_SERVICE_ACCOUNT_KEY` findings, which
   the real bridge no longer offers. GCP join mechanics with a real
   GCP finding are still covered by
   `test_correlation_works_for_gcp_findings_too` in
   `tests/test_mig_correlation.py` (real finding, synthetic MIG row).
4. `resolve_nhi_identity("claude-code", ...)` against the real loaded
   bridge -- a genuinely different code path, proven separately.

`python -m pytest tests/test_real_bridge_correlation.py -q` ->
`8 passed`. Full suite: `python -m pytest tests/ -q` -> `73 passed`
(65 prior + 8 new), zero regressions. `pyproject.toml` pins
`identity-fixtures` to commit `0e8f170`.

### 5. Observability parity from the start

The metrics below are aggregates. The record of each individual
recommendation is separate: see "Per-decision audit log".

`ciem_engine/observability/metrics.py` -- registered since v0.1. Four
metrics: `ciem_recommendations_generated_total`,
`ciem_recommendation_confidence`, `ciem_simulation_outcomes_total`
(simulated-safe rate = `safe / (safe + would_break)`),
`ciem_scoring_disagreements_total`. Until this session, none of them had
ever actually been called from real code -- there was no real end-to-end
entry point to instrument (every session tested one module in
isolation). See `ciem_engine/pipeline.py` below.

**`ciem_engine/pipeline.py`'s `run_pipeline(cloud, identity_ids)`** --
new this session, the prerequisite for real instrumentation and the
first real, callable end-to-end entry point this repo has had: ingest ->
effective-permissions -> shadowed-grant/binding detection ->
safe-simulation -> heuristic scoring -> real `Finding` objects, for
either cloud. No new detection logic -- every step calls a function a
prior session already built and tested; this module only wires them in
the order non-negotiables #1-#3 require. Deliberately bounded, not
"scan everything": for AWS and GCP humans, only identities
`detect_shadowed_grants()`/`detect_shadowed_bindings()` already flag get
a broad-grant-removal candidate simulated/scored (permission `"*"`,
the same candidate every prior simulation/scoring session validated,
attached to the `SHADOWED_GRANT`/`SHADOWED_BINDING` finding since
"address the broad grant" is that finding's own stated recommendation).
For GCP service accounts, additionally every permission the SA's own
bound role actually grants (from `compute_gcp_effective_permissions()`'s
own output, not a separate scan) gets a real per-permission check,
labeled `UNUSED_SERVICE_ACCOUNT_KEY` -- the one population sessions 7-9
found genuinely verifiable at this granularity. Auto-enumerating every
narrow grant across the whole roster as an `UNUSED_PERMISSION_CANDIDATE`
probe was deliberately NOT built -- deciding which arbitrary candidates
are worth auto-surfacing would be new detection logic, not wiring.

Two real gaps in the existing model surfaced and fixed while building
this, both because nothing before this session needed a real per-cloud
metrics breakdown:
- `shadowed_grant_to_finding()` mapped both clouds' `ShadowedGrantFinding`
  onto the same `FindingType.SHADOWED_GRANT` value (fine for
  correlation, session 10's only consumer, which never needed to tell
  clouds apart). Added `FindingType.SHADOWED_BINDING` (GCP's own real
  vocabulary, matching `detect_shadowed_bindings()`'s own name and
  identity-fixtures' `gcp_shadowed_binding` ground truth) and an
  optional `finding_type` parameter, defaulting to the original value so
  every existing caller/test is unaffected.
- Added `FindingType.UNUSED_SERVICE_ACCOUNT_KEY`, borrowing
  identity-fixtures' own ground-truth case_type name rather than
  inventing new vocabulary -- populated purely from
  `scoring/gcp_heuristic.py`'s existing per-permission service-account
  scoring (session 8), restricted to `principal_type == "service_account"`
  since humans stay unverifiable there.

**MIG's real Prometheus/Pushgateway pattern, inspected directly before
building anything** (not assumed from the ADR-level description):
`k8s/pushgateway/deployment.yaml` exposes Pushgateway as a NodePort
(30091) specifically so MIG's own host-side systemd-timer processes
(not in-cluster pods) can reach it from this same VM;
`k8s/prometheus/configmap.yaml` scrapes that one static target with
`honor_labels: true`, so whatever `job` label a pusher sets is kept
as-is. This means ciem-engine -- also a host-side process on the same
VM, not a cluster pod -- can push to the exact same Pushgateway the same
way MIG's `scripts/metrics.py` already does, and Prometheus picks it up
automatically with zero MIG-side changes. `run_pipeline()` does exactly
this, `push_metrics(job_name=f"ciem_engine_{cloud.value}")` -- **distinct
job names per cloud, not one shared name**, because `push_to_gateway()`
REPLACES a job's whole metric group on each push (MIG's own
`scripts/metrics.py` docstring already warns about this) and AWS/GCP
runs are expected to happen as separate process invocations in real use,
matching MIG's own "fresh systemd-timer-invoked processes" model --
sharing one job name would let a later GCP run silently erase an earlier
AWS push. `record_scoring_disagreement()` is never called: there is no
Canvas model on either cloud (sessions 5 and 9), so there is no real
disagreement this pipeline could ever produce -- the metric stays
registered and ready, genuinely unexercised, not faked.

**Grafana: real now (CLI/dashboard session), a sibling dashboard, not a
merge into MIG's own.** Read MIG's actual provisioning mechanism before
building anything: `k8s/README.md` + `ansible/playbooks/
provision_mig_observability.yml` wrap `k8s/grafana/dashboard.json` into
the `grafana-dashboards` ConfigMap via `lookup('file', ...)` at apply
time -- dashboards-as-code, explicitly not `kubectl create configmap
--from-file` or a hand-edited ConfigMap. Grafana's file-provisioning
config (`dashboard-provider-configmap.yaml`: `folder: ""`, `type: file`)
loads every `*.json` file it finds as its own dashboard, so a new
`ciem_engine_dashboard.json` file plus one more key in that same
ConfigMap produces a genuinely separate dashboard alongside MIG's own --
the same "sibling table, not a forced shared shape" precedent ADR-008
already set for `iam-auditor-ai`'s Glue table, applied here to Grafana
instead. Lives in the MIG repo (`multicloud-identity-governance/k8s/
grafana/ciem_engine_dashboard.json` + the playbook's one new task), since
that's where all of this project's Grafana/Ansible infrastructure lives
-- there is no ciem-engine-side k8s of its own.

Checked what was actually queryable before writing a single panel query,
per this session's explicit instruction: a live Prometheus query for
`ciem_recommendations_generated_total` against this VM's real cluster
returned an empty result vector -- `run_pipeline()` had never been
executed outside unit tests, confirmed rather than assumed. Rather than
ship panels with no live data behind them, ran one real, controlled
verification: `CIEM_PUSHGATEWAY_URL` pointed at the real Pushgateway,
`ciem-engine run` invoked for both clouds against a handful of real
identity_ids, then the exact same Prometheus queries re-run -- all five
panels' real PromQL expressions confirmed against genuinely non-empty
data (e.g. the safe-rate expression returned `0.933`, the confidence
median `0.95`/`0.946` by job) before the dashboard file was finalized.
This is verifying ciem-engine's own already-built observability wiring
against this VM's already-live k8s stack, not a live AWS/GCP account
proof -- ciem-engine still only ever touches identity-fixtures' synthetic
data.

**Not done this session, flagged rather than attempted**: applying the
updated Ansible playbook to the live cluster (the actual step that would
make the new dashboard render in Grafana) needs the real
`grafana_admin_password`/Athena AWS credential values already stored as
live cluster Secrets. Extracting those to pass back into a command was a
real credential-handling boundary this session didn't cross -- re-running
the (idempotent) playbook is left for Renee to do.

**Acceptance target -- met**: real AWS and GCP pipeline runs against
real identity-fixtures data produce real `Finding` objects and real
metric observations, verified by before/after deltas on the actual
global Prometheus registry (not mocked). `tests/test_pipeline.py` is the
proof: `python -m pytest tests/test_pipeline.py -q` -> `10 passed`. The
Grafana panels' real PromQL was additionally verified against genuinely
live cluster data this session (see above), a stronger bar than the test
suite alone.

### CLI: a thin wrapper over `run_pipeline()`, on purpose

`ciem_engine/cli.py`'s `main()` -- real now, replacing the session-1
placeholder (`print("... effective-permissions prerequisite layer only
... See README.md.")`). Two subcommands. `run` (`--cloud {aws,gcp}`,
`--identities a,b,c` or `--all`, `--json`) does argument parsing and
output formatting only -- every real decision already happened inside
`run_pipeline()` and the modules it calls. `--all` enumerates every real
identity_id the cloud's own ingested dataset actually has (AWS:
`roster.csv`'s `employee_id`; GCP: `gcp_iam_bindings.csv`'s distinct
`principal_ref`, humans and service accounts both) -- real data, not a
hardcoded list. See "MCP (v2, deferred)" below for why this thinness is
a real requirement, not just tidiness. `tests/test_cli.py` exercises the
real argv/stdout surface against real identity-fixtures data (no
mocking): `python -m pytest tests/test_cli.py -q` -> `5 passed`.

`eval` (`--out-dir`) passes the `--all` population of both clouds to the
evaluation harness (see "Evaluation"). `python -m ciem_engine.cli` runs the
same entry point as the `ciem-engine` script; with no arguments it prints
usage and exits nonzero.

## Per-decision audit log

`ciem_engine/observability/audit.py`. One record for each recommendation a
run returns. `run_pipeline()` is the only writer, so the CLI and any
future MCP layer write the same records by construction. The per-cloud
functions hand it each `Finding` with the simulation and score behind it,
because `Finding` keeps neither.

### Destination

- `CIEM_AUDIT_LOG_PATH` if set and non-empty; otherwise
  `$XDG_STATE_HOME/ciem-engine/audit.jsonl` (a relative `XDG_STATE_HOME`
  is ignored); otherwise `~/.local/state/ciem-engine/audit.jsonl`.
- JSON Lines, UTF-8. Missing directories are created 0700 and the file
  0600. The file is opened for append and reopened for every record, under
  an exclusive `flock`.
- The writer refuses a symlink at the final path component, anything that
  is not a regular file, and a file with any group or other permission
  bit. It does not change an existing file's mode.
- If the file does not end in a newline (an earlier write was cut short),
  the next record starts on a new line. Readers should skip a line that
  does not parse.
- `fsync` runs once, with `run_end`.
- There is no switch to turn the log off.

### Records (schema version 1)

Every record has `schema_version`, `record_type`, `run_id`, `timestamp`
(UTC, ISO 8601) and `cloud`.

| `record_type` | Additional fields |
|---|---|
| `run_start` | `identities_requested` |
| `decision` | `identity_id`, `finding_type`, `permission`, `evaluated_permission`, `narrow_grant_source`, `broad_grant_source`, `simulation_outcome`, `would_break_observed_usage`, `confidence`, `simulation_verifiable`, `scoring_verifiable`, `verified_safe` |
| `run_end` | `status` (`ok` or `error`), `error_type` (exception class name or null), `identities_requested`, `identities_evaluated`, `identities_skipped`, `decision_count`, `counts_by_finding_type`, `null_confidence_count` |

Coverage has three tiers, named this way here and in the evaluation
reports:

| Tier | Meaning |
|---|---|
| requested | ids passed to `run_pipeline()` |
| in dataset | requested ids that have an identity in that cloud's dataset |
| decision record | identities with at least one `decision` record |

`identities_evaluated` is the **in dataset** count. The name is kept as
schema version 1 defines it; it does not mean the identity has a decision
record. `identities_skipped` counts requested ids that are not in the
dataset (257 of 500 for `--all` on AWS, which enumerates the whole roster).
A repeated id is processed, and counted, each time.

| What the log shows | Meaning |
|---|---|
| No `run_start` | No run |
| `run_start`, `run_end` with `status: ok` and `decision_count: 0` | A run that produced no findings. Not a clean result, see "A missing record means not evaluated" |
| `run_end` with `status: error` | The pipeline raised; nothing was returned, and `identities_evaluated` and `identities_skipped` are null |
| `run_start` with no `run_end` | Interrupted, or the log could not be written; nothing was returned |

One synthetic example, with a placeholder identity:

```json
{"schema_version": 1, "record_type": "decision", "run_id": "<32 hex>", "timestamp": "<UTC>", "cloud": "aws",
 "identity_id": "EMP####", "finding_type": "shadowed_grant",
 "permission": "EngineeringS3ReadWrite", "evaluated_permission": "*",
 "narrow_grant_source": "EngineeringS3ReadWrite", "broad_grant_source": "AdministratorAccess",
 "simulation_outcome": "safe", "would_break_observed_usage": false, "confidence": 1.0,
 "simulation_verifiable": true, "scoring_verifiable": true, "verified_safe": true}
```

### Reading a decision record

- **A decision record is not by itself a recommendation to remove
  anything.** A `would_break` record means "evaluated, not recommended for
  removal".
- **`finding_type` names do not imply the permission is unused.**
  `unused_service_account_key` is emitted for every permission a service
  account's role grants, including ones it uses (7 of 59 on the fixture
  data).
- The evaluation fields (`simulation_outcome`,
  `would_break_observed_usage`, `confidence`, both `*_verifiable` flags)
  describe `evaluated_permission`. For a shadowed finding that is `"*"`,
  removal of the broad grant: **`confidence` is confidence in removing the
  broad grant, not in whether the narrow `permission` is used.**
- `simulation_outcome` restates the simulation: `safe`, `would_break` or
  `unverifiable`. `safe` means no observed usage in the data checked, not
  proof of safety. `unverifiable` is no verdict.
- Null stays null. An unverifiable candidate has null `confidence` and
  null `would_break_observed_usage`, never 0 or false.
- `verified_safe: false` means "not verified safe", not "proven unsafe".
- `narrow_grant_source` and `broad_grant_source` are null for
  service-account records.
- `correlation_basis` does not appear: `run_pipeline()` does no
  correlation. It is omitted, not null, the same convention as
  `to_shared_lake_record()`.

**Never written:** rationale text, heuristic signals, activity events,
display names, IAM usernames, requested ids that matched no identity,
exception messages, ground truth.

### A missing record means not evaluated

**A missing record means "not evaluated", not "checked and clean".** Here
"evaluated" means the third tier, having a decision record.

- Narrow grants the pipeline cannot verify (every AWS narrow grant, and
  every GCP human's) are never candidates and never get a decision record
  of their own.
- Shadowed findings are evaluated only through the broad grant (`"*"`).
  The record names the narrow grant (`permission`,
  `narrow_grant_source`), but its use is not simulated or scored, so the
  record says nothing about whether it is needed.
- For AWS identities and GCP humans, a broad grant with no narrow grant
  beneath it produces no finding, so it is not evaluated either. On the
  fixture data, 19 of the 37 AWS identities holding an admin-level grant
  have no record, all of them because they hold no narrow grant.
- A run that failed or was interrupted, and lines removed by rotation,
  say nothing either way.

### `identity_id` per cloud

| Cloud and principal | `identity_id` |
|---|---|
| AWS human | `identity-fixtures` `employee_id` (`EMP####`). Not the IAM username, an ARN or a name |
| GCP human | The same `employee_id` (the binding's `principal_ref`). Not a Google account email |
| GCP service account | The full address, `<name>@<project-id>.iam.gserviceaccount.com` |

A service-account address contains a project ID. In `identity-fixtures`
these are synthetic; with a live source the log would hold real project IDs
and need handling as sensitive.

### No count of unverifiable candidates

`run_end` has no count of candidates that were evaluated and then dropped
as unverifiable, because the pipeline never does that: every candidate it
evaluates becomes a finding. Narrow grants the data cannot verify are
never built as candidates. In `_run_aws_pipeline` and `_run_gcp_pipeline`,
shadowed findings get only the `"*"` candidate, and per-permission
candidates exist only for GCP service accounts, which are verifiable.
Counting the rest would be new detection logic. As a result, no run on the
current pipeline produces a null `confidence`; the null path is tested by
giving the record writer real unverifiable narrow-grant results, and by one
synthetic pipeline test.

### When the log cannot be written

The run fails. `run_pipeline()` raises `AuditWriteError`, returns no
findings and pushes no metrics, and the CLI exits nonzero.

- `run_start` is written before ingestion, so an unusable path fails before
  anything is computed.
- If a write fails partway, earlier lines remain and there is no `run_end`.
- If the final `fsync` fails, the run raises although the `run_end` line
  may already be in the file.
- If the pipeline itself raises, a `run_end` with `status: error` is
  attempted and the original exception propagates.
- Metrics counters are incremented in process during evaluation. A CLI run
  that fails never pushes them; a long-running process would include them
  in its next successful push.

The tradeoff: a full disk or a bad path blocks every run. Continuing
instead would hand out recommendations with no record of them. The engine
changes nothing in any cloud, so rerunning is cheap.

### Rotation

External only; nothing rotates in process. Because the file is reopened for
every record, rename-and-create rotation needs no signal or
`copytruncate`; a run that spans a rotation is split across two files and
joined by `run_id`. A logrotate starting point:

```
/home/<user>/.local/state/ciem-engine/audit.jsonl {
    su <user> <group>
    size 10M
    rotate 5
    compress
    delaycompress
    missingok
    notifempty
    create 0600 <user> <group>
}
```

`create 0600` matters: the writer refuses a file that group or others can
access. `rotate 5` discards older records, so set retention deliberately.
Tested on 2026-11-26 with logrotate 3.22.0 run by hand as an unprivileged
user (forced rotations between real CLI runs). **Not tested** under the
system logrotate service or its SELinux confinement.

### Relation to zero-trust-mcp's audit log

Shared: JSON Lines, a UTC ISO 8601 `timestamp`, a `*_AUDIT_LOG_PATH`
variable, reopening the file per write, and external rotation. Different on
purpose: these records are recommendations, not enforced access decisions,
so its `allowed`/`denied` vocabulary is not reused; records are grouped
into runs; there is no free-text field; there is a `schema_version`; the
writer sets 0600 itself; the default path is the user state directory, since
a CLI runs from anywhere; and a write failure is an explicit error that
withholds results.

`tests/test_audit.py` is the proof.

## Evaluation

`ciem_engine/evaluation/`, run by `ciem-engine eval --out-dir DIR`. It runs
both clouds roster-wide, scores the run against `identity-fixtures`' labels
and writes `eval_report.json` and `eval_report.md`. It measures agreement
with synthetic fixtures generated for this project. The results and their
limits are in `README.md`, "Evaluation Results" and "What the evaluation
cannot show".

| Module | Role |
|---|---|
| `harness.py` | Runs detection, reads input-only facts and the module-level probe, then loads labels and assembles the report |
| `ground_truth.py` | The label boundary; also hashes the data files |
| `score.py` | Pure scoring over decision records, labels and population sets |
| `report.py` | JSON and markdown rendering |

### Label boundary

- `ground_truth.py` is the only label reader in the `ciem_engine` package.
  Only identity ids and case types leave it; the notes column, which can
  carry usernames, is dropped.
- No label is read at run time of detection: labels are loaded after both
  clouds' runs have finished and the temporary audit log is gone.
- No module outside `evaluation/` imports the package, except `cli.py`
  inside the `eval` handler. Tests check this and the single reader by
  parsing the source, and check the load order by running it.
- Outside the package, `scripts/ingest_demo.py` prints label counts and
  never calls the pipeline or a detection function, and tests build expected
  sets from labels. `ciem-engine eval` supersedes the script's ad-hoc label
  check.
- Run time is not design time. Some design inputs were chosen with labels in
  view; `README.md` lists them.

### Isolation

- For the run, `CIEM_AUDIT_LOG_PATH` points to a file in a new temporary
  directory and `CIEM_PUSHGATEWAY_URL` is unset. Both are restored and the
  directory removed, also on failure. The default state directory is not
  resolved or created.
- No network access and no metrics push.
- The environment is process-wide, so do not call the harness concurrently
  with other pipeline runs in one process.
- The population is what `ciem-engine run --all` enumerates for each cloud.

### Definitions

- Coverage tiers are those under "Per-decision audit log". In a ratio's
  status text, "evaluated" means decision record.
- The unit is one identity per case type.
- Positive recommendations are read from the run's audit records, which
  carry `simulation_outcome`. A record existing is not enough.

| Case type | Finding type | Positive when | Clean denominator |
|---|---|---|---|
| `shadow_permission` | `shadowed_grant` | **at least one** of the identity's records is `safe` and `verified_safe` | AWS identities in dataset |
| `gcp_shadowed_binding` | `shadowed_binding` | the same | GCP human principals in dataset |
| `unused_service_account_key` | `unused_service_account_key` | **every** record for the account is `safe` and `verified_safe` | GCP service accounts in dataset |

- One identity's records of a shadowed type all evaluate removal of the
  broad grant, so they must agree on `simulation_outcome`; a disagreement is
  an integrity failure. On every accepted input "at least one safe" and "all
  safe" are therefore the same.
- The account-level verdict of the third type is derived by the harness.
  "Any record safe" is printed beside it as counts only, naming every
  account it would move.
- Confidence is not thresholded.
- TP: positive and labeled with the type. FN: labeled with the type and not
  positive; every planted case stays in the recall denominator, split into
  "no decision record" and "record, not positive". FP: positive and labeled
  clean, including a unit outside the eligible population, which is also
  counted separately.
- Unlabeled: positive on an identity with a different case label, never TP
  or FP. Permission-level service-account records are counted as unlabeled.
- Precision is TP / (TP + FP). It is printed only when a clean unit of the
  type has a decision record; otherwise "not measurable: 0 of N evaluated".
  With no positive identity it is "not measurable: no positive identities".
  A lower bound (unlabeled counted as FP) is a number only beside a measured
  precision.
- Legit cohorts have no label. AWS: `platform-admins` members that are not
  planted cases (6). GCP: organization-level binding holders that are not
  planted cases (5). The false-positive rate is positive over members with a
  decision record; with none it is "not measurable", never 0%.
- Out-of-scope case types are counted, not scored: `naming_drift`,
  `stale_identity_map`, `orphaned_no_okta`, `unmapped_live_user` and
  `orphaned_service_account`.

### Known limit: no key data

The pipeline reads no key data. The service-account table is loaded with its
key date columns, and no step reads them. `unused_service_account_key`
findings are therefore driven by permission activity, and the case-type name
comes from `identity-fixtures`' label, not from anything the engine observes
about a key. 2 of the 7 clean service accounts are keyless
(`sa-workload-identity-eng` and `sa-workload-identity-finance`) and receive
the same records, one per permission of their role.

### Integrity failures and exit codes

`eval` exits 0 whatever the scores are. It exits 1, with a message and no
report written, when it cannot trust its inputs:

- a legit cohort is not 6 (AWS) or 5 (GCP) members;
- labels are missing: a column, a value, a requested or in-dataset identity
  without a label, a repeated id, an unknown case type, or an in-scope type
  with nothing planted;
- the audit records disagree with the run: `run_start` or `run_end` missing
  or out of place, more than one `run_id`, status not `ok`, counts that do
  not match, a decision that differs from its returned finding, an unscored
  finding type, or a record outside the requested dataset;
- `simulation_outcome` is unknown or contradicts `verified_safe`, or one
  identity's shadowed records disagree;
- the audit log does not parse, or changes after detection;
- a cloud's population is empty or repeats an id.

Any other error, an unwritable audit log included, also exits nonzero. A
usage error exits 2.

### Determinism

The reports hold no run id, timestamp, temporary path or host name. Keys and
lists are ordered, ratios are integers plus a four-decimal string, and the
data is identified by the SHA-256 of each file read. A test runs the CLI in
separate processes with `PYTHONHASHSEED` 0, 1 and 2 and different temporary
directories and compares bytes. Those processes use `-B` without `-I`,
because `-I` ignores every `PYTHON*` variable.

### Module-level probe

Not pipeline output. For every AWS identity with an admin-level grant the
harness calls `simulate_tightened_policy()` and `score_heuristic()` directly
with a `"*"` removal candidate, before labels are loaded. The report shows
two groups: the 6 legit admins, and the other admin-level holders with no
decision record. Nothing is recommended, no audit record or metric is
written, and the results enter no rate. GCP has no equivalent: no
legit-broad principal holds a `"*"` permission, so there is no candidate.

`tests/test_eval_score.py` checks the scorer against a synthetic fixture
worked out by hand; `tests/test_eval_harness.py` covers the boundary,
isolation, integrity failures, exit codes and determinism.

## MCP (v2, deferred)

**Correction found during this session's grounding**: the CLI/dashboard
session's task briefing referenced "the deferred v2 MCP layer (see
docs/ARCHITECTURE.md's MCP section)" -- no such section existed anywhere
in this document before now (confirmed via grep across the whole repo:
zero mentions of "MCP" anywhere). Flagged plainly rather than silently
inventing a match for a reference that didn't exist, same discipline as
session 10's `<owner-name>`/`admin-user` correction.

The requirement itself is still real and worth recording now that it's
been named: a future MCP layer must call the same underlying engine as
the CLI, never a parallel code path, so the two surfaces can't drift
apart in what they consider a real finding. `cli.py`'s `main()` is built
to already satisfy this -- it does argument parsing and output
formatting only, calling `pipeline.run_pipeline()` directly with no
intermediate reimplementation. An MCP tool wrapping the same
`run_pipeline()` call would share that guarantee by construction, not by
convention, and would write the same audit log. Composing the
finer-grained functions instead would bypass that log. Not built this
session -- still v2, explicitly out of scope per this session's task.

## Why `shadowed_grant` is its own finding type, not a scored variant

`FindingType.SHADOWED_GRANT` (see `ciem_engine/findings/types.py`) exists
because "is this permission used" is the wrong question when a permission
is already redundant. A narrow, actively-used policy that's fully
subsumed by a broader group grant isn't a confidence-scoring problem --
removing it changes nothing about the identity's real access, so scoring
it on the same 0-1 "safe to remove" scale as a genuinely-unused permission
would be misleading (it would score as "definitely keep," which is true
but beside the point -- the actual finding is the broad grant, not this
permission's usage). `Finding.confidence` is `None` for this type by
design.

**Superseded in part (decision confirmed by the owner, 2026-11-26).**
`run_pipeline()` deliberately puts a confidence on shadowed findings, so
that the "address the broad grant" recommendation has an evidence-backed
number. **That number is confidence in removing the broad grant, not in
whether the narrow permission is used.** It comes from simulating and
scoring a `"*"` removal candidate. The paragraph above still explains why
the narrow permission is not scored; its last sentence now describes only
what `shadowed_grant_to_finding()` returns before the pipeline scores it.
`FindingType.SHADOWED_BINDING` works the same way.

Two representations exist side by side on purpose: `FindingType.SHADOWED_GRANT`
on the generic `Finding` dataclass (for whenever a future reporting layer
folds all finding types into one shared shape), and the more detailed
`ShadowedGrantFinding` dataclass in `ciem_engine/models.py` (`identity_id`,
`narrow_grant_source`, `broad_grant_source`, `shadowed_actions`, `note`),
which is what `findings/shadowed.py`'s `detect_shadowed_grants()` actually
produces -- `Finding.permission` is a single string and can't carry a
tuple of shadowed actions plus two named grant sources, so the detector
needed its own richer shape rather than forcing the generic one.

## AIF-C01 tie-ins -- room reserved, not built

Structure deliberately doesn't preclude these; none are built yet:

- **SageMaker Model Cards**: once `scoring/model.py` has a real trained
  model, document it here. The module's docstring already flags itself
  as the integration point.
- **SageMaker Model Dashboard**: monitoring the Canvas model in
  production once deployed -- natural extension of the observability
  module once there's a live model to watch.
- **SageMaker Role Manager**: using ciem-engine on itself, once it's real
  -- auditing whatever IAM roles get generated for the Canvas
  training/inference pipeline. A genuine dogfooding opportunity, not
  scoped for v0.1.

## What v0.1 actually proves

`scripts/ingest_demo.py` pulls real data through
`ciem_engine.ingestion.ingest_from_fixtures()` and prints real numbers
(500 identities, ~75k activity events, etc.) -- the dependency on
identity-fixtures (a private repository) works end to end. That was the
first scaffold. Since then effective-permissions computation, shadowed-
grant and shadowed-binding detection, safe-simulation, heuristic scoring,
MIG correlation, the pipeline, the CLI and the evaluation harness have been
built; see `BUILD_LOG.md` for each session. The one piece still structure-only is
`scoring/model.py::score_with_model`, which raises `NotImplementedError`
because no Canvas model was trained (investigated for AWS and GCP, see
`BUILD_LOG.md`).
