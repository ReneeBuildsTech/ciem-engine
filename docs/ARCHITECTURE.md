# Architecture (v0.1 -- structure decided, logic mostly not built yet)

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
group membership, and (checked across the entire ~243-identity
AWS-eligible roster) nobody else does -- including the 6-person
"legit admin" cohort, which exists specifically to catch an overly
aggressive detector. See `ciem_engine/ingestion/aws_grants.py` for the
roster->`Identity`/`Grant` adapter (identity-fixtures only names
policies/groups, it never defines real IAM statement content, so two
naming-based interpretation calls were made there rather than fabricating
a policy catalog -- documented in that module's docstring and in
`BUILD_LOG.md`'s second session entry). `tests/test_effective_permissions.py`
is the proof: `python -m pytest tests/ -q` -> `9 passed`.

### 2. Safe-simulation

`ciem_engine/simulation/simulate.py`. A recommendation only becomes
`Finding.verified_safe = True` after `simulate_tightened_policy()` checks
the proposed tightening against the identity's **full effective
permission set**, not the single policy being tightened, and confirms no
observed activity event would have been denied. This is the same
principle as non-negotiable #1 applied to the "does this change break
anything" question -- a policy can look safe to tighten in isolation and
only actually be safe because a group membership was covering the gap.

### 3. Confidence-scored recommendations -- hybrid, not blended

`ciem_engine/scoring/heuristic.py` + `ciem_engine/scoring/model.py`.

- **Heuristic** (always present, explainable): last-used timestamp, usage
  frequency, role-baseline deviation. Runs regardless of whether a Canvas
  model exists. `HeuristicScore.signals` keeps the named sub-signals
  inspectable -- a confidence number with no signals behind it isn't
  explainable, it's just a number.
- **Model** (SageMaker Canvas, trained on identity-fixtures' activity
  data): `score_with_model()` returns a `ScoringOutcome` carrying both
  scores plus a `disagreement` flag.

**Why disagreement isn't auto-resolved**: averaging or preferring one
score over the other throws away the information that the two methods
saw the situation differently. That disagreement is itself a signal worth
a human's attention -- silently blending it away would make the hybrid
design strictly worse than either method alone for the cases where they
actually matter.

### 4. Compounds with MIG's findings

`ciem_engine/correlation/mig_correlation.py`. Reuses MIG's ITDR Sub-wave
3 pattern: findings land in the same shared Athena/Glue data lake
structure MIG's own `s3_ingest.py` writes to
(`org-siem-logs-<account>/source=ciem_engine/...`), so an identity flagged
by both tools (e.g. MIG's `IDENTITY_MAP_DRIFT` + ciem-engine's
`shadowed_grant`) becomes one `CorrelatedFinding` with higher combined
confidence, per MIG's ADR-008 premise. Not implemented yet -- there's
nothing to correlate until effective_permissions and scoring exist.

### 5. Observability parity from the start

`ciem_engine/observability/metrics.py` -- **this one is real now**, not a
stub. Mirrors MIG's own `scripts/metrics.py` push-to-Pushgateway pattern
for portfolio consistency. Four metrics registered and ready to be called
from scoring/simulation once those exist:
`ciem_recommendations_generated_total`, `ciem_recommendation_confidence`,
`ciem_simulation_outcomes_total` (simulated-safe rate = `safe / (safe +
would_break)`), `ciem_scoring_disagreements_total`.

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
identity-fixtures works end to end. Everything else in this document is
structure and interfaces, not working logic. See `BUILD_LOG.md` for what
was actually built vs. scaffolded.
