# Build Log -- ciem-engine

## v0.1 Scaffold (2026-09-06)

Standalone repo, platform sibling to `multicloud-identity-governance`.
Built to prove one thing end-to-end (the `identity-fixtures` dependency
is real, not stubbed) and to lock in five structural decisions before any
scoring/simulation logic exists, so later work has to fit the structure
rather than the structure getting bent to fit whatever gets built first.

### GitHub repo creation -- same PAT gotcha as last session, caught immediately this time

Created via direct REST `POST /user/repos` (not `gh repo create`, whose
GraphQL path was the source of last session's ~28-minute ghost-repo
confusion on `identity-fixtures`). Per explicit instruction this time,
flagged the fine-grained PAT scope requirement to Renee immediately after
creation, before doing anything else GitHub-side, rather than
rediscovering the same problem after building everything else first.

### What's real vs. structural-only

**Real, working, tested:**
- `ciem_engine.ingestion.ingest_from_fixtures()` -- pulls actual data
  from `identity-fixtures` (git-URL dependency, declared in
  `pyproject.toml`, not vendored). Verified via `scripts/ingest_demo.py`:
  500 identities, 243 with AWS access, 424 identity_map rows, 74,887
  activity events, 242 distinct identities with activity in the window.
  Same numbers identity-fixtures' own verification produced -- confirms
  the dependency chain end to end, same discipline as identity-fixtures'
  own git-URL install proof.
- `ciem_engine.observability.metrics` -- four real Prometheus metrics
  registered (`ciem_recommendations_generated_total`,
  `ciem_recommendation_confidence`, `ciem_simulation_outcomes_total`,
  `ciem_scoring_disagreements_total`), plus `push_metrics()` mirroring
  MIG's own `scripts/metrics.py` best-effort Pushgateway pattern exactly,
  for portfolio consistency.
- `ciem_engine.findings.types` -- `FindingType` enum (including the new
  `SHADOWED_GRANT` category) and the `Finding` dataclass are real and
  used by tests today, even though nothing produces real `Finding`
  instances yet.

**Structural interfaces, `NotImplementedError` bodies (next session):**
`effective_permissions.compute`, `simulation.simulate`,
`scoring.heuristic`, `scoring.model`, `correlation.mig_correlation`. Each
carries a docstring stating exactly what it will do and, where relevant,
what identity-fixtures data it will be validated against (e.g.
effective-permissions computation's acceptance target is correctly
resolving all 18 `shadow_permission` identities to an
`AdministratorAccess`-equivalent set).

### Design decisions locked in now, documented in docs/ARCHITECTURE.md

- **`ingestion` deliberately does not re-export `load_ground_truth`** --
  a test (`test_ingestion_does_not_expose_ground_truth`) enforces this.
  Ground truth is identity-fixtures' answer key; keeping it out of the
  module every other piece of this engine imports from is a structural
  guard against a future scoring change accidentally reading labels
  instead of computing them.
- **`shadowed_grant` is a separate `FindingType`, not a scored variant**
  of unused-permission -- "is this used" is the wrong question for a
  permission that's already redundant regardless of usage.
  `Finding.confidence` is `None` for this type by design, checked by
  test.
- **Scoring disagreement is surfaced, never auto-resolved** --
  `ScoringOutcome.disagreement` exists specifically so a future
  implementation can't quietly average or prefer one score over the
  other; `ciem_scoring_disagreements_total` gives it a metric from day
  one too.
- **Correlation writes to MIG's existing shared data lake pattern**
  rather than inventing a new one -- reuses the ADR-008/ITDR Sub-wave 3
  mechanism (Athena/Glue join on identity across
  `org-siem-logs-<account>`), so a correlated finding is a join, not a
  new integration.

### Not done in v0.1, flagged for Renee

See the delivery report this was shipped with -- dependency choices,
correlation timing (waits on MIG's ITDR data being live), and Canvas
model training data prep are all open decisions, not oversights.

## SageMaker Domain Stood Up (2026-09-06)

`ciem-engine-domain` (`<sagemaker-domain-id>`, `us-east-1`), `AuthMode: IAM`,
`AppNetworkAccessType: PublicInternetOnly` (no VPC-only, no NAT Gateway
-- default VPC `<default-vpc-id>`, two of its existing public
subnets, no new networking infrastructure provisioned). User profile
`<user-profile-name>`, Canvas app `InService`. Execution role
`ciem-sagemaker-domain-execution-role` -- customer-managed policy
`ciem-sagemaker-canvas-scoped`, not `AmazonSageMakerFullAccess` and not
`DENYLIST_ENTRY_27`, scoped to this domain's own resources + a new
`ciem-canvas-artifacts-DENYLIST_ENTRY_10` S3 bucket + SageMaker CloudWatch
Logs. Two real findings along the way:

1. **First domain creation attempt failed**: `ResourceNotFoundError:
   Unable to create Amazon EFS ... because KMS key 'null' does not
   exist.` This account had never used SageMaker Studio/Domain before,
   so the AWS-managed `alias/aws/elasticfilesystem` key didn't exist yet
   -- it gets lazily created on first use, but raced against the same
   domain-creation call that needed it. Confirmed via `aws kms
   list-aliases`: the alias's `CreationDate` matches the failed attempt's
   timestamp almost exactly. Deleted the failed domain, retried once the
   alias existed -- second attempt reached `InService` cleanly. Pure
   first-use timing issue, not a real misconfiguration; a retry is the
   correct fix, not a workaround.

2. **The execution role's IAM policy needed two versions, not one** --
   the policy's SageMaker resource ARNs need the domain ID, which doesn't
   exist until after the domain (and therefore the role that must be
   passed to it) is created. Phase 1 (v1): domain-scoped statement
   wildcarded to account+region only. Phase 2 (v2, then v3 after the
   first domain's failure meant a second, different domain ID): tightened
   to the exact domain ARN once known. Also documented plainly rather
   than glossed over: the Canvas/AutoML model-building actions
   (`CreateAutoMLJob`, `CreateModel`, `CreateEndpoint`, etc.) use
   `Resource: "*"` because SageMaker's IAM ARN scheme has no
   domain-scoped ARN for training jobs/models/endpoints at all -- that's
   an IAM/service limitation, not a scoping shortcut taken here.

3. **Canvas auto-shutdown deploy failed on first attempt**, unrelated to
   the domain itself -- see `infra/canvas-auto-shutdown/README.md` for
   the account's 10-execution Lambda concurrency ceiling and the
   `ReservedConcurrentExecutions` removal that fixed it. Deployed
   successfully on retry, immediately after the Canvas app reached
   `InService`, so there was no window where the domain existed without
   the auto-shutdown guardrail in place.

All three findings surfaced by actually attempting the operations and
reading the real error messages, not by anticipating them in advance --
consistent with this portfolio's verification standard.
