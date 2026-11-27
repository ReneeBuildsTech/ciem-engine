"""
pipeline.py -- Task 0's minimal orchestrator. Nothing before this session
ever called the full real chain end to end; every prior session tested
one module in isolation (effective-permissions against a fixture,
simulation against one hand-picked candidate, scoring against one
identity). `run_pipeline()` is the first real, callable entry point that
chains ingest -> effective-permissions -> shadowed-grant/binding
detection -> safe-simulation -> heuristic scoring -> real Finding-shaped
results, for a given cloud and a given list of identity_ids. No new
detection logic lives here -- every step below calls a function this
repo already built and tested in a prior session; this module's only job
is wiring them together in the order non-negotiables #1-#3 require
(effective-permissions before anything else; simulation and scoring
against the identity's full effective set, never a policy in isolation).

## Real, bounded candidate scope -- not "scan everything"

This does NOT enumerate every narrow grant across the whole roster as an
UNUSED_PERMISSION_CANDIDATE probe. Every prior scoring/simulation session
built those as per-candidate utility functions (ask "is permission X
safe to remove for identity Y") -- deciding which candidates are worth
auto-surfacing for an arbitrary identity was never built and would be
new detection logic, not wiring. What IS real and bounded:

- **AWS**: for each identity, detect_shadowed_grants() already decides
  which identities have a real finding. For each one, this module
  simulates and scores removing the broad grant the finding names
  (permission="*") -- exactly the candidate every AWS simulation/scoring
  test already validated -- and attaches the result to the
  SHADOWED_GRANT finding, since "address the broad grant" is that
  finding's own stated recommendation (ShadowedGrantFinding.note).
- **GCP humans**: same shape, SHADOWED_BINDING findings, "*" candidate
  against the folder/org-level binding named in the finding.
- **GCP service accounts**: additionally, for EVERY permission the
  service account's own bound role actually grants (from
  compute_gcp_effective_permissions()'s own output, not a separate scan)
  -- a bounded, non-arbitrary set (12 SAs, <=10 permissions each, the
  exact real population session 9's Canvas-model investigation already
  quantified) -- since these are the only GCP candidates session 7/8
  found genuinely verifiable at the per-permission level. Labeled
  UNUSED_SERVICE_ACCOUNT_KEY, matching identity-fixtures' own ground-
  truth vocabulary.

## Observability: instrumented for real, not with placeholder numbers

Every finding this function returns has already gone through
observability.metrics.record_recommendation() (confidence distribution +
by-type counter) and, for every real (verifiable) simulation performed --
whether or not it ended up attached to a returned finding --
record_simulation(). push_metrics() is called once per run, using a
job name suffixed by cloud (`ciem_engine_aws` / `ciem_engine_gcp`) rather
than one shared job name: prometheus_client's push_to_gateway() REPLACES
a job's whole metric group on each push (MIG's own scripts/metrics.py
docstring already warns about this), and AWS/GCP runs are expected to
happen as separate process invocations in real use (matching MIG's own
"fresh systemd-timer-invoked processes, not long-running servers" model)
-- sharing one job name would let a later GCP run silently erase an
earlier AWS push, or vice versa.

record_scoring_disagreement() is never called here -- there is no Canvas
model on either cloud (sessions 5 and 9 both investigated and
deliberately left scoring/model.py a stub), so there is no real
disagreement signal this pipeline could ever produce. The metric stays
registered and ready, genuinely unexercised, not faked.

## Audit log: one write site

run_pipeline() writes a run_start record before ingestion, one decision
record per returned Finding, and a run_end record (see
observability/audit.py). The per-cloud functions return each Finding with
the simulation and score behind it, because Finding itself keeps neither,
and run_pipeline() alone writes them. A write failure raises
AuditWriteError: no findings are returned and no metrics are pushed.

## Where this pushes, and the Prometheus/Grafana investigation behind it

Confirmed (not assumed) by reading MIG's actual k8s manifests before
building this: MIG's Pushgateway (`k8s/pushgateway/deployment.yaml`) is
exposed as a NodePort (30091) specifically so host-side processes on
this same VM can reach it, and Prometheus's scrape config
(`k8s/prometheus/configmap.yaml`) sets `honor_labels: true` against that
one static target -- meaning ANY job pushed there (MIG's own
`mig_reconcile`/`mig_remediate`, or ciem-engine's `ciem_engine_aws`/
`ciem_engine_gcp`) is picked up automatically, no Prometheus-side change
needed. ciem-engine's config.py already points CIEM_PUSHGATEWAY_URL at
this same gateway (a distinct env var name from MIG's PUSHGATEWAY_URL,
but the same real destination in practice). Grafana is a separate
question: MIG's existing dashboard (`k8s/grafana/dashboard.json`,
"MIG - Reconciliation Observability") has no ciem-engine panel and is
titled/scoped as MIG's own -- visualizing these metrics needs a new
panel or dashboard, real work for the future CLI/dashboard session, not
this one. The metrics are real and scrapeable the moment a run pushes
them; nothing renders them yet.
"""

from ciem_engine.effective_permissions import compute_effective_permissions, compute_gcp_effective_permissions
from ciem_engine.findings import (
    Finding,
    FindingType,
    detect_shadowed_bindings,
    detect_shadowed_grants,
    shadowed_grant_to_finding,
)
from ciem_engine.ingestion import (
    GROUP_POLICIES,
    build_gcp_identities,
    build_identities,
    ingest_from_fixtures,
    ingest_gcp_from_fixtures,
)
from ciem_engine.models import Cloud
from ciem_engine.observability.audit import AuditRun, AuditWriteError, Decision
from ciem_engine.observability.metrics import push_metrics, record_recommendation, record_simulation
from ciem_engine.scoring import score_gcp_heuristic, score_heuristic
from ciem_engine.simulation import simulate_gcp_tightened_binding, simulate_tightened_policy

__all__ = ["run_pipeline"]


def _run_aws_pipeline(identity_ids: list[str]) -> tuple[list[Decision], int]:
    """Returns the decisions and how many requested ids were skipped
    because this cloud's dataset has no such identity."""
    dataset = ingest_from_fixtures()
    identities = build_identities(dataset.identities)
    decisions: list[Decision] = []
    skipped = 0

    for identity_id in identity_ids:
        identity = identities.get(identity_id)
        if identity is None:
            skipped += 1
            continue

        eps = compute_effective_permissions(identity, GROUP_POLICIES)

        for shadowed in detect_shadowed_grants(eps):
            finding = shadowed_grant_to_finding(shadowed, finding_type=FindingType.SHADOWED_GRANT)

            # finding.permission names the narrow (shadowed) actions, not
            # "*" -- simulation/scoring have to ask about the actual
            # recommendation this finding makes (removing the broad
            # grant it names), the same "*" removal candidate every AWS
            # simulation/scoring session already validated.
            broad_grant_candidate = Finding(
                identity_id=identity_id,
                finding_type=FindingType.SHADOWED_GRANT,
                permission="*",
                confidence=None,
                rationale="pipeline-internal candidate: remove the broad grant this finding names",
            )
            sim_result = simulate_tightened_policy(broad_grant_candidate, eps, dataset.activity)
            if sim_result.verifiable:
                record_simulation(would_break=bool(sim_result.would_break_observed_usage))
                finding.verified_safe = sim_result.would_break_observed_usage is False

            heuristic_score = score_heuristic(identity_id, "*", dataset.activity, dataset.identities)
            if heuristic_score.verifiable:
                finding.confidence = heuristic_score.confidence

            record_recommendation(finding.finding_type.value, finding.confidence)
            decisions.append(
                Decision(
                    finding,
                    sim_result,
                    heuristic_score,
                    narrow_grant_source=shadowed.narrow_grant_source,
                    broad_grant_source=shadowed.broad_grant_source,
                )
            )

    return decisions, skipped


def _run_gcp_pipeline(identity_ids: list[str]) -> tuple[list[Decision], int]:
    gcp_dataset = ingest_gcp_from_fixtures()
    identities = build_gcp_identities(
        gcp_dataset.bindings, gcp_dataset.service_accounts, gcp_dataset.roster, gcp_dataset.role_catalog
    )
    decisions: list[Decision] = []
    skipped = 0

    for identity_id in identity_ids:
        identity = identities.get(identity_id)
        if identity is None:
            skipped += 1
            continue

        eps = compute_gcp_effective_permissions(identity, gcp_dataset.all_project_ids, gcp_dataset.hierarchy_parents)

        for shadowed in detect_shadowed_bindings(eps, gcp_dataset.hierarchy_parents):
            finding = shadowed_grant_to_finding(shadowed, finding_type=FindingType.SHADOWED_BINDING)

            broad_binding_candidate = Finding(
                identity_id=identity_id,
                finding_type=FindingType.SHADOWED_BINDING,
                permission="*",
                confidence=None,
                rationale="pipeline-internal candidate: remove the broad binding this finding names",
            )
            sim_result = simulate_gcp_tightened_binding(
                broad_binding_candidate, eps, identity, gcp_dataset.activity, gcp_dataset.admin_tell_methods
            )
            if sim_result.verifiable:
                record_simulation(would_break=bool(sim_result.would_break_observed_usage))
                finding.verified_safe = sim_result.would_break_observed_usage is False

            heuristic_score = score_gcp_heuristic(
                identity, "*", gcp_dataset.activity, gcp_dataset.roster, gcp_dataset.bindings, gcp_dataset.admin_tell_methods
            )
            if heuristic_score.verifiable:
                finding.confidence = heuristic_score.confidence

            record_recommendation(finding.finding_type.value, finding.confidence)
            decisions.append(
                Decision(
                    finding,
                    sim_result,
                    heuristic_score,
                    narrow_grant_source=shadowed.narrow_grant_source,
                    broad_grant_source=shadowed.broad_grant_source,
                )
            )

        if identity.principal_type != "service_account":
            continue

        # Bounded, real candidate set: exactly the permissions this SA's
        # own bound role actually grants (compute_gcp_effective_
        # permissions()'s own output), not a scan of anything wider.
        for permission in sorted({p.action for p in eps.permissions}):
            finding = Finding(
                identity_id=identity_id,
                finding_type=FindingType.UNUSED_SERVICE_ACCOUNT_KEY,
                permission=permission,
                confidence=None,
                rationale=f"real per-permission usage check for service-account permission {permission!r}",
            )

            sim_result = simulate_gcp_tightened_binding(
                finding, eps, identity, gcp_dataset.activity, gcp_dataset.admin_tell_methods
            )
            if sim_result.verifiable:
                record_simulation(would_break=bool(sim_result.would_break_observed_usage))
                finding.verified_safe = sim_result.would_break_observed_usage is False

            heuristic_score = score_gcp_heuristic(
                identity, permission, gcp_dataset.activity, gcp_dataset.roster, gcp_dataset.bindings, gcp_dataset.admin_tell_methods
            )
            if heuristic_score.verifiable:
                finding.confidence = heuristic_score.confidence

            record_recommendation(finding.finding_type.value, finding.confidence)
            decisions.append(Decision(finding, sim_result, heuristic_score))

    return decisions, skipped


def run_pipeline(cloud: Cloud, identity_ids: list[str]) -> list[Finding]:
    """Runs the real chain for one cloud against the given identity_ids
    (real identity-fixtures keys -- employee_id for AWS/GCP humans, sa_id
    for GCP service accounts) and returns real Finding objects. Every
    real recommendation and simulation outcome along the way is recorded
    to Prometheus metrics (observability.metrics) and pushed to the
    shared Pushgateway once at the end of this call (best-effort, a
    no-op if CIEM_PUSHGATEWAY_URL is unset -- see this module's
    docstring for why AWS and GCP runs push under distinct job names).

    Every call also appends to the audit log (observability.audit).
    Unlike the metrics push, that is not best-effort: AuditWriteError
    propagates and nothing is returned."""
    if cloud == Cloud.AWS:
        run_cloud = _run_aws_pipeline
    elif cloud == Cloud.GCP:
        run_cloud = _run_gcp_pipeline
    else:
        raise ValueError(f"Unsupported cloud: {cloud!r}")

    identity_ids = list(identity_ids)
    requested = len(identity_ids)
    audit = AuditRun(cloud.value)
    audit.start(identities_requested=requested)
    try:
        decisions, skipped = run_cloud(identity_ids)
        for decision in decisions:
            audit.decision(decision)
    except AuditWriteError:
        raise
    except Exception as exc:
        try:
            audit.end(
                status="error",
                error_type=type(exc).__name__,
                identities_requested=requested,
                identities_evaluated=None,
                identities_skipped=None,
            )
        except AuditWriteError as audit_error:
            exc.add_note(f"the audit run_end record could not be written either: {audit_error}")
        raise
    audit.end(
        status="ok",
        identities_requested=requested,
        identities_evaluated=requested - skipped,
        identities_skipped=skipped,
    )

    push_metrics(job_name=f"ciem_engine_{cloud.value}")
    return [decision.finding for decision in decisions]
