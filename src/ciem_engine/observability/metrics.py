"""
metrics.py -- Prometheus metrics + best-effort Pushgateway push.
Non-negotiable #5: observability parity from the start, not bolted on
once scoring/simulation exist. Mirrors MIG's scripts/metrics.py pattern
(same push-replace-on-each-run semantics, same best-effort/non-blocking
push_metrics() design) for consistency across the portfolio.

The metric objects here are real and registered now, even though nothing
increments them yet -- scoring.py and simulate.py will call
record_recommendation()/record_simulation() once they exist, without
needing to touch this module. This is what "parity from the start" means
in practice: the instrumentation surface is decided now, alongside the
findings/scoring/simulation interfaces, not designed after the fact to
fit whatever those turn out to look like.
"""

import logging
import os

from prometheus_client import Counter, Histogram, REGISTRY, push_to_gateway

log = logging.getLogger("metrics")

RECOMMENDATIONS_GENERATED = Counter(
    "ciem_recommendations_generated_total",
    "Recommendations generated this run, by finding type",
    ["finding_type"],
)
RECOMMENDATION_CONFIDENCE = Histogram(
    "ciem_recommendation_confidence",
    "Confidence score distribution for generated recommendations (0.0-1.0)",
    buckets=[0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0],
)
SIMULATION_OUTCOMES = Counter(
    "ciem_simulation_outcomes_total",
    "Safe-simulation outcomes, by result -- simulated-safe rate is "
    "safe / (safe + would_break)",
    ["outcome"],  # "safe" | "would_break"
)
SCORING_DISAGREEMENTS = Counter(
    "ciem_scoring_disagreements_total",
    "Cases where the heuristic and Canvas model scores disagreed beyond "
    "threshold and were flagged for human review",
)


def record_recommendation(finding_type: str, confidence: float | None) -> None:
    RECOMMENDATIONS_GENERATED.labels(finding_type=finding_type).inc()
    if confidence is not None:
        RECOMMENDATION_CONFIDENCE.observe(confidence)


def record_simulation(would_break: bool) -> None:
    SIMULATION_OUTCOMES.labels(outcome="would_break" if would_break else "safe").inc()


def record_scoring_disagreement() -> None:
    SCORING_DISAGREEMENTS.inc()


def push_metrics(job_name: str = "ciem_engine") -> None:
    """Best-effort push to CIEM_PUSHGATEWAY_URL. No-op if unset. Never
    raises -- a metrics outage must not fail an engine run."""
    gateway = os.environ.get("CIEM_PUSHGATEWAY_URL")
    if not gateway:
        return
    try:
        push_to_gateway(gateway, job=job_name, registry=REGISTRY)
        log.info(f"Pushed metrics to Pushgateway at {gateway} (job={job_name})")
    except Exception as e:
        log.error(f"Failed to push metrics to Pushgateway (job={job_name}): {e}")
