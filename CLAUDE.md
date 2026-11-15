# ciem-engine

Least-privilege recommendation engine for cloud IAM. Computes effective
permissions per identity (union of every attached policy + every group
membership, not single-policy evaluation), compares against real activity,
and produces confidence-scored, safely-simulated recommendations for
tightening access. Platform sibling to `multicloud-identity-governance`, not
a module inside it. See `README.md` for the full project description and
`docs/ARCHITECTURE.md` for the real technical design.

## Operating norms

- **Every session that changes code must update `BUILD_LOG.md`,
  `docs/ARCHITECTURE.md`, and `README.md` together before being
  considered closed — not `BUILD_LOG.md` alone.** This is corrective,
  responding to two real recurrences across this portfolio, not a
  generic best-practice reminder: `zero-trust-mcp`'s `README.md` read
  "`docs/ARCHITECTURE.md` (once it exists)" for 6 consecutive sessions
  despite that file being a real, 708-line doc since session 1 — never
  caught until a dedicated status-review session flagged it on
  2026-09-17. Separately, `multicloud-identity-governance`'s ADR-008 was
  referenced by name across that codebase (`shared_lake_export.tf`,
  `s3_ingest.py`, `config.py`, `BUILD_LOG.md`) starting 2026-08-22 but
  was never actually written until a commit in `multicloud-identity-governance` reconstructed it
  retroactively three days later, from git history and Terraform rather
  than from memory of the decision at the time it was made. A code
  change with an out-of-sync `README.md` or `docs/ARCHITECTURE.md` is
  not a closed session.
