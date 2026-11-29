# Case study — Automated dependency security check-up with a CI gate

**What:** a read-only, reproducible check-up of a project's dependencies (known CVEs), a CycloneDX
SBOM, and a committed-secret scan — plus a CI gate that blocks a pull request when it introduces
high-severity vulnerabilities or a leaked secret.

## The problem
A small codebase accumulates outdated dependencies and, occasionally, a secret committed by
mistake. Nobody notices until it matters. The team wants an objective, repeatable signal on every
change — not a one-off manual audit.

## The method
A single command scans a repository and produces a report (JSON + readable HTML):
- **Vulnerabilities:** Trivy against its local DB (offline, pinned version → reproducible).
- **SBOM:** CycloneDX via Syft.
- **Secrets:** Gitleaks, with values always redacted — the secret itself never enters the report.
- **Cross-check (quality):** a separate measurement compares two scanners (Trivy and grype) against
  a curated set of known CVEs, reporting recall and agreement — so the detection is *measured*, not
  assumed. The two tools share advisory sources, so agreement is consistency, not fully independent
  confirmation; the curated set was selected partly with Trivy.
- **CI gate:** a second command reads the report and fails the build above a configurable severity
  threshold, or when a secret is found.

## Results (real numbers, reproducible)
On a demo project, before vs. after updating dependencies and removing a committed secret:

| Metric                    | Before | After |
|---------------------------|:------:|:-----:|
| Critical                  | 6      | 0     |
| High                      | 16     | 0     |
| Medium                    | 20     | 0     |
| Low                       | 6      | 2     |
| **Total vulnerabilities** | **48** | **2** |
| Committed secrets         | 1      | 0     |
| CI gate (threshold: high) | **fails** | **passes** |

Detection quality on the vulnerability check (8 known CVEs across 5 Python packages): Trivy 8/8 and
grype 8/8 recall, full agreement on that set. The two tools share advisory sources, so this is
consistency between tools rather than a fully independent confirmation.

## Honesty and limits
- The "after" state still shows 2 low-severity findings; we report them rather than claim a clean
  zero. Even recent dependency versions acquire new CVEs over time — which is exactly why the scan
  runs on every change, not once.
- The secret scan inspects the files **present** in the working tree, not the full git history: a
  secret added and later removed in an earlier commit is not caught by this check.
- Dependency-level and read-only: this is **not** a penetration test, **not** a full application
  audit, and **not** a certification. Results depend on the vulnerability-database date recorded in
  the report. Precision/false-positives require manual adjudication and are not claimed automatically.

## Reproducibility
Every report records the exact tool and database versions and the commands used. Anyone can re-run
the two commands and obtain the same numbers, given the same scanner databases.
