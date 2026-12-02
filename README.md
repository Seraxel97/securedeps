# SecureDeps — read-only dependency security check-up

[![Latest release](https://img.shields.io/github/v/release/Seraxel97/securedeps)](https://github.com/Seraxel97/securedeps/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
![Read-only](https://img.shields.io/badge/scan-read--only-brightgreen)

SecureDeps scans a code folder or repository for **known vulnerabilities in its dependencies**,
generates a **CycloneDX SBOM**, scans for **committed secrets** (values always redacted), flags
**IaC/container misconfigurations** (Dockerfile, Compose, Terraform, Kubernetes), and
produces a **reproducible report** (JSON + human-readable HTML). It also includes a **CI gate**
that fails a build above a severity threshold or on a secret, and a quality measurement that
cross-checks two scanners (which share advisory sources).

It is **read-only**: it never modifies, installs, or exploits anything. It is a dependency
check-up and reporting tool — not a penetration test, not a full application audit, not a
certification. See **Limits** below.

## What it gives you

- `scansiona <path>` — scan a folder/repo → `report.json` + `report.html` with, per finding:
  severity, package, installed version, **fixed version**, and a recommended action.
  Trivy and vulnerability-DB versions are recorded in the report for **reproducibility**.
- A **CycloneDX SBOM** (`sbom.cyclonedx.json`) of the scanned project.
- A **committed-secret scan** (Gitleaks): the report lists rule/file/line only — the secret value
  is **never** written anywhere in the report.
- An **IaC/container misconfiguration scan** (`trivy config`): Dockerfile, Docker Compose,
  Terraform and Kubernetes, reported in a separate section with severity, file and the suggested
  fix. It relies on Trivy's bundled policies — it is a check-up, **not a compliance audit**.
- `gate` — a CI command that reads the report and **exits non-zero** above a severity threshold you
  choose, or when a secret is found. It fails *closed*: if the scan did not actually run, the gate
  errors (exit 2) instead of passing.
- `efficacia` — a measured quality check: **recall** of two scanners (Trivy and grype) against a
  curated set of known CVEs, plus their **agreement**. The two tools share advisory sources, so
  agreement is consistency, not fully independent confirmation. Precision/false-positives are *not*
  claimed automatically (see Limits).

## Requirements

- Python 3.11+ (standard library only; no extra Python packages needed).
- External scanners on `PATH`:
  - **Trivy** — https://github.com/aquasecurity/trivy (required for scanning)
  - **grype** — https://github.com/anchore/grype (required for `efficacia`)
  - **syft** — https://github.com/anchore/syft (optional, for the SBOM)
  - **gitleaks** — https://github.com/gitleaks/gitleaks (optional, for the secret scan)
- Install each from its official release (download the release tarball, verify the published
  SHA-256 checksum, extract the binary to a directory on your `PATH`). On first use, update the
  scanner databases once: `trivy fs --download-db-only` and `grype db update`.

## Quickstart (under 15 minutes)

```sh
# 1. get the code
git clone <repo-url> securedeps && cd securedeps

# 2. scan any project and open the report
python -m app.luigi scansiona /path/to/your/project --out ./out
#   -> ./out/report.html, ./out/report.json, ./out/sbom.cyclonedx.json
#   (./out/.lavoro/ = file di lavoro con percorsi della macchina: NON consegnarlo)
xdg-open ./out/report.html   # or open it in a browser

# 3. gate the result in CI (exit 1 above the threshold or on a secret; exit 2 if the scan is invalid)
python -m app.luigi gate --report ./out/report.json --soglia alta

# 4. (optional) measure detection quality: Trivy vs grype on known CVEs
python -m app.luigi efficacia --out ./out-eff
#   -> ./out-eff/efficacia.html, ./out-eff/efficacia.json
```

**Delivery:** give the customer the root of the `--out` folder only (`report.html`, `report.json`,
`sbom.cyclonedx.json`). The hidden `.lavoro/` subfolder holds raw scanner output and the working
database, which contain absolute paths of the machine: keep it internal.

See `esempi/github-actions-security.yml` for a ready-to-adapt GitHub Actions workflow.

A scan uses no network access: Trivy runs with `--skip-db-update`, Syft's and grype's update
checks are disabled, and Gitleaks works offline — only the pre-downloaded local databases are read.

## Run with Docker (no local tools needed)

You don't have to install Trivy, Syft or Gitleaks yourself: the image bundles them, with the
vulnerability database baked in so the scan runs offline.

```sh
# build once
docker build -t securedeps .

# scan a project: mount it read-only at /work, write the report to ./out
docker run --rm -v "$PWD":/work:ro -v "$PWD/out":/out securedeps scansiona /work --out /out

# gate the result in CI: exits non-zero above a severity threshold or on a secret
docker run --rm -v "$PWD/out":/out securedeps gate --report /out/report.json --soglia alta
```

The container runs as a non-root user and performs a **read-only** check-up. The image covers the
`scansiona` and `gate` flow (Trivy for CVEs and misconfigurations, Syft for the SBOM, Gitleaks for
secrets); the `efficacia` command additionally needs grype and is meant for local development, so
it is not included in the image to keep it small.

## Use as a GitHub Action

The repository ships an `action.yml`, so you can run the check-up in CI with one step — no manual
scanner install. Add it to a workflow in the repository you want to protect:

```yaml
name: Security check-up
on: [push, pull_request]
jobs:
  securedeps:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: scan
        uses: Seraxel97/securedeps@v1
        with:
          path: .
          soglia: alta            # info | bassa | media | alta | critica
          fail-on-findings: true  # fail the build above the threshold or on a secret
      - if: always()
        uses: actions/upload-artifact@v4
        with:
          name: securedeps-report
          path: ${{ steps.scan.outputs.report-dir }}   # use the output, not a hard-coded path
```

The action runs as a non-root user, so GitHub's workspace (owned by a different uid) is not writable
by it; the report is therefore written under the job's persistent `$HOME` and its location is
exposed as the **`report-dir`** output. Always upload from `${{ steps.<id>.outputs.report-dir }}`
(the action also exposes `report-json` and `report-html`). `v1` builds the image from the Dockerfile
on first use; once the image is published to a registry, the action can point at it to start faster.

## Reproducibility

Every report records the exact tool versions, database version/date, and the commands used.
Re-running against the same databases yields the same result. The `efficacia` ground truth is a
curated, versioned list of confirmed CVEs, so its numbers can be independently reproduced.

## Limits (read this)

- **Dependency-level only.** It checks declared/known dependencies. It does **not** test running
  services, authentication, business logic, configuration, or infrastructure.
- **Not a penetration test, not a certification, not a guarantee of security.**
- **DB-date dependent.** Results reflect the vulnerability databases at the time of the scan; a
  different database date can change them.
- **Secret scan = working-tree only.** It inspects the files present in the folder, not the full
  git history: a secret added and later removed in an earlier commit is not caught.
- **`efficacia` measures recall** on a curated, non-exhaustive set of known CVEs, and the
  agreement between two scanners. **Precision and false positives are not computed automatically**
  — they would require manual adjudication of each reported CVE against an exhaustive ground truth.
- Absence of findings in an area that was not scanned never means that area is secure.

## License

Apache-2.0 — see `LICENSE` and `NOTICE`.
