# Demo: vulnerable → fixed (reproducible)

Two tiny projects with the **same shape**, one with outdated dependencies and a committed
secret, one updated. Run SecureDeps on each and compare. Numbers below are real (Trivy DB of
2026-11-29); re-run the two commands to reproduce.

```sh
python -m app.luigi scansiona esempi/demo-dipendenze/vulnerabile --out out-vuln
python -m app.luigi scansiona esempi/demo-dipendenze/corretto    --out out-fix
```

## Results

| Metric                     | `vulnerabile` | `corretto` |
|----------------------------|:------------:|:----------:|
| Critical                   | 6            | 0          |
| High                       | 16           | 0          |
| Medium                     | 20           | 0          |
| Low                        | 6            | 2          |
| **Total vulnerabilities**  | **48**       | **2**      |
| Committed secrets          | 1            | 0          |

## Gate in CI

```sh
python -m app.luigi gate --report out-vuln/report.json --soglia alta  # exit 1 (blocks the pipeline)
python -m app.luigi gate --report out-fix/report.json  --soglia alta  # exit 0 (passes)
```

## Honest notes

- The fixed project still shows **2 low-severity** findings — we do **not** fake a clean zero.
- `corretto` first used dependency versions that were "recent" but **already had newer 2026 CVEs**
  (e.g. Django 5.2.8 → still 6 high CVEs); SecureDeps named the exact fix versions, so we bumped to
  Django 6.0.8. Lesson: pinning once is not enough — new CVEs appear, which is why the scan belongs
  in CI and runs on every change.
- A **fake** token committed in `.env` (clearly labelled, never a valid credential) is detected;
  its value is **never** written into the report. It keeps a valid token *shape* on purpose, so the
  secret scanner really flags it — GitHub push protection may warn about it for the same reason.
