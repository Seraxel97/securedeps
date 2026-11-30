"""Regressione: la stessa CVE su versioni/manifest diversi dello stesso pacchetto
NON va deduplicata (altrimenti i conteggi mentono e una versione vulnerabile sembra corretta)."""

import json

from app.reparti import vulnerabilita


def _grezzo(results):
    return {"trivy": {"stato": "ok", "testo": json.dumps({"Results": results})}}


def test_stessa_cve_versioni_diverse_sono_due_riscontri():
    results = [
        {"Target": "a/requirements.txt", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2020-0001", "PkgName": "django",
             "InstalledVersion": "1.11.0", "Severity": "HIGH", "FixedVersion": "1.11.23"}]},
        {"Target": "b/requirements.txt", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2020-0001", "PkgName": "django",
             "InstalledVersion": "2.0.0", "Severity": "HIGH", "FixedVersion": "2.0.9"}]},
    ]
    res = vulnerabilita.normalizza(_grezzo(results))
    assert len(res.riscontri) == 2
    versioni = {r.versione_installata for r in res.riscontri}
    assert versioni == {"1.11.0", "2.0.0"}


def test_duplicato_vero_viene_deduplicato():
    # stesso target, stessa versione, stessa CVE ripetuta: un solo riscontro
    v = {"VulnerabilityID": "CVE-2020-0002", "PkgName": "flask",
         "InstalledVersion": "1.0.0", "Severity": "MEDIUM", "FixedVersion": "1.0.1"}
    results = [{"Target": "requirements.txt", "Vulnerabilities": [v, dict(v)]}]
    res = vulnerabilita.normalizza(_grezzo(results))
    assert len(res.riscontri) == 1
