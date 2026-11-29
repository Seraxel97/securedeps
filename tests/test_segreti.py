"""Test ermetici della scansione segreti: gitleaks finto, nessuna rete; il segreto non deve mai comparire."""

import json
from pathlib import Path

from app.luigi import cli

FINDINGS = json.dumps([
    {"RuleID": "aws-access-key", "Description": "AWS Key", "File": "config.py",
     "StartLine": 3, "Secret": "REDACTED"},
    {"RuleID": "github-token", "Description": "GitHub Token", "File": "app.js",
     "StartLine": 10, "Secret": "REDACTED"},
])


def _fake_gitleaks(d: Path) -> None:
    f = d / "gitleaks"
    f.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "version" ]; then echo "8.99.0"; exit 0; fi\n'
        'out=""\n'
        'while [ $# -gt 0 ]; do if [ "$1" = "-r" ]; then out="$2"; fi; shift; done\n'
        "printf '%s' '" + FINDINGS + "' > \"$out\"\n"
        "exit 1\n",  # gitleaks esce 1 quando trova segreti
        encoding="utf-8")
    f.chmod(0o755)


def _repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    r.mkdir()
    (r / "config.py").write_text("x = 1\n", encoding="utf-8")
    return r


def test_segreti_nel_report_senza_valori(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _fake_gitleaks(bindir)
    monkeypatch.setenv("PATH", str(bindir))  # solo gitleaks: trivy/syft assenti
    repo, out = _repo(tmp_path), tmp_path / "out"
    assert cli.main(["scansiona", str(repo), "--out", str(out)]) == 0

    testo_json = (out / "report.json").read_text(encoding="utf-8")
    testo_html = (out / "report.html").read_text(encoding="utf-8")
    dati = json.loads(testo_json)
    seg = dati["scansione"]["segreti"]
    assert seg["disponibile"] is True and seg["trovati"] == 2
    regole = {r["regola"] for r in seg["reperti"]}
    assert regole == {"aws-access-key", "github-token"}
    assert all({"regola", "file", "riga"} == set(r) for r in seg["reperti"])  # SOLO questi campi
    # il valore del segreto non deve comparire da nessuna parte
    assert "REDACTED" not in testo_json and "REDACTED" not in testo_html
    assert "Secret" not in testo_json
    # il file intermedio di gitleaks è stato rimosso
    assert not (out / "gitleaks.json").exists()


def test_gitleaks_assente_non_crasha(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    monkeypatch.setenv("PATH", str(bindir))  # nessuno strumento
    repo, out = _repo(tmp_path), tmp_path / "out"
    assert cli.main(["scansiona", str(repo), "--out", str(out)]) == 0
    dati = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert dati["scansione"]["segreti"]["disponibile"] is False
    assert (out / "report.html").exists()
