"""Test di `securedeps scansiona`: percorso arbitrario, report JSON/HTML, versioni, casi limite."""

import json
import os
from pathlib import Path

from app.luigi import cli
from app.reparti import _util

TRIVY_JSON = json.dumps({
    "SchemaVersion": 2, "ArtifactName": "repo", "ArtifactType": "filesystem",
    "Results": [{"Target": "requirements.txt", "Class": "lang-pkgs", "Type": "pip", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2099-0001", "PkgName": "Flask", "InstalledVersion": "0.12.2",
         "FixedVersion": "1.0.0", "Severity": "HIGH", "Title": "esempio"},
        {"VulnerabilityID": "CVE-2099-0002", "PkgName": "Django", "InstalledVersion": "1.11.0",
         "Severity": "MEDIUM", "Title": "esempio senza fix"},
    ]}],
})


def _fake_trivy(tmp_path: Path) -> Path:
    """Trivy finto: risponde a --version e restituisce riscontri solo se il target ha requirements.txt."""
    d = tmp_path / "bin"
    d.mkdir()
    f = d / "trivy"
    f.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "--version" ]; then\n'
        "  printf 'Version: 9.9.9\\nVulnerability DB:\\n  Version: 2\\n  UpdatedAt: 2026-01-01 00:00:00\\n'\n"
        "  exit 0\n"
        "fi\n"
        'target=""\n'
        'for a in "$@"; do target="$a"; done\n'
        'if [ -f "$target/requirements.txt" ]; then\n'
        "  cat <<'EOF'\n" + TRIVY_JSON + "\nEOF\n"
        "else\n"
        "  printf '{\"Results\": []}\\n'\n"
        "fi\n", encoding="utf-8")
    f.chmod(0o755)
    return d


def _path_con(monkeypatch, bin_dir: Path) -> None:
    _util.versione.cache_clear()
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")


def _repo_con_dipendenze(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("Flask==0.12.2\nDjango==1.11.0\nPyYAML==3.12\n", encoding="utf-8")
    return repo


def test_scansiona_produce_report_json_con_riscontri(tmp_path, monkeypatch, capsys):
    _path_con(monkeypatch, _fake_trivy(tmp_path))
    repo, out = _repo_con_dipendenze(tmp_path), tmp_path / "scan"
    assert cli.main(["scansiona", str(repo), "--out", str(out)]) == 0

    dati = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert dati["riepilogo"]["totale"] > 0 and dati["scansione"]["percorso"] == repo.name
    assert dati["riscontri"] and all({"pacchetto", "cve", "gravita", "fix"} <= set(r) for r in dati["riscontri"])
    assert any(r["fix"] for r in dati["riscontri"])
    assert any("Nessuna versione corretta" in r["azione"] for r in dati["riscontri"])
    html = (out / "report.html").read_text(encoding="utf-8")
    report_json = json.dumps(dati)
    for contenuto in (report_json, html):
        assert str(repo.resolve()) not in contenuto and "/home/" not in contenuto
    assert "<target>" in report_json
    assert ("<target>" in html or "&lt;target&gt;" in html) and repo.name in html
    testo = capsys.readouterr().out
    assert str(repo.resolve()) in testo and str(out / "report.json") in testo


def test_report_html_ha_intestazione_versioni(tmp_path, monkeypatch):
    _path_con(monkeypatch, _fake_trivy(tmp_path))
    repo, out = _repo_con_dipendenze(tmp_path), tmp_path / "scan"
    assert cli.main(["scansiona", str(repo), "--out", str(out)]) == 0

    html = (out / "report.html").read_text(encoding="utf-8")
    assert "9.9.9" in html and "2026-01-01" in html and "Version: 2" in html
    assert "Dati della scansione" in html and "Azione consigliata" in html
    # raggruppamento per pacchetto, con conteggio delle CVE
    assert "Django 1.11.0 — 1 CVE" in html and "Flask 0.12.2 — 1 CVE" in html


def test_cartella_senza_dipendenze_zero_riscontri(tmp_path, monkeypatch):
    _path_con(monkeypatch, _fake_trivy(tmp_path))
    vuota, out = tmp_path / "vuota", tmp_path / "scan"
    vuota.mkdir()
    assert cli.main(["scansiona", str(vuota), "--out", str(out)]) == 0

    dati = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert dati["riepilogo"]["totale"] == 0 and dati["riscontri"] == []
    assert (out / "report.html").exists()


def test_trivy_assente_avvisa_senza_crash(tmp_path, monkeypatch, capsys):
    _util.versione.cache_clear()
    vuoto = tmp_path / "bin"
    vuoto.mkdir()
    monkeypatch.setenv("PATH", str(vuoto))
    repo, out = _repo_con_dipendenze(tmp_path), tmp_path / "scan"
    assert cli.main(["scansiona", str(repo), "--out", str(out)]) == 0

    dati = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert dati["riepilogo"]["totale"] == 0 and dati["scansione"]["trivy"]["disponibile"] is False
    assert "non installato" in capsys.readouterr().out.lower()
    assert (out / "report.html").exists()


def test_trivy_senza_db_avvisa_senza_crash(tmp_path, monkeypatch, capsys):
    _util.versione.cache_clear()
    d = tmp_path / "bin"
    d.mkdir()
    f = d / "trivy"
    f.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "--version" ]; then\n'
        "  printf 'Version: 9.9.9\\nVulnerability DB:\\n  Version: 2\\n  UpdatedAt: 2026-01-01 00:00:00\\n'\n"
        "  exit 0\n"
        "fi\n"
        "echo 'db not found' >&2\n"
        "exit 1\n", encoding="utf-8")
    f.chmod(0o755)
    monkeypatch.setenv("PATH", f"{d}:{os.environ['PATH']}")
    repo, out = _repo_con_dipendenze(tmp_path), tmp_path / "scan"
    assert cli.main(["scansiona", str(repo), "--out", str(out)]) == 0

    dati = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert dati["riepilogo"]["totale"] == 0 and dati["scansione"]["trivy"]["disponibile"] is True
    assert "database" in capsys.readouterr().out.lower()
    assert (out / "report.html").exists()
