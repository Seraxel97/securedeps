"""Test della SBOM CycloneDX generata con syft durante `securedeps scansiona`."""

import json
from pathlib import Path

from app.luigi import cli
from app.reparti import _util

SBOM = json.dumps({
    "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
    "components": [
        {"type": "library", "name": "Flask", "version": "0.12.2"},
        {"type": "library", "name": "Django", "version": "1.11.0"},
    ],
})

TRIVY = ("#!/bin/sh\n"
         'if [ "$1" = "--version" ]; then\n'
         "  printf 'Version: 9.9.9\\nVulnerability DB:\\n  Version: 2\\n  UpdatedAt: 2026-01-01 00:00:00\\n'\n"
         "  exit 0\n"
         "fi\n"
         "printf '{\"Results\": []}\\n'\n")

SYFT = ("#!/bin/sh\n"
        'if [ "$1" = "version" ]; then\n'
        "  printf 'Version: 1.2.3\\n'\n"
        "  exit 0\n"
        "fi\n"
        "printf '%s\\n' '" + SBOM + "'\n")


def _script(d: Path, nome: str, corpo: str) -> None:
    f = d / nome
    f.write_text(corpo, encoding="utf-8")
    f.chmod(0o755)


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("Flask==0.12.2\nDjango==1.11.0\n", encoding="utf-8")
    return repo


def _solo(tmp_path: Path, monkeypatch, *strumenti: str) -> Path:
    """PATH limitato a una cartella con i soli strumenti indicati (niente syft di sistema)."""
    _util.versione.cache_clear()
    d = tmp_path / "bin"
    d.mkdir()
    if "trivy" in strumenti:
        _script(d, "trivy", TRIVY)
    if "syft" in strumenti:
        _script(d, "syft", SYFT)
    monkeypatch.setenv("PATH", str(d))
    return d


def test_syft_genera_sbom_e_report(tmp_path, monkeypatch, capsys):
    _solo(tmp_path, monkeypatch, "trivy", "syft")
    repo, out = _repo(tmp_path), tmp_path / "scan"
    assert cli.main(["scansiona", str(repo), "--out", str(out)]) == 0

    sbom_f = out / "sbom.cyclonedx.json"
    assert sbom_f.exists()
    doc = json.loads(sbom_f.read_text(encoding="utf-8"))
    assert doc["bomFormat"] == "CycloneDX" and len(doc["components"]) == 2

    dati = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert dati["scansione"]["sbom"]["versione"] == "1.2.3"
    assert dati["scansione"]["sbom"]["componenti"] == 2
    assert dati["scansione"]["sbom"]["file"] == sbom_f.name

    html = (out / "report.html").read_text(encoding="utf-8")
    assert "1.2.3" in html and "2 componenti" in html and sbom_f.name in html
    assert str(sbom_f) not in html
    assert str(sbom_f) in capsys.readouterr().out


def test_syft_assente_nessuna_sbom_senza_crash(tmp_path, monkeypatch):
    _solo(tmp_path, monkeypatch, "trivy")
    repo, out = _repo(tmp_path), tmp_path / "scan"
    assert cli.main(["scansiona", str(repo), "--out", str(out)]) == 0

    assert not (out / "sbom.cyclonedx.json").exists()
    dati = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert dati["scansione"]["sbom"]["disponibile"] is False
    assert "SBOM non generata: syft non disponibile" in dati["scansione"]["sbom"]["nota"]
    html = (out / "report.html").read_text(encoding="utf-8")
    assert "SBOM non generata: syft non disponibile" in html
