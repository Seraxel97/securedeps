"""Test ermetici della misura di efficacia: scanner finti, nessuna rete o DB reale."""

import json
from pathlib import Path

from app.luigi import cli, efficacia

TRIVY_G = {
    "Results": [{"Vulnerabilities": [
        {"VulnerabilityID": "CVE-2019-19844", "PkgName": "Django"},
        {"VulnerabilityID": "CVE-2020-7471", "PkgName": "Django"},
        {"VulnerabilityID": "CVE-2019-14234", "PkgName": "Django"},
        {"VulnerabilityID": "CVE-2017-18342", "PkgName": "PyYAML"},
        {"VulnerabilityID": "CVE-2020-14343", "PkgName": "PyYAML"},
        {"VulnerabilityID": "CVE-2023-30861", "PkgName": "Flask"},
        {"VulnerabilityID": "CVE-2018-18074", "PkgName": "requests"},
        {"VulnerabilityID": "CVE-2099-0001", "PkgName": "Flask"},
    ]}],
}
TRIVY_NEG = {"Results": [{"Vulnerabilities": [
    {"VulnerabilityID": "CVE-2099-0003", "PkgName": "click"},
]}]}
GRYPE_G = {"matches": [
    {"artifact": {"name": "Django"}, "vulnerability": {"id": "CVE-2019-19844"}},
    {"artifact": {"name": "Django"}, "vulnerability": {"id": "CVE-2020-7471"}},
    {"artifact": {"name": "Django"}, "vulnerability": {"id": "CVE-2019-14234"}},
    {"artifact": {"name": "PyYAML"}, "vulnerability": {"id": "CVE-2017-18342"}},
    {"artifact": {"name": "Jinja2"}, "vulnerability": {"id": "CVE-2019-10906"}},
    {"artifact": {"name": "requests"}, "vulnerability": {"id": "CVE-2018-18074"}},
    {"artifact": {"name": "PyYAML"}, "vulnerability": {"id": "CVE-2099-0002"}},
]}
GRYPE_NEG = {"matches": []}


def _script(d: Path, nome: str, corpo: str) -> None:
    f = d / nome
    f.write_text(corpo, encoding="utf-8")
    f.chmod(0o755)


def _fake_trivy(d: Path) -> None:
    g, neg = json.dumps(TRIVY_G), json.dumps(TRIVY_NEG)
    _script(d, "trivy",
            "#!/bin/sh\n"
            'if [ "$1" = "--version" ]; then\n'
            "  printf 'Version: 9.9.9\\nVulnerability DB:\\n  Version: 2\\n  UpdatedAt: 2026-01-01 00:00:00\\n'\n"
            "  exit 0\n"
            "fi\n"
            'for a in "$@"; do target="$a"; done\n'
            'case "$target" in\n'
            "  */neg) printf '%s' '" + neg + "' ;;\n"
            "  *) printf '%s' '" + g + "' ;;\n"
            "esac\n")


def _fake_grype(d: Path) -> None:
    g, neg = json.dumps(GRYPE_G), json.dumps(GRYPE_NEG)
    _script(d, "grype",
            "#!/bin/sh\n"
            'if [ "$1" = "version" ]; then\n'
            "  printf 'Application: grype\\nVersion: 0.99.0\\nDatabase:\\n  Built: 2026-01-01T00:00:00Z\\n  Schema: v6\\n'\n"
            "  exit 0\n"
            "fi\n"
            'target=""\n'
            'for a in "$@"; do case "$a" in dir:*) target="${a#dir:}" ;; esac; done\n'
            'case "$target" in\n'
            "  */neg) printf '%s' '" + neg + "' ;;\n"
            "  *) printf '%s' '" + g + "' ;;\n"
            "esac\n")


def _solo(tmp_path: Path, monkeypatch, *strumenti: str) -> Path:
    d = tmp_path / "bin"
    d.mkdir()
    if "trivy" in strumenti:
        _fake_trivy(d)
    if "grype" in strumenti:
        _fake_grype(d)
    monkeypatch.setenv("PATH", str(d))
    return d


def test_misura_calcola_recall_mancate_accordo(tmp_path, monkeypatch):
    _solo(tmp_path, monkeypatch, "trivy", "grype")
    d = efficacia.misura()

    assert d["verita_di_base"]["n_cve"] == 8
    assert d["recall"]["trivy"]["recall"] == 7 / 8
    assert d["recall"]["trivy"]["mancate"] == ["CVE-2019-10906"]
    assert d["recall"]["grype"]["recall"] == 6 / 8
    assert d["recall"]["grype"]["mancate"] == ["CVE-2020-14343", "CVE-2023-30861"]

    a = d["accordo"]
    assert a["comune"] == ["CVE-2017-18342", "CVE-2018-18074", "CVE-2019-14234",
                           "CVE-2019-19844", "CVE-2020-7471"]
    assert a["solo_trivy"] == ["CVE-2020-14343", "CVE-2023-30861", "CVE-2099-0001"]
    assert a["solo_grype"] == ["CVE-2019-10906", "CVE-2099-0002"]

    assert "falsi_positivi_candidati" not in d  # metrica rimossa: FP richiede verifica manuale
    assert d["strumenti"]["trivy"]["versione"] == "9.9.9"
    assert d["strumenti"]["grype"]["versione"] == "0.99.0"


def test_cve_grype_legge_relatedvulnerabilities():
    # grype spesso identifica con GHSA-...: la CVE equivalente sta in relatedVulnerabilities
    doc = {"matches": [
        {"artifact": {"name": "django"}, "vulnerability": {"id": "GHSA-hmr4-m2h5-33qx"},
         "relatedVulnerabilities": [{"id": "CVE-2020-7471"}, {"id": "GHSA-altro"}]},
    ]}
    assert efficacia._cve_grype(json.dumps(doc)) == {"django": {"CVE-2020-7471"}}


def test_grype_assente_dichiara_e_non_crasha(tmp_path, monkeypatch):
    _solo(tmp_path, monkeypatch, "trivy")
    out = tmp_path / "eff"
    res = efficacia.genera(out)
    d = res["misura"]

    assert d["recall"]["trivy"]["disponibile"] is True
    assert d["recall"]["grype"]["disponibile"] is False
    assert d["recall"]["grype"]["recall"] is None
    assert d["accordo"]["disponibile"] is False
    assert (out / "efficacia.json").exists() and (out / "efficacia.html").exists()
    assert "non disponibile" in (out / "efficacia.html").read_text(encoding="utf-8")


def test_cli_efficacia_stampa_riepilogo_e_scrive_report(tmp_path, monkeypatch, capsys):
    _solo(tmp_path, monkeypatch, "trivy", "grype")
    out = tmp_path / "eff"
    assert cli.main(["efficacia", "--out", str(out)]) == 0

    testo = capsys.readouterr().out
    assert "Recall Trivy: 7/8" in testo
    assert "Recall grype: 6/8" in testo
    assert "CVE mancate: Trivy 1, grype 2" in testo
    assert "Differenze da verificare: 5" in testo
    assert str(out / "efficacia.json") in testo and str(out / "efficacia.html") in testo

    html = (out / "efficacia.html").read_text(encoding="utf-8")
    assert "Limiti" in html and "non esaustiva" in html.lower()
    assert "9.9.9" in html and "0.99.0" in html
    dati = json.loads((out / "efficacia.json").read_text(encoding="utf-8"))
    assert dati["recall"]["trivy"]["recall"] == 7 / 8
