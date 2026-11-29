"""Test del gate CI: legge un report.json e decide il codice di uscita (1 = blocca)."""

import json
from pathlib import Path

from app.luigi import cli


def _report(tmp_path: Path, riepilogo: dict, segreti: int = 0,
            trivy_ok: bool = True, segreti_ok: bool = True) -> Path:
    d = {"riepilogo": riepilogo,
         "scansione": {"trivy": {"disponibile": trivy_ok},
                       "segreti": {"disponibile": segreti_ok, "trovati": segreti}}}
    f = tmp_path / "report.json"
    f.write_text(json.dumps(d), encoding="utf-8")
    return f


def test_gate_fallisce_sopra_soglia(tmp_path):
    f = _report(tmp_path, {"critica": 1, "alta": 0, "media": 5, "bassa": 0, "info": 0})
    assert cli.main(["gate", "--report", str(f), "--soglia", "alta"]) == 1


def test_gate_ok_sotto_soglia(tmp_path):
    # media e bassa sono sotto 'alta' -> non bloccano
    f = _report(tmp_path, {"critica": 0, "alta": 0, "media": 3, "bassa": 1, "info": 0})
    assert cli.main(["gate", "--report", str(f), "--soglia", "alta"]) == 0


def test_gate_blocca_su_segreti(tmp_path):
    f = _report(tmp_path, {"critica": 0, "alta": 0, "media": 0, "bassa": 0, "info": 0}, segreti=2)
    assert cli.main(["gate", "--report", str(f), "--soglia", "critica"]) == 1
    assert cli.main(["gate", "--report", str(f), "--soglia", "critica", "--ignora-segreti"]) == 0


def test_gate_report_mancante(tmp_path):
    assert cli.main(["gate", "--report", str(tmp_path / "nope.json"), "--soglia", "alta"]) == 2


def test_gate_fail_closed_se_trivy_non_disponibile(tmp_path):
    # B2: un gate che "passa" quando la scansione non è stata fatta dà falsa sicurezza -> exit 2
    f = _report(tmp_path, {"critica": 0, "alta": 0, "media": 0, "bassa": 0, "info": 0}, trivy_ok=False)
    assert cli.main(["gate", "--report", str(f), "--soglia", "alta"]) == 2


def test_gate_fail_closed_se_segreti_non_valutati(tmp_path):
    f = _report(tmp_path, {"critica": 0, "alta": 0, "media": 0, "bassa": 0, "info": 0}, segreti_ok=False)
    assert cli.main(["gate", "--report", str(f), "--soglia", "alta"]) == 2
    # con --ignora-segreti invece procede (0 vuln sopra soglia -> ok)
    assert cli.main(["gate", "--report", str(f), "--soglia", "alta", "--ignora-segreti"]) == 0


def test_gate_riepilogo_mancante(tmp_path):
    f = tmp_path / "r.json"
    f.write_text(json.dumps({"scansione": {"trivy": {"disponibile": True}}}), encoding="utf-8")
    assert cli.main(["gate", "--report", str(f), "--soglia", "alta"]) == 2
