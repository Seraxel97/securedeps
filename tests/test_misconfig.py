"""Test ermetici del reparto misconfigurazioni: JSON Trivy sintetico, nessuna rete."""

import json

from app.luigi import rapporto, scansione
from app.reparti import configurazione


def _mc(id_, sev="HIGH"):
    return {"ID": id_, "AVDID": f"AVD-{id_}", "Title": "Gira come root", "Description": "Descrizione.",
            "Resolution": "Aggiungere USER", "Severity": sev}


def _grezzo(*blocchi):
    return {"trivy": {"stato": "ok", "nota": "",
                      "testo": json.dumps({"Results": [{"Target": t, "Misconfigurations": m} for t, m in blocchi]})}}


def test_normalizza_alta():
    res = configurazione.normalizza(_grezzo(("Dockerfile", [_mc("DS002"), _mc("DS002")])))
    assert len(res.riscontri) == 1  # dedup
    r = res.riscontri[0]
    assert (r.reparto, r.regola, r.gravita) == ("configurazione", "trivy.misconfig", "alta")
    assert r.oggetto == "Dockerfile|AVD-DS002" and r.azione == "Aggiungere USER"
    assert "Descrizione." in r.dettaglio and r.pacchetto == ""


def test_stesso_id_target_diversi():
    res = configurazione.normalizza(_grezzo(("a/Dockerfile", [_mc("DS002")]), ("b/Dockerfile", [_mc("DS002")])))
    assert len(res.riscontri) == 2


def test_comando_offline():
    assert "--skip-check-update" in configurazione.comando_scan("x")


def _dati(tmp, mc):
    return {"scansione": {"percorso": str(tmp / "repo"), "data": "d", "comandi": [],
                          "trivy": {"versione": "", "db": "", "disponibile": True}, "sbom": {}, "segreti": {},
                          "misconfigurazioni": mc, "nota": ""},
            "riepilogo": {"totale": 0}, "riscontri": []}


def test_report_sezione_senza_path_assoluti(tmp_path):
    mc = {"disponibile": True, "totale": 1, "riepilogo": {"alta": 1},
          "riscontri": [{"gravita": "alta", "id": "AVD-DS002", "titolo": "Gira come root",
                         "file": f"{tmp_path}/repo/Dockerfile", "azione": "Aggiungere USER"}]}
    j, h = rapporto.genera_scansione(_dati(tmp_path, mc), tmp_path / "out")
    for f in (j, h):
        t = f.read_text(encoding="utf-8")
        assert "AVD-DS002" in t and str(tmp_path) not in t
    assert "Misconfigurazioni (IaC/container)" in h.read_text(encoding="utf-8")
    assert json.loads(j.read_text())["scansione"]["misconfigurazioni"]["totale"] == 1


def test_report_non_valutate(tmp_path):
    mc = {"disponibile": False, "nota": "misconfigurazioni non valutate: Trivy non disponibile"}
    _, h = rapporto.genera_scansione(_dati(tmp_path, mc), tmp_path / "out")
    assert "non valutate" in h.read_text(encoding="utf-8")


def test_gate_blocca_misconfig_opzionale(tmp_path):
    d = _dati(tmp_path, {"disponibile": True, "totale": 1, "riepilogo": {"alta": 1}, "riscontri": []})
    d["scansione"]["segreti"] = {"disponibile": True}
    f = tmp_path / "r.json"
    f.write_text(json.dumps(d), encoding="utf-8")
    assert not scansione.valuta_gate(str(f))["supera"]
    assert scansione.valuta_gate(str(f), blocca_misconfig=True)["supera"]
