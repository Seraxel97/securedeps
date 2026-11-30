"""Misconfigurazioni IaC/container: `trivy config` (policy Apache-2.0 incluse, offline, sola lettura)."""

from __future__ import annotations

import json
import shutil

from app.luigi.riscontri import Riscontro, Risultato

from ._util import comando, scansione_fallita

NOME = "configurazione"
_GRAV = {"UNKNOWN": "info", "LOW": "bassa", "MEDIUM": "media", "HIGH": "alta", "CRITICAL": "critica"}


def disponibile() -> bool:
    return shutil.which("trivy") is not None


def comando_scan(percorso) -> list[str]:
    # --skip-check-update: nessun accesso alla rete (in `config` sostituisce --skip-db-update)
    return ["trivy", "config", "--quiet", "--format", "json", "--skip-check-update", str(percorso)]


def raccogli(percorso) -> dict:
    p = comando(comando_scan(percorso), timeout=600)
    if p["stato"] == "errore":
        p = scansione_fallita("Trivy config", p["nota"])
    return {"trivy": p}


def normalizza(grezzo: dict) -> Risultato:
    res = Risultato()
    p = grezzo.get("trivy")
    if not p or p["stato"] != "ok" or not p["testo"]:
        return res
    visti = set()
    for blocco in json.loads(p["testo"]).get("Results") or []:
        target = blocco.get("Target", "")
        for m in blocco.get("Misconfigurations") or []:
            mid = m.get("AVDID") or m.get("ID", "")
            ogg = f"{target}|{mid}"
            if ogg in visti:  # dedup per (target, ID)
                continue
            visti.add(ogg)
            fix = m.get("Resolution", "")
            det = " ".join(x for x in (m.get("Description", ""), fix) if x)
            res.riscontri.append(Riscontro(
                NOME, "trivy.misconfig", ogg, _GRAV.get(m.get("Severity", "UNKNOWN"), "info"),
                (m.get("Title") or mid)[:120], det, "trivy", prova="trivy", azione=fix))
    res.metriche.append(("misconfigurazioni", len(visti), "regole"))
    return res
