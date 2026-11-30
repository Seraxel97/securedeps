"""Reparto 4, Vulnerabilità: Trivy (fs, solo DB già presente, mai rete) + elenco KEV opzionale.

Se Trivy o il suo database mancano il reparto risponde "non disponibile" con nota e zero riscontri.
"""

from __future__ import annotations

import json
import shutil

from app.luigi import config
from app.luigi.riscontri import Riscontro, Risultato

from ._util import comando, scansione_fallita

NOME = "vulnerabilita"
_GRAV = {"UNKNOWN": "info", "LOW": "bassa", "MEDIUM": "media", "HIGH": "alta", "CRITICAL": "critica"}
_LIVELLI = config.GRAVITA


def disponibile() -> bool:
    return shutil.which("trivy") is not None


def comando_scan(percorso) -> list[str]:
    # --skip-db-update: nessun accesso alla rete; senza DB locale trivy fallisce e il reparto non è disponibile
    return ["trivy", "fs", "--quiet", "--format", "json", "--scanners", "vuln", "--skip-db-update", str(percorso)]


def raccogli(percorso: str | None = None) -> dict:
    percorso = percorso or config.carica()["vulnerabilita"]["percorso"]
    p = comando(comando_scan(percorso), timeout=900)
    if p["stato"] == "errore":
        p = scansione_fallita("Trivy", p["nota"])
    return {"trivy": p}


def normalizza(grezzo: dict, base=None, cfg=None, kev_ids=frozenset()) -> Risultato:
    res = Risultato()
    p = grezzo.get("trivy")
    if not p or p["stato"] != "ok" or not p["testo"]:
        return res
    visti = set()
    for blocco in json.loads(p["testo"]).get("Results") or []:
        target = blocco.get("Target", "")
        for v in blocco.get("Vulnerabilities") or []:
            cve, pkg = v["VulnerabilityID"], v["PkgName"]
            ver = v.get("InstalledVersion", "?")
            # dedup per (manifest, pacchetto@versione, CVE): la stessa CVE su versioni/manifest
            # diversi sono riscontri distinti, non duplicati (monorepo, più requirements.txt)
            ogg = f"{target}|{pkg}@{ver}/{cve}"
            if ogg in visti:
                continue
            visti.add(ogg)
            grav = _GRAV.get(v.get("Severity", "UNKNOWN"), "info")
            kev = cve in kev_ids
            if kev:  # sfruttata attivamente: sale di un livello
                grav = _LIVELLI[min(_LIVELLI.index(grav) + 1, len(_LIVELLI) - 1)]
            det = f"installata {v.get('InstalledVersion', '?')}; corretta in {v.get('FixedVersion') or 'nessuna versione'}"
            fix = v.get("FixedVersion") or ""
            azione = (f"Aggiornare {pkg} a {fix}" if fix
                      else "Nessuna versione corretta: valutare mitigazione o rimozione")
            res.riscontri.append(Riscontro(
                NOME, "trivy.cve", ogg, grav, f"{'[KEV] ' if kev else ''}{pkg}: {cve} {v.get('Title', '')}".strip()[:120],
                det + ("; nel catalogo KEV" if kev else ""), "trivy", prova="trivy", cve=cve,
                pacchetto=pkg, versione_installata=v.get("InstalledVersion", "?"),
                versione_corretta=fix, azione=azione))
    res.metriche.append(("vulnerabilità", len(visti), "CVE"))
    return res
