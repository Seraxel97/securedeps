"""Esegue un reparto: raccolta -> prove -> normalizza -> riscontri/metriche -> esito."""

from __future__ import annotations

from pathlib import Path

from app.reparti import _util, carica

from . import archivio, prove, riscontri


def esegui(conn, radice: Path, cfg: dict, nome: str, versione: str = "1", percorso: str | None = None) -> dict:
    rep = carica(nome)
    eid = archivio.inizia(conn, nome, f"luigi esegui {nome}", versione=versione)
    if not rep.disponibile():
        nota = "reparto non disponibile su questa macchina"
        archivio.chiudi(conn, eid, "non_disponibile", nota)
        return {"reparto": nome, "esecuzione": eid, "esito": "non_disponibile", "parti": {}, "nota": nota}

    # Raccolta e normalizzazione in guardia: uno strumento che rompe (JSON malformato, output inatteso)
    # chiude l'esecuzione con esito "errore" e NON ferma "esegui tutti".
    try:
        grezzo = rep.raccogli(percorso) if percorso is not None else rep.raccogli()
        infos = {}
        for parte, p in grezzo.items():
            if p["stato"] == "ok":
                infos[parte] = prove.salva(conn, radice, eid, parte, p["testo"])
        non_viste = {k for k, p in grezzo.items() if p["stato"] != "ok"}
        if not infos:
            nota = "; ".join(f"{k}: {p['nota']}" for k, p in grezzo.items())
            archivio.chiudi(conn, eid, "non_disponibile", nota)
            return {"reparto": nome, "esecuzione": eid, "esito": "non_disponibile",
                    "parti": {k: p["stato"] for k, p in grezzo.items()}, "nota": nota}

        base = {}
        for parte in infos:
            t = archivio.prova_base(conn, nome, parte, eid, radice)
            if t is not None:
                base[parte] = t
        risultato = rep.normalizza(grezzo, base, cfg)
        for r in risultato.riscontri:
            r.prova_id, r.sha256 = infos[r.prova]
            r.versione = r.versione or _util.versione(r.strumento)
        # completa: tutte le parti viste; parziale: si risolve solo ciò che appartiene alle parti raccolte
        esito = "completa" if not non_viste else "parziale"
        ris = riscontri.applica(conn, eid, nome, risultato.riscontri, parti_non_viste=non_viste)
        archivio.salva_metriche(conn, eid, nome, risultato.metriche)
        nota = "; ".join(f"{k}: {grezzo[k]['stato']} ({grezzo[k]['nota']})" for k in sorted(non_viste))
    except Exception as e:  # noqa: BLE001 — boundary: un reparto rotto non deve fermare gli altri
        archivio.chiudi(conn, eid, "errore", f"{type(e).__name__}: {e}"[:300])
        return {"reparto": nome, "esecuzione": eid, "esito": "errore", "parti": {}}
    archivio.chiudi(conn, eid, esito, nota)
    res = {"reparto": nome, "esecuzione": eid, "esito": esito, "riscontri": ris,
           "parti": {k: p["stato"] for k, p in grezzo.items()}, "prove": len(infos)}
    if percorso is not None:
        res["dettaglio_riscontri"] = [{
            "gravita": r.gravita, "pacchetto": r.pacchetto or r.oggetto.split("/", 1)[0],
            "cve": r.cve or "", "versione_installata": r.versione_installata,
            "fix": r.versione_corretta, "azione": r.azione, "titolo": r.titolo,
        } for r in risultato.riscontri]
    return res
