"""Scansione di vulnerabilità di una cartella/repo qualsiasi, con report riproducibile."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
from datetime import datetime
from pathlib import Path

from app.reparti import _util, configurazione, vulnerabilita

from . import archivio, config, esecutore, rapporto


def _versione_syft() -> str:
    """Versione di syft letta da `syft version` (sola lettura); "" se assente/ignota."""
    p = _util.comando(["syft", "version"], timeout=10)
    m = re.search(r"\d+(?:\.\d+)+", p["testo"]) if p["stato"] == "ok" else None
    return m.group(0) if m else ""


def _sbom(percorso: str, base: Path) -> dict:
    """Genera la SBOM CycloneDX con syft, se disponibile. Non solleva mai eccezioni."""
    info = {"versione": "", "componenti": 0, "file": "", "disponibile": False,
            "nota": "SBOM non generata: syft non disponibile"}
    if shutil.which("syft") is None:
        return info
    # SYFT_CHECK_FOR_APP_UPDATE=false: evita il controllo aggiornamenti in rete (scansione offline)
    p = _util.comando(["syft", percorso, "-o", "cyclonedx-json"], timeout=300,
                      env={**os.environ, "SYFT_CHECK_FOR_APP_UPDATE": "false"})
    if p["stato"] != "ok":
        info["nota"] = f"SBOM non generata: {p['nota'] or 'errore syft'}"
        return info
    try:
        doc = json.loads(p["testo"])
    except json.JSONDecodeError:
        info["nota"] = "SBOM non generata: output syft non valido"
        return info
    f = base / "sbom.cyclonedx.json"
    # il componente radice porta il percorso assoluto della macchina: si consegna solo il nome base
    radice = doc.get("metadata", {}).get("component")
    if radice:
        radice["name"] = Path(percorso).name or radice.get("name", "")
    f.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    info.update(versione=_versione_syft(), componenti=len(doc.get("components", [])),
                file=str(f), disponibile=True, nota="")
    return info


def _segreti(percorso: str, base: Path) -> dict:
    """Scansione segreti con gitleaks (--redact). NON salva mai valori di segreti. Mai eccezioni."""
    info = {"versione": "", "trovati": 0, "reperti": [], "disponibile": False,
            "nota": "scansione segreti non eseguita: gitleaks non disponibile"}
    if shutil.which("gitleaks") is None:
        return info
    rep = base / ".lavoro" / "gitleaks.json"
    # gitleaks esce con codice 1 quando TROVA segreti: non è un errore. Si legge il file comunque.
    _util.comando(["gitleaks", "dir", percorso, "-f", "json", "-r", str(rep),
                   "--redact", "--no-banner"], timeout=300)
    v = re.search(r"\d+(?:\.\d+)+", _util.comando(["gitleaks", "version"], timeout=10).get("testo") or "")
    info["versione"] = v.group(0) if v else ""
    try:
        doc = json.loads(rep.read_text(encoding="utf-8")) if rep.exists() else []
    except (json.JSONDecodeError, OSError):
        info["nota"] = "scansione segreti: output gitleaks non valido"
        return info
    # SOLO regola/file/riga: MAI il valore del segreto (neanche oscurato)
    info["reperti"] = [{"regola": x.get("RuleID") or x.get("Description", ""),
                        "file": x.get("File", ""), "riga": x.get("StartLine", 0)} for x in doc]
    info.update(trovati=len(doc), disponibile=True, nota="" if doc else "nessun segreto rilevato")
    # rimuove il file intermedio (potrebbe contenere segreti oscurati)
    try:
        rep.unlink()
    except OSError:
        pass
    return info


def _misconfig(percorso: str) -> dict:
    """Misconfigurazioni IaC/container con `trivy config` (offline). Sezione separata dai CVE. Mai eccezioni."""
    info = {"disponibile": False, "totale": 0, "riepilogo": {g: 0 for g in config.GRAVITA}, "riscontri": [],
            "nota": "misconfigurazioni non valutate: Trivy non disponibile"}
    if not configurazione.disponibile():
        return info
    grezzo = configurazione.raccogli(percorso)
    if grezzo["trivy"]["stato"] != "ok":
        info["nota"] = f"misconfigurazioni non valutate: {grezzo['trivy']['nota']}"
        return info
    try:
        res = configurazione.normalizza(grezzo)
    except (json.JSONDecodeError, AttributeError):
        info["nota"] = "misconfigurazioni non valutate: output Trivy non valido"
        return info
    for r in sorted(res.riscontri, key=lambda r: (-config.GRAVITA.index(r.gravita), r.oggetto)):
        file, _, mid = r.oggetto.rpartition("|")
        info["riepilogo"][r.gravita] += 1
        info["riscontri"].append({"gravita": r.gravita, "id": mid, "titolo": r.titolo, "file": file,
                                  "azione": r.azione})
    info.update(disponibile=True, totale=len(res.riscontri),
                nota="" if res.riscontri else "nessuna misconfigurazione")
    return info


def _azione_testo(x: dict) -> str:
    return (f"Aggiornare {x['pacchetto']} a {x['fix']}" if x.get("fix")
            else "Nessuna versione corretta: valutare mitigazione o rimozione")


def esegui(percorso: str, out: str | None = None) -> dict:
    percorso = str(Path(percorso).expanduser().resolve())
    if not Path(percorso).is_dir():
        raise ValueError(f"percorso non valido: {percorso}")
    quando = datetime.now()
    base = (Path(out).expanduser() if out
            else config.percorsi_dati()[1].parent / "scansioni" / quando.strftime("%Y%m%d-%H%M%S"))
    base.mkdir(parents=True, exist_ok=True)
    lavoro = base / ".lavoro"  # file di lavoro (prove grezze, database): NON si consegnano
    lavoro.mkdir(exist_ok=True)
    trivy = _util.versioni_trivy()
    conn = archivio.apri(lavoro / "luigi.sqlite")
    try:
        esito = esecutore.esegui(conn, lavoro, config.carica(), "vulnerabilita", percorso=percorso)
    finally:
        conn.close()

    riscontri = [dict(x, azione=x["azione"] or _azione_testo(x)) for x in esito.get("dettaglio_riscontri", [])]
    riscontri.sort(key=lambda x: (config.GRAVITA.index(x["gravita"]) if x["gravita"] in config.GRAVITA else -1,
                                  x["pacchetto"], x["cve"]), reverse=True)

    riepilogo = {g: 0 for g in config.GRAVITA}
    for x in riscontri:
        riepilogo[x["gravita"]] = riepilogo.get(x["gravita"], 0) + 1
    riepilogo["totale"] = len(riscontri)

    nota = esito.get("nota", "")
    if not trivy["disponibile"]:
        nota = trivy["nota"] or "Trivy non disponibile"
    sbom = _sbom(percorso, base)
    segreti = _segreti(percorso, base)
    misconfig = _misconfig(percorso)
    comandi = ["trivy --version", shlex.join(vulnerabilita.comando_scan(percorso))]
    if misconfig["disponibile"]:
        comandi.append(shlex.join(configurazione.comando_scan(percorso)))
    if sbom["disponibile"]:
        comandi.append(shlex.join(["syft", percorso, "-o", "cyclonedx-json"]))
    if segreti["disponibile"]:
        comandi.append(shlex.join(["gitleaks", "dir", percorso, "--redact"]))
    dati = {
        "scansione": {
            "data": quando.strftime("%Y-%m-%d %H:%M:%S"),
            "percorso": percorso,
            "trivy": {"versione": trivy["versione"], "db": trivy["db"], "disponibile": trivy["disponibile"]},
            "sbom": sbom,
            "segreti": segreti,
            "misconfigurazioni": misconfig,
            "comandi": comandi,
            "nota": nota,
        },
        "riepilogo": riepilogo,
        "riscontri": riscontri,
    }
    json_f, html_f = rapporto.genera_scansione(dati, base)
    return {"scansione": dati["scansione"], "riepilogo": riepilogo,
            "report_json": str(json_f), "report_html": str(html_f)}


def testo(res: dict) -> str:
    rip = res["riepilogo"]
    parti = ", ".join(f"{g} {rip.get(g, 0)}" for g in ("critica", "alta", "media", "bassa", "info"))
    righe = [f"Percorso scansionato: {res['scansione']['percorso']}",
             f"Riscontri: {rip['totale']} ({parti})"]
    if res["scansione"]["nota"]:
        righe.append(f"Nota: {res['scansione']['nota']}")
    sbom = res["scansione"].get("sbom", {})
    if sbom.get("file"):
        righe.append(f"SBOM: {sbom['file']}")
    seg = res["scansione"].get("segreti", {})
    if seg.get("disponibile"):
        righe.append(f"Segreti: {seg['trovati']}")
    mc = res["scansione"].get("misconfigurazioni", {})
    if mc.get("disponibile"):
        righe.append(f"Misconfigurazioni: {mc['totale']}")
    righe += [f"JSON: {res['report_json']}", f"HTML: {res['report_html']}"]
    return "\n".join(righe)


def valuta_gate(report_json: str, soglia: str = "alta", blocca_segreti: bool = True,
                blocca_misconfig: bool = False) -> dict:
    """Legge un report.json di `scansiona` e decide se il gate CI deve fallire.
    Fallisce se c'è almeno una vulnerabilità di gravità >= soglia, o (se blocca_segreti) almeno un segreto,
    o (se blocca_misconfig, default False) almeno una misconfigurazione di gravità >= soglia."""
    try:
        d = json.loads(Path(report_json).expanduser().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"report non leggibile: {exc}") from exc
    # Fail-closed: un gate che "passa" quando la scansione NON è stata fatta dà falsa sicurezza.
    scan = d.get("scansione", {})
    if not isinstance(d.get("riepilogo"), dict):
        raise ValueError("scansione non valida: riepilogo mancante")
    if not scan.get("trivy", {}).get("disponibile"):
        raise ValueError("scansione non valida: Trivy non disponibile o scansione delle vulnerabilità non eseguita")
    if blocca_segreti and not scan.get("segreti", {}).get("disponibile"):
        raise ValueError("segreti non valutati: eseguire la scansione con gitleaks, oppure usare --ignora-segreti")
    # Nulla da analizzare non è "sicuro": se la SBOM è stata generata ma non ha trovato
    # alcun componente (cartella vuota o manifest non riconosciuti), il gate non può concludere.
    sbom = scan.get("sbom", {})
    if sbom.get("disponibile") and sbom.get("componenti", 0) == 0:
        raise ValueError("scansione non conclusiva: nessun componente/dipendenza analizzato "
                         "(cartella vuota o manifest non riconosciuti)")
    liv = list(config.GRAVITA)  # info < bassa < media < alta < critica
    idx = liv.index(soglia) if soglia in liv else liv.index("alta")
    rip = d.get("riepilogo", {})
    sopra = sum(rip.get(g, 0) for g in liv[idx:])
    segreti = d.get("scansione", {}).get("segreti", {}).get("trovati", 0) if blocca_segreti else 0
    mc = scan.get("misconfigurazioni", {}) if blocca_misconfig else {}
    mc_sopra = sum(mc.get("riepilogo", {}).get(g, 0) for g in liv[idx:])
    motivi = []
    if mc_sopra:
        motivi.append(f"{mc_sopra} misconfigurazioni di gravità >= {soglia}")
    if sopra:
        motivi.append(f"{sopra} vulnerabilità di gravità >= {soglia}")
    if segreti:
        motivi.append(f"{segreti} segreti rilevati")
    return {"supera": bool(sopra or segreti or mc_sopra), "soglia": soglia,
            "misconfigurazioni_sopra_soglia": mc_sopra,
            "vulnerabilita_sopra_soglia": sopra, "segreti": segreti,
            "motivo": "; ".join(motivi) if motivi else f"nessun problema di gravità >= {soglia}"}
