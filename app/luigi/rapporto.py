"""Rapporto di check-up stampabile per il cliente: HTML chiaro, autoportante, dal database in SOLA LETTURA."""

from __future__ import annotations

import json
import re
from html import escape as e
from pathlib import Path

ORDINE = ("critica", "alta", "media", "bassa", "info")  # gravità, più grave prima

VERIFICA = {
    "porta_esposta": "Verificare se il servizio in ascolto su tutte le interfacce è previsto e se deve essere raggiungibile dalla rete.",
    "nuovo_servizio": "Verificare se il servizio comparso dopo la prima rilevazione è previsto e necessario.",
    "nuovo_suid": "Verificare se il file con bit SUID è previsto (pacchetto di sistema) e chi lo ha installato.",
    "uid0": "Verificare se l'utente con UID 0 è previsto: normalmente solo root lo ha.",
    "nuovo_utente": "Verificare se l'utente con shell di login è previsto e chi lo ha creato.",
    "nuova_voce_cron": "Verificare se l'attività pianificata è prevista e quale programma esegue.",
    "nuova_voce_avvio": "Verificare se il programma di avvio automatico è previsto.",
    "spazio": "Verificare lo spazio libero sul volume e cosa lo occupa.",
    "ram": "Verificare quali processi usano la memoria e se il carico è atteso.",
    "swap": "Verificare se l'uso dello swap è atteso per il carico di lavoro.",
    "temperatura": "Verificare ventole, polvere e carico; confrontare con i limiti del produttore.",
    "salute_disco": "Verificare lo stato del disco con strumenti del produttore e controllare che i backup siano recenti.",
    "pendenti": "Verificare gli aggiornamenti in sospeso e pianificarne l'installazione.",
    "cve": "Verificare se il pacchetto è in uso e se esiste una versione corretta da installare.",
    "infetto": "Verificare il file indicato (anche con un secondo strumento) prima di qualsiasi azione.",
    "regola": "Verificare il file indicato: la corrispondenza a una regola è un indizio, non una prova.",
}
GENERICO = "Verificare se questo elemento è previsto e necessario."
LIMITI = (
    "Check-up in sola lettura, eseguito senza privilegi di amministratore: SecureDeps non modifica il sistema.",
    "Non è una certificazione né un audit di conformità.",
    "I numeri riportati non garantiscono la sicurezza del sistema.",
    "Alcune aree possono non essere state valutate (vedi sezione dedicata): su di esse non si può concludere nulla.",
    "Gli indizi (natura «dedotto») richiedono una verifica umana; possono essere falsi positivi.",
    "Il rapporto fotografa i dati al momento indicato e non contiene promesse sul futuro.",
)
CSS = ("body{font:14px/1.5 Georgia,serif;color:#111;background:#fff;max-width:820px;margin:24px auto;padding:0 16px}"
       "h1{font-size:24px;margin:0}h2{font-size:17px;border-bottom:1px solid #999;padding-bottom:3px;margin-top:28px}"
       "h3{font-size:14px;margin:0 0 4px}.m{color:#555;font-size:12px}table{border-collapse:collapse;width:100%}"
       "td,th{border:1px solid #bbb;padding:4px 8px;text-align:left}th{background:#eee}.nv{font-weight:bold;color:#8a1c1c}"
       ".r{border:1px solid #bbb;border-left:5px solid #666;padding:8px 12px;margin:8px 0;page-break-inside:avoid}"
       ".critica,.alta{border-left-color:#b00020}.media{border-left-color:#d98200}.bassa{border-left-color:#2a6fb0}"
       ".idx{border:1px solid #bbb;padding:8px 12px;background:#f6f6f6;font-size:13px}footer{margin-top:32px;font-size:12px;color:#555}"
       "@media print{body{margin:0;max-width:none}}")


def _nome_base(percorso: str) -> str:
    p = Path(percorso)
    return p.name or p.anchor or percorso


def _sostituisci(obj, vecchio: str, nuovo: str):
    if isinstance(obj, str):
        return obj.replace(vecchio, nuovo)
    if isinstance(obj, list):
        return [_sostituisci(x, vecchio, nuovo) for x in obj]
    if isinstance(obj, dict):
        return {k: _sostituisci(v, vecchio, nuovo) for k, v in obj.items()}
    return obj


def _per_consegna(d: dict) -> dict:
    """Copia del report senza percorsi assoluti della macchina: nome base e <target> nei comandi."""
    s = d["scansione"]
    percorso = s.get("percorso", "")
    sbom_file = (s.get("sbom") or {}).get("file", "")
    assoluto = bool(percorso) and Path(percorso).is_absolute() and percorso != "/"
    pulito = _sostituisci(d, percorso, "<target>") if assoluto else d
    s2 = dict(pulito["scansione"])
    s2["percorso"] = _nome_base(percorso)
    sb = dict(s2.get("sbom") or {})
    if sbom_file:
        sb["file"] = _nome_base(sbom_file)
    s2["sbom"] = sb
    return {**pulito, "scansione": s2}


def _rango(gravita: str) -> int:
    return ORDINE.index(gravita) if gravita in ORDINE else len(ORDINE)


def _gruppi(riscontri: list[dict]) -> list[tuple]:
    """Raggruppa per pacchetto+versione, ordinati per gravità massima."""
    gruppi: dict[tuple[str, str], list[dict]] = {}
    for x in riscontri:
        gruppi.setdefault((x.get("pacchetto", ""), x.get("versione_installata", "")), []).append(x)
    out = []
    for (pkg, ver), lista in gruppi.items():
        lista.sort(key=lambda x: (_rango(x.get("gravita", "")), x.get("cve", "")))
        out.append((pkg, ver, lista[0].get("gravita", ""), lista))
    out.sort(key=lambda t: (_rango(t[2]), t[0], t[1]))
    return out


def _chiave_versione(v: str) -> list:
    """Chiave d'ordine naturale: '1.10.2' > '1.9'. Numeri e testo non si confrontano mai tra loro."""
    return [(0, int(t), "") if t.isdigit() else (1, 0, t) for t in re.findall(r"\d+|[A-Za-z]+", v)]


def _sintesi(pkg: str, ver: str, lista: list[dict]) -> str:
    """Azione riassuntiva: versione minima che chiude tutte le CVE.
    Per ogni CVE si sceglie la più bassa tra le corrette della stessa major installata (altrimenti la più bassa);
    per il pacchetto la più alta di queste scelte."""
    major = (re.findall(r"\d+", ver) or [""])[0]
    scelte = []
    for x in lista:
        cand = sorted((v.strip() for v in (x.get("fix") or "").split(",") if v.strip()), key=_chiave_versione)
        if cand:
            stessa = [v for v in cand if (re.findall(r"\d+", v) or [""])[0] == major]
            scelte.append((stessa or cand)[0])
    senza = len(lista) - len(scelte)
    if not scelte:
        return f"Nessuna versione corretta disponibile per {pkg}: valutare mitigazione o rimozione."
    testo = f"Aggiornare {pkg} a {max(scelte, key=_chiave_versione)}"
    return testo + (f" (chiude {len(scelte)} CVE su {len(lista)}; {senza} senza versione corretta)."
                    if senza else " (chiude tutte le CVE elencate).")


def genera_scansione(dati: dict, out: Path) -> tuple[Path, Path]:
    """Scrive out/report.json e out/report.html per una singola scansione. Ritorna i due percorsi."""
    out.mkdir(parents=True, exist_ok=True)
    consegna = _per_consegna(dati)
    j = out / "report.json"
    j.write_text(json.dumps(consegna, ensure_ascii=False, indent=2), encoding="utf-8")
    h = out / "report.html"
    h.write_text(_html_scansione(consegna), encoding="utf-8")
    return j, h


def _html_misconfig(mc: dict) -> str:
    """Sezione misconfigurazioni IaC/container: conteggio per gravità e tabella."""
    if not mc.get("disponibile"):
        return f'<p>{e(mc.get("nota") or "misconfigurazioni non valutate")}.</p>'
    if not mc.get("riscontri"):
        return "<p>Nessuna misconfigurazione.</p>"
    rip = mc.get("riepilogo", {})
    conta = " · ".join(f"{g} {rip.get(g, 0)}" for g in ORDINE)
    righe = "".join(
        f'<tr><td class="{e(x["gravita"])}">{e(x["gravita"])}</td><td>{e(x["file"])}</td>'
        f'<td>{e(x["id"])} — {e(x["titolo"])}</td><td>{e(x["azione"])}</td></tr>' for x in mc["riscontri"])
    return (f'<p>{mc.get("totale", 0)} in totale: {conta}</p>'
            f'<table><tr><th>Gravità</th><th>File</th><th>Regola</th><th>Azione consigliata</th></tr>{righe}</table>')


def _html_scansione(d: dict) -> str:
    s, r, tr = d["scansione"], d["riepilogo"], d["scansione"]["trivy"]
    sb = s.get("sbom", {})
    sg = s.get("segreti", {})
    sbom_valore = (f"{sb['componenti']} componenti · {sb['file']}" if sb.get("file")
                   else sb.get("nota") or "non generata")
    segreti_valore = (f"{sg['trovati']} trovati" if sg.get("disponibile")
                      else sg.get("nota") or "non eseguita")
    meta = "".join(f"<tr><th>{e(k)}</th><td>{e(str(v))}</td></tr>" for k, v in (
        ("Percorso scansionato", s["percorso"]),
        ("Data e ora", s["data"]),
        ("Versione Trivy", tr["versione"] or "non disponibile"),
        ("Database vulnerabilità", tr["db"] or "non disponibile"),
        ("Versione Syft", sb.get("versione") or "non disponibile"),
        ("SBOM CycloneDX", sbom_valore),
        ("Scansione segreti (Gitleaks)", f"{segreti_valore}" + (f" · v{sg['versione']}" if sg.get("versione") else "")),
        ("Comandi usati", " · ".join(s["comandi"])),
    ))
    seg_righe = "".join(
        f'<tr><td>{e(str(x.get("regola", "")))}</td><td>{e(str(x.get("file", "")))}</td>'
        f'<td>{e(str(x.get("riga", "")))}</td></tr>' for x in sg.get("reperti", []))
    conta = "".join(f"<tr><td>{g}</td><td>{r.get(g, 0)}</td></tr>" for g in ORDINE)
    gruppi = _gruppi(d["riscontri"])
    dettaglio = "".join(
        f'<div class="r {e(g)}"><h3>{e(pkg)} {e(ver)} — {len(lista)} CVE</h3>'
        f'<p class="nv">{e(_sintesi(pkg, ver, lista))}</p>'
        '<table><tr><th>Gravità</th><th>CVE</th><th>Corretta</th><th>Azione consigliata</th></tr>'
        + "".join(
            f'<tr><td class="{e(x.get("gravita", ""))}">{e(x.get("gravita", ""))}</td>'
            f'<td>{e(x.get("cve", ""))}</td><td>{e(x.get("fix") or "nessuna")}</td>'
            f'<td>{e(x.get("azione", ""))}</td></tr>' for x in lista)
        + '</table></div>'
        for pkg, ver, g, lista in gruppi)
    nota = f'<p class="nv">Nota: {e(s["nota"])}</p>' if s.get("nota") else ""
    corpo = (
        '<h1>Rapporto di scansione vulnerabilità</h1>'
        f'<p class="m">Generato da SecureDeps · {e(s["data"])}</p>'
        f'<h2>Dati della scansione</h2><table>{meta}</table>{nota}'
        f'<h2>Riscontri per gravità ({r.get("totale", 0)} in totale)</h2>'
        f'<table><tr><th>Gravità</th><th>Numero</th></tr>{conta}</table>'
        '<h2>Dettaglio dei riscontri</h2>'
        + (dettaglio if gruppi else '<p>Nessun riscontro.</p>')
        + '<h2>Segreti rilevati</h2>'
        + (f'<table><tr><th>Regola</th><th>File</th><th>Riga</th></tr>{seg_righe}</table>'
           '<p class="m">I valori dei segreti non sono mai inclusi nel rapporto.</p>'
           if seg_righe else f'<p>{e(sg.get("nota") or "scansione segreti non eseguita")}.</p>')
        + '<h2>Misconfigurazioni (IaC/container)</h2>' + _html_misconfig(s.get("misconfigurazioni") or {})
        + '<h2>Limiti</h2><ul>'
        '<li>Scansione in sola lettura, eseguita senza accesso alla rete e senza aggiornare il database delle vulnerabilità.</li>'
        '<li>Il risultato dipende dalle versioni di Trivy e del suo database indicate sopra.</li>'
        '<li>Le misconfigurazioni dipendono dalle policy incluse in Trivy: non è un audit di conformità.</li>'
        '<li>Non è una certificazione né un audit di conformità.</li></ul>'
        '<footer>Generato da SecureDeps — strumento di check-up. Rapporto in sola lettura.</footer>')
    return (f'<!doctype html><html lang="it"><head><meta charset="utf-8">'
            f'<title>Rapporto di scansione vulnerabilità</title><style>{CSS}</style></head>'
            f'<body>{corpo}</body></html>')
