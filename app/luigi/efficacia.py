"""Misura di efficacia riproducibile: Trivy e grype sulle CVE note di efficacia_dati.

La verita' di base G e' curata e non esaustiva: si stima solo il richiamo su un
sottoinsieme noto. Le differenze tra scanner sono "da verificare", non falsi
positivi automatici; precisione e falsi positivi richiedono verifica manuale.
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime
from html import escape as e
from pathlib import Path

from app.reparti import _util

from .efficacia_dati import VERITA_DI_BASE

STRUMENTI = ("trivy", "grype")
LIMITI = (
    "La verita' di base G e' curata e NON esaustiva: contiene solo CVE ad alta confidenza, "
    "quindi il richiamo e' una stima su quel sottoinsieme e non una misura completa.",
    "La verita' di base (8 CVE su 5 pacchetti Python) e' stata selezionata anche con Trivy; inoltre "
    "Trivy e grype attingono in larga parte agli stessi avvisi, quindi l'accordo NON va letto come "
    "conferma pienamente indipendente, ma come coerenza tra due strumenti che condividono fonti.",
    "Non si dichiara precisione ne' falsi positivi complessivi: G non e' esaustivo e le differenze "
    "tra scanner sono da verificare, non errori automatici.",
    "La misura dipende dalla data e dalla versione dei database di vulnerabilita' indicate: "
    "con altri database il risultato puo' cambiare.",
    "Precisione e falsi positivi non sono misurati automaticamente: richiederebbero "
    "l'adjudicazione manuale di ogni CVE segnalata contro una verita' di base esaustiva.",
    "La misura non e' una garanzia di sicurezza ne' una certificazione.",
)
CSS = ("body{font:14px/1.5 Georgia,serif;color:#111;background:#fff;max-width:860px;margin:24px auto;padding:0 16px}"
       "h1{font-size:24px;margin:0}h2{font-size:17px;border-bottom:1px solid #999;padding-bottom:3px;margin-top:28px}"
       ".m{color:#555;font-size:12px}table{border-collapse:collapse;width:100%;margin:8px 0}"
       "td,th{border:1px solid #bbb;padding:4px 8px;text-align:left}th{background:#eee}"
       ".nv{font-weight:bold;color:#8a1c1c}code{font-size:12px}footer{margin-top:32px;font-size:12px;color:#555}"
       "@media print{body{margin:0;max-width:none}}")


def _scrivi_requirements(percorso: Path, pacchetti) -> None:
    percorso.write_text("".join(f"{p}=={v}\n" for p, v in pacchetti), encoding="utf-8")


def _cve_trivy(testo: str) -> dict[str, set[str]]:
    try:
        doc = json.loads(testo)
    except (json.JSONDecodeError, TypeError):
        return {}
    out: dict[str, set[str]] = {}
    for blocco in doc.get("Results") or []:
        for v in blocco.get("Vulnerabilities") or []:
            pkg = str(v.get("PkgName") or "").strip().lower()
            cve = str(v.get("VulnerabilityID") or "").strip()
            if pkg and cve.startswith("CVE-"):
                out.setdefault(pkg, set()).add(cve)
    return out


def _cve_grype(testo: str) -> dict[str, set[str]]:
    try:
        doc = json.loads(testo)
    except (json.JSONDecodeError, TypeError):
        return {}
    out: dict[str, set[str]] = {}
    for m in doc.get("matches") or []:
        pkg = str((m.get("artifact") or {}).get("name") or "").strip().lower()
        if not pkg:
            continue
        # grype identifica spesso con GHSA-...: le CVE equivalenti stanno in relatedVulnerabilities
        ids = [str((m.get("vulnerability") or {}).get("id") or "")]
        ids += [str(r.get("id") or "") for r in (m.get("relatedVulnerabilities") or [])]
        for cve in ids:
            cve = cve.strip()
            if cve.startswith("CVE-"):
                out.setdefault(pkg, set()).add(cve)
    return out


def _scansiona(strumento: str, cartella: Path) -> dict:
    if strumento == "trivy":
        argv = ["trivy", "fs", "--skip-db-update", "--format", "json", "--scanners", "vuln", str(cartella)]
        parse, env = _cve_trivy, None
    else:
        argv = ["grype", f"dir:{cartella}", "-o", "json"]
        parse = _cve_grype
        env = {**os.environ, "GRYPE_DB_AUTO_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false"}
    p = _util.comando(argv, timeout=900, env=env)
    if p["stato"] != "ok":
        return {"disponibile": False, "nota": p["nota"] or "scansione non riuscita", "cve": {}}
    return {"disponibile": True, "nota": "", "cve": parse(p["testo"])}


def _versioni_trivy() -> dict:
    p = _util.comando(["trivy", "--version"], timeout=10)
    info = {"versione": "", "db": "", "disponibile": p["stato"] == "ok", "nota": p["nota"]}
    if p["stato"] != "ok":
        return info
    righe = p["testo"].splitlines()
    for i, riga in enumerate(righe):
        s = riga.strip()
        if not info["versione"] and s.startswith("Version:"):
            info["versione"] = s.split(":", 1)[1].strip()
        if s.startswith("Vulnerability DB"):
            info["db"] = " ".join(x.strip() for x in righe[i + 1:i + 5] if x.strip())
    return info


def _versioni_grype() -> dict:
    p = _util.comando(["grype", "version"], timeout=10)
    info = {"versione": "", "db": "", "disponibile": p["stato"] == "ok", "nota": p["nota"]}
    if p["stato"] != "ok":
        return info
    righe = p["testo"].splitlines()
    for i, riga in enumerate(righe):
        s = riga.strip()
        if not info["versione"] and s.startswith("Version:"):
            info["versione"] = s.split(":", 1)[1].strip()
        if s.startswith("Database"):
            info["db"] = " ".join(x.strip() for x in righe[i + 1:i + 6] if x.strip())
    return info


def _trovate(scan: dict) -> set[str]:
    return set().union(*scan["cve"].values()) if scan["cve"] else set()


def misura() -> dict:
    quando = datetime.now()
    with tempfile.TemporaryDirectory(prefix="luigi-efficacia-") as tmp:
        dg = Path(tmp) / "g"
        dg.mkdir()
        _scrivi_requirements(dg / "requirements.txt", list(VERITA_DI_BASE))
        scansioni = {s: {"g": _scansiona(s, dg)} for s in STRUMENTI}

    cve_g = set().union(*VERITA_DI_BASE.values()) if VERITA_DI_BASE else set()
    recall = {}
    for s in STRUMENTI:
        scan = scansioni[s]["g"]
        if scan["disponibile"]:
            trovate = _trovate(scan)
            recall[s] = {"disponibile": True, "trovate_su_G": len(cve_g & trovate),
                         "recall": len(cve_g & trovate) / len(cve_g) if cve_g else None,
                         "mancate": sorted(cve_g - trovate), "nota": ""}
        else:
            recall[s] = {"disponibile": False, "trovate_su_G": None, "recall": None,
                         "mancate": [], "nota": scan["nota"]}

    if all(scansioni[s]["g"]["disponibile"] for s in STRUMENTI):
        t, g = _trovate(scansioni["trivy"]["g"]), _trovate(scansioni["grype"]["g"])
        accordo = {"disponibile": True, "comune": sorted(t & g), "solo_trivy": sorted(t - g),
                   "solo_grype": sorted(g - t),
                   "nota": "Le differenze sono da verificare, non falsi positivi automatici."}
    else:
        accordo = {"disponibile": False, "comune": [], "solo_trivy": [], "solo_grype": [],
                   "nota": "accordo non calcolabile: uno scanner non e' disponibile"}

    return {
        "data": quando.strftime("%Y-%m-%d %H:%M:%S"),
        "verita_di_base": {
            "n_pacchetti": len(VERITA_DI_BASE),
            "n_cve": len(cve_g),
            "pacchetti": [{"pacchetto": p, "versione": v, "cve": sorted(c)}
                          for (p, v), c in VERITA_DI_BASE.items()],
        },
        "strumenti": {"trivy": _versioni_trivy(), "grype": _versioni_grype()},
        "recall": recall,
        "accordo": accordo,
        "limiti": list(LIMITI),
    }


def genera(out) -> dict:
    dati = misura()
    base = Path(out).expanduser()
    base.mkdir(parents=True, exist_ok=True)
    j, h = base / "efficacia.json", base / "efficacia.html"
    j.write_text(json.dumps(dati, ensure_ascii=False, indent=2), encoding="utf-8")
    h.write_text(_html(dati), encoding="utf-8")
    return {"misura": dati, "report_json": str(j), "report_html": str(h)}


def _percentuale(r: dict) -> str:
    if not r["disponibile"]:
        return "non disponibile"
    if r["recall"] is None:
        return "non calcolabile"
    return f"{r['trovate_su_G']}/{r['trovate_su_G'] + len(r['mancate'])} ({r['recall'] * 100:.1f}%)"


def _html(d: dict) -> str:
    n = d["verita_di_base"]["n_cve"]
    righe_recall = "".join(
        f"<tr><td>{e(s)}</td><td>{e(_percentuale(d['recall'][s]))}</td>"
        f"<td>{len(d['recall'][s]['mancate']) if d['recall'][s]['disponibile'] else '—'}</td></tr>"
        for s in STRUMENTI)
    mancate = "".join(
        f"<p><b>{e(s)}</b>: " + (", ".join(e(x) for x in d["recall"][s]["mancate"]) if d["recall"][s]["disponibile"]
                                  else e(d["recall"][s]["nota"] or "non disponibile")) + "</p>"
        for s in STRUMENTI)
    a = d["accordo"]
    righe_accordo = "".join(
        f"<tr><td>{e(k)}</td><td>{len(v)}</td><td>{e(', '.join(v)) or 'nessuna'}</td></tr>"
        for k, v in (("Comune", a["comune"]), ("Solo Trivy", a["solo_trivy"]), ("Solo grype", a["solo_grype"])))
    strumenti = "".join(
        f"<tr><td>{e(s)}</td><td>{e(v['versione']) or 'non disponibile'}</td>"
        f"<td>{e(v['db']) or ('non disponibile' if not v['disponibile'] else 'non indicato')}</td></tr>"
        for s, v in d["strumenti"].items())
    corpo = (
        '<h1>Misura di efficacia: Trivy vs grype</h1>'
        f'<p class="m">Generata il {e(d["data"])} · verita\' di base: {d["verita_di_base"]["n_pacchetti"]} pacchetti, '
        f'{n} CVE note</p>'
        '<h2>Richiamo (recall) per scanner</h2>'
        f'<table><tr><th>Scanner</th><th>Recall su G</th><th>CVE mancate</th></tr>{righe_recall}</table>'
        f'<h2>CVE mancate</h2>{mancate}'
        '<h2>Accordo tra scanner</h2>'
        f'<table><tr><th>Insieme</th><th>Numero</th><th>CVE</th></tr>{righe_accordo}</table>'
        f'<p class="m">{e(a["nota"])}</p>'
        '<h2>Versioni degli strumenti</h2>'
        f'<table><tr><th>Strumento</th><th>Versione</th><th>Database</th></tr>{strumenti}</table>'
        '<h2>Limiti</h2><ul>' + "".join(f"<li>{e(x)}</li>" for x in LIMITI) + '</ul>'
        '<footer>Generato da SecureDeps — misura di efficacia in sola lettura.</footer>')
    return (f'<!doctype html><html lang="it"><head><meta charset="utf-8">'
            f'<title>Misura di efficacia Trivy vs grype</title><style>{CSS}</style></head>'
            f'<body>{corpo}</body></html>')


def testo(res: dict) -> str:
    d = res["misura"]
    righe = [f"Misura di efficacia (data {d['data']})"]
    for s, etichetta in (("trivy", "Trivy"), ("grype", "grype")):
        r = d["recall"][s]
        righe.append(f"Recall {etichetta}: {_percentuale(r)}" + (f" — {r['nota']}" if not r["disponibile"] else ""))
    conta = {s: str(len(d["recall"][s]["mancate"])) if d["recall"][s]["disponibile"] else "non calcolabili"
             for s in STRUMENTI}
    righe.append(f"CVE mancate: Trivy {conta['trivy']}, grype {conta['grype']}")
    a = d["accordo"]
    if a["disponibile"]:
        righe.append(f"Differenze da verificare: {len(a['solo_trivy']) + len(a['solo_grype'])} "
                     f"(solo Trivy {len(a['solo_trivy'])}, solo grype {len(a['solo_grype'])})")
    else:
        righe.append("Differenze da verificare: non calcolabili")
    righe += [f"JSON: {res['report_json']}", f"HTML: {res['report_html']}"]
    return "\n".join(righe)
