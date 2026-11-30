"""Utilità comuni di raccolta: ogni parte restituisce {"stato", "testo", "nota"}."""

from __future__ import annotations

import re
import shutil
import subprocess
from functools import lru_cache

from app.luigi.riscontri import Riscontro


def parte(stato: str, testo: str = "", nota: str = "") -> dict:
    return {"stato": stato, "testo": testo, "nota": nota}


def riscontro(res, nome: str, parte_: str, regola: str, ogg: str, grav: str, titolo: str, det: str = "",
              strumento: str = "") -> None:
    """Aggiunge a res un riscontro con regola "<parte>.<regola>" e prova = parte."""
    res.riscontri.append(Riscontro(nome, f"{parte_}.{regola}", ogg, grav, titolo, det, strumento, prova=parte_))


def scansione_fallita(strumento: str, dettaglio: str, db: str = "") -> dict:
    """Parte non_disponibile per una scansione fallita (tipico: database firme assente, nessun download da qui)."""
    return parte("non_disponibile", nota=f"scansione {strumento} non riuscita (database {db}assente?): {dettaglio}")


def comando(argv: list[str], timeout: int = 30, ok_rc=(0,), env: dict | None = None) -> dict:
    """Esegue un comando in sola lettura. Strumento assente -> non_disponibile, mai eccezione."""
    if shutil.which(argv[0]) is None:
        return parte("non_disponibile", nota=f"{argv[0]} non installato")
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return parte("errore", nota=f"{argv[0]}: {type(exc).__name__}")
    if p.returncode not in ok_rc:
        return parte("errore", p.stdout, f"{argv[0]} rc={p.returncode}: {p.stderr.strip()[:200]}")
    return parte("ok", p.stdout)


def versioni_trivy() -> dict:
    """Versione di Trivy e del suo database, lette da `trivy --version` (sola lettura)."""
    p = comando(["trivy", "--version"], timeout=10)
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


# comando di versione per strumento (solo sola lettura, mai sudo)
_VERSIONE = {"nmap": ["nmap", "--version"], "osqueryi": ["osqueryi", "--version"], "trivy": ["trivy", "--version"],
             "lynis": ["lynis", "show", "version"], "clamscan": ["clamscan", "--version"], "clamav": ["clamscan", "--version"],
             "yara": ["yara", "--version"],
             "ss": ["ss", "-V"], "systemctl": ["systemctl", "--version"]}


@lru_cache(maxsize=None)
def versione(strumento: str) -> str:
    """Prima versione (n.n[.n...]) stampata dal comando di versione dello strumento; "" se assente/ignota."""
    argv = _VERSIONE.get(strumento)
    if not argv:
        return ""
    p = comando(argv, timeout=5)
    m = re.search(r"\d+(?:\.\d+)+", p["testo"]) if p["stato"] == "ok" else None
    return m.group(0) if m else ""
