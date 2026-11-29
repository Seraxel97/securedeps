"""Prove: uscita grezza di ogni raccolta, in sola aggiunta, con impronta SHA-256."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from .archivio import adesso


def sha256(dati: bytes) -> str:
    return hashlib.sha256(dati).hexdigest()


def salva(conn, radice: Path, esecuzione_id: int, nome: str, testo: str, quando: str | None = None) -> tuple[int, str]:
    """Scrive prove/AAAA-MM-GG/<esecuzione>/<nome> (mai sovrascrive) e la registra. -> (prova_id, sha256)."""
    q = quando or adesso()
    rel = Path("prove") / q[:10] / str(esecuzione_id) / nome
    dest = Path(radice) / rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    dati = testo.encode()
    with open(dest, "xb") as fh:  # "x": fallisce se esiste, sola aggiunta
        fh.write(dati)
    os.chmod(dest, 0o444)
    h = sha256(dati)
    cur = conn.execute("INSERT INTO prove (esecuzione_id, nome, percorso, sha256, creato) VALUES (?,?,?,?,?)",
                       (esecuzione_id, nome, str(rel), h, q))
    conn.commit()
    return cur.lastrowid, h


def verifica(conn, radice: Path) -> list[dict]:
    """Ricontrolla ogni prova: ritorna le anomalie [{id, percorso, problema}] (lista vuota = tutto integro)."""
    anomalie = []
    for r in conn.execute("SELECT id, percorso, sha256 FROM prove ORDER BY id"):
        try:
            h = sha256((Path(radice) / r["percorso"]).read_bytes())
        except OSError:
            anomalie.append({"id": r["id"], "percorso": r["percorso"], "problema": "mancante"})
            continue
        if h != r["sha256"]:
            anomalie.append({"id": r["id"], "percorso": r["percorso"], "problema": "alterata"})
    return anomalie
