"""Archivio SQLite di Luigi: schema, migrazioni (PRAGMA user_version), esecuzioni, metriche."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

_MIGRAZIONI = [
    """
    CREATE TABLE esecuzioni (
        id INTEGER PRIMARY KEY, reparto TEXT NOT NULL, comando TEXT, versione TEXT,
        inizio TEXT NOT NULL, fine TEXT, esito TEXT, nota TEXT);
    CREATE TABLE prove (
        id INTEGER PRIMARY KEY, esecuzione_id INTEGER NOT NULL REFERENCES esecuzioni(id),
        nome TEXT NOT NULL, percorso TEXT NOT NULL, sha256 TEXT NOT NULL, creato TEXT NOT NULL);
    CREATE TABLE riscontri (
        id TEXT PRIMARY KEY, reparto TEXT NOT NULL, regola TEXT NOT NULL, oggetto TEXT NOT NULL,
        gravita TEXT NOT NULL, titolo TEXT NOT NULL, dettaglio TEXT, strumento TEXT, versione TEXT,
        prova_id INTEGER REFERENCES prove(id), sha256 TEXT, natura TEXT NOT NULL DEFAULT 'osservato',
        mitre TEXT, cis TEXT, cve TEXT, stato TEXT NOT NULL DEFAULT 'aperto',
        motivo TEXT, scadenza TEXT, primo_visto TEXT NOT NULL, ultimo_visto TEXT NOT NULL);
    CREATE TABLE eventi_riscontro (
        id INTEGER PRIMARY KEY, riscontro_id TEXT NOT NULL, esecuzione_id INTEGER,
        quando TEXT NOT NULL, evento TEXT NOT NULL, dettaglio TEXT);
    CREATE TABLE metriche (
        id INTEGER PRIMARY KEY, esecuzione_id INTEGER NOT NULL, reparto TEXT NOT NULL,
        nome TEXT NOT NULL, valore REAL, unita TEXT, quando TEXT NOT NULL);
    CREATE TABLE note_ai (
        id INTEGER PRIMARY KEY, riscontro_id TEXT NOT NULL, quando TEXT NOT NULL,
        modello TEXT, testo TEXT, prova_id INTEGER);
    """,
]


def adesso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def apri(percorso: Path) -> sqlite3.Connection:
    """Apre (creando se serve) il database e applica le migrazioni mancanti."""
    percorso = Path(percorso)
    percorso.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(percorso)
    conn.row_factory = sqlite3.Row
    versione = conn.execute("PRAGMA user_version").fetchone()[0]
    for i in range(versione, len(_MIGRAZIONI)):
        conn.executescript(_MIGRAZIONI[i])
        conn.execute(f"PRAGMA user_version = {i + 1}")
    conn.commit()
    return conn


def inizia(conn, reparto: str, comando: str, quando: str | None = None, versione: str | None = None) -> int:
    cur = conn.execute(
        "INSERT INTO esecuzioni (reparto, comando, inizio, versione) VALUES (?,?,?,?)",
        (reparto, comando, quando or adesso(), versione))
    conn.commit()
    return cur.lastrowid


def chiudi(conn, esecuzione_id: int, esito: str, nota: str = "", quando: str | None = None) -> None:
    conn.execute("UPDATE esecuzioni SET fine=?, esito=?, nota=? WHERE id=?",
                 (quando or adesso(), esito, nota, esecuzione_id))
    conn.commit()


def salva_metriche(conn, esecuzione_id: int, reparto: str, metriche, quando: str | None = None) -> None:
    q = quando or adesso()
    conn.executemany(
        "INSERT INTO metriche (esecuzione_id, reparto, nome, valore, unita, quando) VALUES (?,?,?,?,?,?)",
        [(esecuzione_id, reparto, n, v, u, q) for n, v, u in metriche])
    conn.commit()


def ultima_utile(conn, reparto: str):
    """Ultima esecuzione terminata con dati (completa o parziale) del reparto, o None."""
    return conn.execute(
        "SELECT * FROM esecuzioni WHERE reparto=? AND esito IN ('completa','parziale') "
        "ORDER BY id DESC LIMIT 1", (reparto,)).fetchone()


def prova_base(conn, reparto: str, nome: str, escludi_esecuzione: int, radice: Path) -> str | None:
    """Testo della prova `nome` della prima esecuzione utile del reparto (base di confronto)."""
    r = conn.execute(
        "SELECT p.percorso FROM prove p JOIN esecuzioni e ON e.id=p.esecuzione_id "
        "WHERE e.reparto=? AND p.nome=? AND e.id<>? AND e.esito IN ('completa','parziale') "
        "ORDER BY e.id ASC LIMIT 1", (reparto, nome, escludi_esecuzione)).fetchone()
    if not r:
        return None
    try:
        return (radice / r["percorso"]).read_text(errors="replace")
    except OSError:
        return None
