"""Riscontri: modello unico con id stabile e ciclo di vita (aperto / accettato / risolto)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from .archivio import adesso


@dataclass
class Riscontro:
    reparto: str
    regola: str      # "<parte>.<nome>": la parte è l'ambito di raccolta (serve a non risolvere ciò che non si è visto)
    oggetto: str
    gravita: str
    titolo: str
    dettaglio: str = ""
    strumento: str = ""
    versione: str = ""
    prova: str = ""  # nome della prova da cui deriva (risolto in prova_id/sha256 dall'esecutore)
    natura: str = "osservato"
    mitre: str | None = None
    cis: str | None = None
    cve: str | None = None
    pacchetto: str = ""
    versione_installata: str = ""
    versione_corretta: str = ""
    azione: str = ""
    prova_id: int | None = field(default=None, repr=False)
    sha256: str | None = field(default=None, repr=False)

    @property
    def id(self) -> str:
        return id_stabile(self.reparto, self.regola, self.oggetto)

    @property
    def parte(self) -> str:
        return self.regola.split(".")[0]


@dataclass
class Risultato:
    """Uscita di normalizza(): riscontri e metriche (nome, valore, unità)."""
    riscontri: list[Riscontro] = field(default_factory=list)
    metriche: list[tuple] = field(default_factory=list)


def id_stabile(reparto: str, regola: str, oggetto: str) -> str:
    return hashlib.sha256(f"{reparto}\x1f{regola}\x1f{oggetto}".encode()).hexdigest()[:16]


def _evento(conn, rid, esecuzione_id, evento, dettaglio, q):
    conn.execute("INSERT INTO eventi_riscontro (riscontro_id, esecuzione_id, quando, evento, dettaglio) "
                 "VALUES (?,?,?,?,?)", (rid, esecuzione_id, q, evento, dettaglio))


def riapri_scaduti(conn, quando: str | None = None) -> None:
    """Gli accettati con scadenza passata tornano aperti."""
    q = quando or adesso()
    for r in conn.execute("SELECT id FROM riscontri WHERE stato='accettato' AND scadenza IS NOT NULL AND scadenza < ?",
                          (q[:10],)).fetchall():
        conn.execute("UPDATE riscontri SET stato='aperto' WHERE id=?", (r["id"],))
        _evento(conn, r["id"], None, "riaperto", "accettazione scaduta", q)
    conn.commit()


def applica(conn, esecuzione_id: int, reparto: str, nuovi: list[Riscontro],
            parti_non_viste: frozenset | set = frozenset(), quando: str | None = None) -> dict:
    """Confronta i riscontri trovati con l'archivio.

    Inserisce i nuovi, aggiorna ultimo_visto, riapre i ricomparsi; segna "risolto" i non più trovati solo per le parti effettivamente raccolte. Ogni cambio finisce in eventi_riscontro.
    """
    q = quando or adesso()
    riapri_scaduti(conn, q)
    esito = {"nuovi": 0, "riaperti": 0, "risolti": 0, "invariati": 0}
    visti = set()
    for r in nuovi:
        rid = r.id
        visti.add(rid)
        vecchio = conn.execute("SELECT stato, gravita FROM riscontri WHERE id=?", (rid,)).fetchone()
        campi = (r.gravita, r.titolo, r.dettaglio, r.strumento, r.versione, r.prova_id, r.sha256, r.natura,
                 r.mitre, r.cis, r.cve)
        if vecchio is None:
            conn.execute(
                "INSERT INTO riscontri (gravita, titolo, dettaglio, strumento, versione, prova_id, sha256, natura, "
                "mitre, cis, cve, id, reparto, regola, oggetto, primo_visto, ultimo_visto) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                campi + (rid, r.reparto, r.regola, r.oggetto, q, q))
            _evento(conn, rid, esecuzione_id, "nuovo", r.titolo, q)
            esito["nuovi"] += 1
            continue
        conn.execute("UPDATE riscontri SET gravita=?, titolo=?, dettaglio=?, strumento=?, versione=?, prova_id=?, "
                     "sha256=?, natura=?, mitre=?, cis=?, cve=?, ultimo_visto=? WHERE id=?", campi + (q, rid))
        if vecchio["stato"] == "risolto":
            conn.execute("UPDATE riscontri SET stato='aperto', motivo=NULL, scadenza=NULL WHERE id=?", (rid,))
            _evento(conn, rid, esecuzione_id, "riaperto", "ricomparso", q)
            esito["riaperti"] += 1
        else:
            esito["invariati"] += 1
        if vecchio["gravita"] != r.gravita:
            _evento(conn, rid, esecuzione_id, "cambiato", f"gravità {vecchio['gravita']} -> {r.gravita}", q)
    for r in conn.execute("SELECT id, regola FROM riscontri WHERE reparto=? AND stato IN ('aperto','accettato')",
                          (reparto,)).fetchall():
        if r["id"] in visti or r["regola"].split(".")[0] in parti_non_viste:
            continue
        conn.execute("UPDATE riscontri SET stato='risolto' WHERE id=?", (r["id"],))
        _evento(conn, r["id"], esecuzione_id, "risolto", "non più trovato", q)
        esito["risolti"] += 1
    conn.commit()
    return esito


def accetta(conn, rid: str, motivo: str, scadenza: str | None = None, quando: str | None = None) -> None:
    if not motivo.strip():
        raise ValueError("il motivo è obbligatorio")
    if not conn.execute("SELECT 1 FROM riscontri WHERE id=?", (rid,)).fetchone():
        raise KeyError(rid)
    conn.execute("UPDATE riscontri SET stato='accettato', motivo=?, scadenza=? WHERE id=?", (motivo, scadenza, rid))
    _evento(conn, rid, None, "accettato", f"{motivo} (scade: {scadenza or 'mai'})", quando or adesso())
    conn.commit()


def riapri(conn, rid: str, quando: str | None = None) -> None:
    if not conn.execute("SELECT 1 FROM riscontri WHERE id=?", (rid,)).fetchone():
        raise KeyError(rid)
    conn.execute("UPDATE riscontri SET stato='aperto', motivo=NULL, scadenza=NULL WHERE id=?", (rid,))
    _evento(conn, rid, None, "riaperto", "manuale", quando or adesso())
    conn.commit()


def elenca(conn, stato: str | None = None, reparto: str | None = None) -> list[dict]:
    sql, par = "SELECT * FROM riscontri WHERE 1=1", []
    if stato:
        sql += " AND stato=?"
        par.append(stato)
    if reparto:
        sql += " AND reparto=?"
        par.append(reparto)
    return [dict(r) for r in conn.execute(sql + " ORDER BY reparto, gravita, oggetto", par)]
