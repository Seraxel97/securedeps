"""Reparti di SecureDeps. Interfaccia comune: NOME, disponibile(), raccogli(), normalizza(grezzo, base, cfg).

`raccogli()` -> {parte: {"stato": "ok"|"non_disponibile"|"errore", "testo": str, "nota": str}}
`normalizza()` è pura: `base` = {parte: testo della prima esecuzione utile} per i confronti (None = nessuna base).
"""

from __future__ import annotations

import importlib

NOMI = ("vulnerabilita",)


def carica(nome: str):
    if nome not in NOMI:
        raise KeyError(nome)
    return importlib.import_module(f"app.reparti.{nome}")
