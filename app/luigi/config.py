"""Configurazione: config/luigi.toml con ripiego sui valori predefiniti; percorsi dati."""

from __future__ import annotations

import os
import tomllib
from pathlib import Path

RADICE = Path(__file__).resolve().parents[2]
GRAVITA = ("info", "bassa", "media", "alta", "critica")
_BASE = {
    "pesi": {"info": 0, "bassa": 1, "media": 3, "alta": 8, "critica": 20},
    "tetto": {"default": 30},
    "freschezza": {"soglia_ore": 48},
    "salute": {"ram_percent_warn": 90.0, "swap_percent_warn": 80.0},
    "inventario": {"udp_effimere_sopra": 32768},
    "vulnerabilita": {"percorso": "/"},
    "malware": {"percorso": "~"},
}


def carica(percorso: Path | None = None) -> dict:
    cfg = {k: dict(v) for k, v in _BASE.items()}
    try:
        with open(percorso or RADICE / "config" / "luigi.toml", "rb") as fh:
            for sez, valori in tomllib.load(fh).items():
                cfg.setdefault(sez, {}).update(valori)
    except (OSError, tomllib.TOMLDecodeError):
        pass
    return cfg


def percorsi_dati(env: dict | None = None) -> tuple[Path, Path]:
    """(file sqlite, cartella prove). LUIGI_DATI: cartella dati oppure file .sqlite."""
    valore = (env if env is not None else os.environ).get("LUIGI_DATI") or str(RADICE / "data")
    p = Path(valore)
    if p.suffix == ".sqlite":
        return p, p.parent / "prove"
    return p / "luigi.sqlite", p / "prove"
