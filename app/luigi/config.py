"""Configurazione: config/securedeps.toml con ripiego sui valori predefiniti; percorsi dati."""

from __future__ import annotations

import os
import tomllib
from pathlib import Path

RADICE = Path(__file__).resolve().parents[2]
GRAVITA = ("info", "bassa", "media", "alta", "critica")
_BASE = {"vulnerabilita": {"percorso": "."}}


def carica(percorso: Path | None = None) -> dict:
    cfg = {k: dict(v) for k, v in _BASE.items()}
    try:
        with open(percorso or RADICE / "config" / "securedeps.toml", "rb") as fh:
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
