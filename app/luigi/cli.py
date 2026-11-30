"""CLI: python -m app.luigi <sottocomando> [--json]."""

from __future__ import annotations

import argparse
import json
import sys

from . import config, efficacia, scansione


def _out(args, dati, testo: str) -> None:
    print(json.dumps(dati, ensure_ascii=False, indent=1) if args.json else testo)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="securedeps")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def nuovo(nome, **kw):
        p = sub.add_parser(nome, **kw)
        p.add_argument("--json", action="store_true")
        return p

    sc = nuovo("scansiona")
    sc.add_argument("percorso")
    sc.add_argument("--out")
    nuovo("efficacia").add_argument("--out")
    gt = nuovo("gate")
    gt.add_argument("--report", required=True)
    gt.add_argument("--soglia", choices=config.GRAVITA, default="alta")
    gt.add_argument("--ignora-segreti", action="store_true")
    gt.add_argument("--blocca-misconfig", action="store_true")
    args = ap.parse_args(argv)

    _, cartella = config.percorsi_dati()
    radice = cartella.parent
    if args.cmd == "scansiona":
        try:
            res = scansione.esegui(args.percorso, args.out)
        except ValueError as exc:
            print(f"errore: {exc}", file=sys.stderr)
            return 2
        _out(args, res, scansione.testo(res))
        return 0
    if args.cmd == "efficacia":
        res = efficacia.genera(args.out or radice / "efficacia")
        _out(args, res, efficacia.testo(res))
        return 0
    if args.cmd == "gate":
        try:
            res = scansione.valuta_gate(args.report, args.soglia, not args.ignora_segreti,
                                         args.blocca_misconfig)
        except ValueError as exc:
            print(f"errore gate: {exc}", file=sys.stderr)
            return 2
        print(("GATE FALLITO: " if res["supera"] else "GATE OK: ") + res["motivo"])
        return 1 if res["supera"] else 0
    return 0
