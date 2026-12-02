#!/bin/sh
# Entrypoint della GitHub Action di SecureDeps.
# Esegue la scansione e, se richiesto, il gate. Read-only sul codice analizzato.
set -eu

PATH_TO_SCAN="${1:-.}"
SOGLIA="${2:-alta}"
FAIL="${3:-true}"
OUT="${4:-securedeps-out}"

# Il workspace di GitHub è di proprietà di root, mentre l'immagine gira come
# utente non privilegiato: se non è scrivibile, ripiega su una cartella propria.
if ! mkdir -p "$OUT" 2>/dev/null || [ ! -w "$OUT" ]; then
  OUT="${HOME:-/tmp}/securedeps-out"
  mkdir -p "$OUT"
fi

python -m app.luigi scansiona "$PATH_TO_SCAN" --out "$OUT"

# Espone i percorsi come output dell'azione (per il passo di upload del workflow).
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    echo "report-dir=$OUT"
    echo "report-json=$OUT/report.json"
    echo "report-html=$OUT/report.html"
  } >> "$GITHUB_OUTPUT"
fi

echo "SecureDeps: report in $OUT"

if [ "$FAIL" = "true" ]; then
  python -m app.luigi gate --report "$OUT/report.json" --soglia "$SOGLIA"
fi
