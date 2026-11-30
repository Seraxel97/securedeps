# Prova di riproducibilità — SecureDeps `scansiona`

Verifica che la scansione delle dipendenze funzioni su ecosistemi diversi, con dati riproducibili.
Strumento: Version: 0.76.2 (DB locale, `--skip-db-update`, nessuna rete). Fixture neutre (nessun dato di terzi).

## Python (pip / requirements.txt)
Fixture: requirements.txt con Flask==0.12.2, requests==2.19.1, Django==1.11.0, PyYAML==3.12, Jinja2==2.8.
Comando: `python -m app.luigi scansiona <dir> --out out`
Esito: **48 riscontri** (6 critica, 16 alta, 20 media, 6 bassa). SBOM CycloneDX generata (syft).

## Node (npm / package-lock.json)
Fixture: package-lock.json con lodash 4.17.4, minimist 1.2.0.
Comando: `python -m app.luigi scansiona <dir> --out out`
Esito: **11 riscontri** (2 critica, 4 alta, 4 media, 1 bassa), su lodash e minimist. SBOM generata.

## Container (immagini)
La scansione di **immagini** container usa una modalità diversa (`trivy image`), non ancora esposta da
`scansiona` (che lavora su filesystem/repo). Estensione pianificata; non dichiarata come supportata oggi.

## Riproducibilità
Ogni report registra versione di Trivy, versione/data del DB e i comandi usati: ri-eseguendo con lo
stesso DB il risultato è identico. I conteggi sopra dipendono dalla data del DB indicata nel report.
