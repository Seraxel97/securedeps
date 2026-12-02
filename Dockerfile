# SecureDeps — immagine eseguibile del check-up di sicurezza delle dipendenze.
# Read-only: non modifica, installa o sfrutta nulla sul progetto analizzato.
#
# Uso:
#   docker build -t securedeps .
#   docker run --rm -v "$PWD":/work:ro -v "$PWD/out":/out securedeps scansiona /work --out /out
#
# I binari degli scanner sono presi dalle immagini ufficiali (multi-stage), così non
# dipendiamo da script di installazione o da nomi di release.
#
# NB: questa immagine copre il flusso d'uso (scansiona, gate) con Trivy (CVE +
# misconfigurazioni), Syft (SBOM) e Gitleaks (segreti). Il comando `efficacia`, che
# confronta Trivy e grype, richiede grype e non è incluso qui per tenere l'immagine leggera.

# Versioni pinnate per riproducibilità (aggiornare consapevolmente).
FROM aquasec/trivy:0.77.0 AS trivy
FROM anchore/syft:v1.57.2 AS syft
FROM zricethezav/gitleaks:v8.30.1 AS gitleaks

FROM python:3.12-slim

# git serve a Gitleaks per la cronologia; ca-certificates per il download del DB.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Binari degli scanner dalle immagini ufficiali.
COPY --from=trivy    /usr/local/bin/trivy  /usr/local/bin/trivy
COPY --from=syft     /syft                 /usr/local/bin/syft
COPY --from=gitleaks /usr/bin/gitleaks     /usr/local/bin/gitleaks

# Codice dell'app (come root, poi l'utente scanner lo legge soltanto).
COPY app/    /opt/securedeps/app/
COPY config/ /opt/securedeps/config/

# Utente non-root creato PRIMA del download: così il DB è già suo e non serve
# un `chown -R` finale, che duplicherebbe gigabyte di cache in un nuovo layer.
RUN useradd --create-home scanner
USER scanner
ENV HOME=/home/scanner \
    PYTHONPATH=/opt/securedeps \
    TRIVY_CACHE_DIR=/home/scanner/.cache/trivy

# DB delle vulnerabilità scaricato ora (come scanner), così lo scan gira senza rete.
RUN trivy fs --download-db-only --cache-dir "$TRIVY_CACHE_DIR"

# Entrypoint della GitHub Action: copiato in fondo per non invalidare il layer
# del DB. Arriva già con il bit eseguibile (0755) e world-readable, così l'utente
# scanner può eseguirlo pur essendo di proprietà di root. Usato solo quando
# action.yml lo imposta come entrypoint; l'uso da CLI resta su ENTRYPOINT qui sotto.
COPY entrypoint.sh /entrypoint.sh

WORKDIR /work
ENTRYPOINT ["python", "-m", "app.luigi"]
CMD ["--help"]
