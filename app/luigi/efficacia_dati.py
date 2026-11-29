"""Dati curati per la misura di efficacia Trivy vs grype.

VERITA_DI_BASE e' un insieme CURATO di CVE ad alta confidenza, confermate su
pacchetti a versione fissata (fonti NVD/OSV e una scansione Trivy reale del
29/11/2026). NON e' esaustivo: non elenca tutte le CVE presenti, quindi non
consente di misurare precisione o falsi positivi complessivi. Serve solo a
stimare il richiamo su un sottoinsieme noto.
"""

from __future__ import annotations

VERITA_DI_BASE: dict[tuple[str, str], set[str]] = {
    ("Django", "1.11.0"): {"CVE-2019-19844", "CVE-2020-7471", "CVE-2019-14234"},
    ("PyYAML", "3.12"): {"CVE-2017-18342", "CVE-2020-14343"},
    ("Flask", "0.12.2"): {"CVE-2023-30861"},
    ("requests", "2.19.1"): {"CVE-2018-18074"},
    ("Jinja2", "2.8"): {"CVE-2019-10906"},
}
