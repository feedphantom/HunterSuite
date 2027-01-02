"""Curated v1 source catalogue (design section 4).

Every source declares name, URL, type, language, frequency and terms.
Terms must be re-checked before any commercial use; being listed here is
not a licence. Sources without a public RSS/API stay disabled with the
reason recorded instead of being scraped.
"""

from __future__ import annotations

from .models import Source

_REVIEW = "Uso público; revisar condiciones antes de uso comercial."

CATALOG: tuple[Source, ...] = (
    Source(
        "incibe-avisos",
        "INCIBE-CERT avisos",
        "https://www.incibe.es/incibe-cert/alerta-temprana/avisos/feed",
        "rss",
        "oficial",
        "es",
        "es",
        "diaria",
        _REVIEW,
    ),
    Source(
        "ccn-cert",
        "CCN-CERT avisos y alertas",
        "https://www.ccn-cert.cni.es/es/seguridad-al-dia/avisos-ccn-cert.html",
        "web",
        "oficial",
        "es",
        "es",
        "diaria",
        "Sin RSS/API público localizado; no se raspa. Revisar si publican feed.",
        enabled=False,
    ),
    Source(
        "aepd",
        "AEPD notas y estadísticas",
        "https://www.aepd.es/prensa-y-comunicacion/notas-de-prensa",
        "web",
        "oficial",
        "es",
        "es",
        "mensual",
        "Estadísticas mensuales en PDF; CSV/JSON vía brechas.es. Sin RSS en el MVP.",
        enabled=False,
    ),
    Source(
        "brechas-es",
        "brechas.es (consulta puntual)",
        "https://brechas.es/mcp",
        "mcp",
        "ciudadano",
        "es",
        "es",
        "bajo demanda",
        "MCP search_breaches, máximo 100 búsquedas/día por IP; consultar, no copiar el registro.",
        enabled=False,
    ),
    Source(
        "enisa",
        "ENISA publicaciones",
        "https://www.enisa.europa.eu/news",
        "web",
        "oficial",
        "en",
        "eu",
        "semanal",
        "La web principal no ofrece RSS desde su relanzamiento; no se raspa.",
        enabled=False,
    ),
    Source(
        "cisa-kev",
        "CISA Known Exploited Vulnerabilities",
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "kev-json",
        "oficial",
        "en",
        "global",
        "diaria",
        "Catálogo público de CISA; atribuir la fuente.",
    ),
    Source(
        "cisa-advisories",
        "CISA advisories",
        "https://www.cisa.gov/cybersecurity-advisories/all.xml",
        "rss",
        "oficial",
        "en",
        "global",
        "diaria",
        _REVIEW,
    ),
    Source(
        "cert-eu",
        "CERT-EU security advisories",
        "https://cert.europa.eu/publications/security-advisories",
        "web",
        "oficial",
        "en",
        "eu",
        "diaria",
        "Feeds por categoría documentados por CERT-EU; confirmar URL exacta antes de activar.",
        enabled=False,
    ),
    Source(
        "anssi-cert-fr",
        "CERT-FR (ANSSI) avisos",
        "https://www.cert.ssi.gouv.fr/feed/",
        "rss",
        "oficial",
        "fr",
        "eu",
        "diaria",
        _REVIEW,
    ),
    Source(
        "ncsc-uk",
        "NCSC-UK informes y avisos",
        "https://www.ncsc.gov.uk/section/keep-up-to-date/reports-advisories",
        "web",
        "oficial",
        "en",
        "eu",
        "semanal",
        "Sin RSS estable confirmado en el MVP; no se raspa.",
        enabled=False,
    ),
    Source(
        "mandiant",
        "Mandiant / Google Threat Intelligence blog",
        "https://www.mandiant.com/resources/blog/rss.xml",
        "rss",
        "vendor",
        "en",
        "global",
        "semanal",
        _REVIEW,
    ),
    Source(
        "microsoft-security",
        "Microsoft Security Blog",
        "https://www.microsoft.com/en-us/security/blog/feed/",
        "rss",
        "vendor",
        "en",
        "global",
        "semanal",
        _REVIEW,
    ),
    Source(
        "unit42",
        "Palo Alto Networks Unit 42",
        "https://unit42.paloaltonetworks.com/feed/",
        "rss",
        "vendor",
        "en",
        "global",
        "semanal",
        _REVIEW,
    ),
    Source(
        "eset-welivesecurity",
        "ESET WeLiveSecurity",
        "https://www.welivesecurity.com/en/rss/feed/",
        "rss",
        "vendor",
        "en",
        "global",
        "semanal",
        _REVIEW,
    ),
    Source(
        "kaspersky-securelist",
        "Kaspersky Securelist",
        "https://securelist.com/feed/",
        "rss",
        "vendor",
        "en",
        "global",
        "semanal",
        _REVIEW,
    ),
    Source(
        "sentinelone-labs",
        "SentinelOne Labs",
        "https://www.sentinelone.com/labs/feed/",
        "rss",
        "vendor",
        "en",
        "global",
        "semanal",
        _REVIEW,
    ),
    Source(
        "elastic-security-labs",
        "Elastic Security Labs",
        "https://www.elastic.co/security-labs/rss/feed.xml",
        "rss",
        "vendor",
        "en",
        "global",
        "semanal",
        _REVIEW,
    ),
    Source(
        "proofpoint",
        "Proofpoint blog",
        "https://www.proofpoint.com/us/blog/rss.xml",
        "rss",
        "vendor",
        "en",
        "global",
        "semanal",
        _REVIEW,
    ),
    Source(
        "crowdstrike-blog",
        "CrowdStrike blog",
        "https://www.crowdstrike.com/en-us/blog/feed/",
        "rss",
        "vendor",
        "en",
        "global",
        "semanal",
        _REVIEW,
    ),
    Source(
        "ransomware-live",
        "ransomware.live víctimas recientes",
        "https://api.ransomware.live/v2/recentvictims",
        "ransomware-json",
        "reclamacion",
        "en",
        "global",
        "diaria",
        "Reclamaciones de actores de ransomware: etiquetar como no confirmadas.",
    ),
)


def catalog() -> tuple[Source, ...]:
    return CATALOG


def enabled_sources(ids: list[str] | None = None) -> list[Source]:
    sources = [source for source in CATALOG if source.enabled]
    if ids:
        wanted = set(ids)
        sources = [source for source in sources if source.id in wanted]
    return sources


def source_by_id(source_id: str) -> Source | None:
    for source in CATALOG:
        if source.id == source_id:
            return source
    return None
