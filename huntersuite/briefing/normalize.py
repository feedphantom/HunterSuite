"""Normalization: clean text and detect entities, category, sector, geo.

Detection is keyword based and deliberately conservative: it labels what
the source says, it never attributes an incident to an actor by itself.
"""

from __future__ import annotations

import hashlib
import html
import re
import unicodedata

from .models import Item

_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_TAG = re.compile(r"<[^>]+>")

ACTORS = (
    "APT28",
    "APT29",
    "APT31",
    "APT32",
    "APT33",
    "APT34",
    "APT35",
    "APT36",
    "APT37",
    "APT38",
    "APT40",
    "APT41",
    "Lazarus",
    "Sandworm",
    "Turla",
    "Kimsuky",
    "Mustang Panda",
    "Volt Typhoon",
    "Salt Typhoon",
    "Flax Typhoon",
    "Midnight Blizzard",
    "Forest Blizzard",
    "Seashell Blizzard",
    "Star Blizzard",
    "Scattered Spider",
    "LockBit",
    "BlackCat",
    "ALPHV",
    "Cl0p",
    "RansomHub",
    "Play",
    "Akira",
    "Qilin",
    "Medusa",
    "Rhysida",
    "Hunters International",
    "NoName057",
    "Anonymous Sudan",
    "KillNet",
)

STATE_MARKERS = (
    "state-sponsored",
    "state sponsored",
    "patrocinado por el estado",
    "actor estatal",
    "russian",
    "ruso",
    "rusia",
    "chinese",
    "chino",
    "china",
    "iranian",
    "iraní",
    "irani",
    "north korea",
    "norcoreano",
    "corea del norte",
    "gru",
    "svr",
    "fsb",
    "mss",
    "rgb",
)

SECTORS = {
    "salud": (
        "hospital",
        "salud",
        "healthcare",
        "health",
        "clínica",
        "clinica",
        "sanitario",
    ),
    "energía": (
        "energía",
        "energia",
        "energy",
        "eléctric",
        "electric",
        "petróleo",
        "petroleo",
        "oil",
        "gas",
    ),
    "agua": ("agua", "water", "depuradora", "saneamiento"),
    "transporte": (
        "transporte",
        "transport",
        "ferrocarril",
        "rail",
        "aeropuerto",
        "airport",
        "aviación",
        "aviacion",
        "marítimo",
        "maritimo",
        "puerto",
    ),
    "finanzas": (
        "banco",
        "bank",
        "financier",
        "finance",
        "seguros",
        "insurance",
        "pagos",
        "payments",
    ),
    "administración": (
        "administración",
        "administracion",
        "government",
        "gobierno",
        "ministerio",
        "ayuntamiento",
        "municipal",
        "sector público",
        "sector publico",
    ),
    "telecomunicaciones": ("telecom", "operador", "isp", "5g"),
    "industria": (
        "industrial",
        "manufacturing",
        "fábrica",
        "fabrica",
        "ot ",
        "ics",
        "scada",
    ),
    "educación": (
        "universidad",
        "university",
        "educación",
        "educacion",
        "escuela",
        "school",
    ),
}

SPAIN_MARKERS = (
    "españa",
    "espana",
    "spain",
    "español",
    "espanol",
    "cataluña",
    "cataluna",
    "madrid",
    "barcelona",
    "valencia",
    "sevilla",
    "bilbao",
)
EU_MARKERS = (
    "europa",
    "europe",
    "european union",
    "unión europea",
    "union europea",
    "otan",
    "nato",
    "alemania",
    "germany",
    "francia",
    "france",
    "italia",
    "italy",
    "polonia",
    "poland",
    "ucrania",
    "ukraine",
    "reino unido",
    "united kingdom",
    "países bajos",
    "netherlands",
    "bélgica",
    "belgica",
    "belgium",
)

CATEGORY_MARKERS = (
    (
        "ransomware",
        ("ransomware", "extorsión", "extorsion", "double extortion", "leak site"),
    ),
    (
        "vulnerabilidades explotadas",
        (
            "known exploited",
            "explotada activamente",
            "actively exploited",
            "exploitation in the wild",
            "zero-day",
            "0-day",
            "kev",
        ),
    ),
    (
        "ciberespionaje",
        ("espionaje", "espionage", "ciberespionaje", "intelligence collection"),
    ),
    (
        "hacktivismo",
        ("hacktivis", "ddos", "denegación de servicio", "denegacion de servicio"),
    ),
    (
        "brechas de datos",
        (
            "brecha de datos",
            "data breach",
            "filtración de datos",
            "filtracion de datos",
            "datos expuestos",
            "exposed data",
        ),
    ),
    (
        "geopolítica",
        (
            "geopol",
            "sanciones",
            "sanctions",
            "elecciones",
            "elections",
            "guerra",
            "war",
        ),
    ),
    (
        "actores y campañas",
        ("campaña", "campana", "campaign", "apt", "threat actor", "actor de amenazas"),
    ),
)


def fold(text: str) -> str:
    """Lowercase and strip accents for matching."""
    decomposed = unicodedata.normalize("NFKD", text.lower())
    return "".join(char for char in decomposed if not unicodedata.combining(char))


def clean_text(text: str) -> str:
    without_tags = _TAG.sub(" ", text or "")
    return re.sub(r"\s+", " ", html.unescape(without_tags)).strip()


def content_hash(title: str, url: str, summary: str) -> str:
    payload = f"{title}\n{url}\n{summary}".encode()
    return hashlib.sha256(payload).hexdigest()


def detect_entities(text: str) -> dict[str, list[str]]:
    folded = fold(text)
    entities: dict[str, list[str]] = {}
    cves = sorted({match.upper() for match in _CVE.findall(text)})
    if cves:
        entities["cve"] = cves
    techniques = sorted(set(_TECHNIQUE.findall(text)))
    if techniques:
        entities["mitre"] = techniques
    actors = [actor for actor in ACTORS if fold(actor) in folded]
    if actors:
        entities["actor"] = actors
    sectors = [
        name
        for name, markers in SECTORS.items()
        if any(fold(marker) in folded for marker in markers)
    ]
    if sectors:
        entities["sector"] = sectors
    countries = []
    if any(fold(marker) in folded for marker in SPAIN_MARKERS):
        countries.append("España")
    if any(fold(marker) in folded for marker in EU_MARKERS):
        countries.append("Europa/OTAN")
    if countries:
        entities["geo"] = countries
    return entities


def detect_category(text: str, source_kind: str = "") -> str:
    if source_kind == "kev-json":
        return "vulnerabilidades explotadas"
    if source_kind == "ransomware-json":
        return "ransomware"
    folded = fold(text)
    for category, markers in CATEGORY_MARKERS:
        if any(fold(marker) in folded for marker in markers):
            return category
    return "general"


def normalize_item(item: Item, source_kind: str = "", source_region: str = "") -> Item:
    item.title = clean_text(item.title)
    item.summary = clean_text(item.summary)
    if not item.content_hash:
        item.content_hash = content_hash(item.title, item.url, item.summary)
    text = f"{item.title} {item.summary}"
    item.entities = detect_entities(text)
    if source_region == "es" and "España" not in item.entities.get("geo", []):
        item.entities.setdefault("geo", []).insert(0, "España")
    item.category = detect_category(text, source_kind)
    return item
