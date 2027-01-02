"""APTHunter-style actor context from a small local table.

APTHunter is a separate application in the suite and is not importable
from HunterSuite, so week 2 ships a curated local subset (aliases,
habitual sectors, well-known techniques, MITRE group id where certain).
This is historical context about an actor named by a source; it never
attributes the story itself. Attribution stays «según <fuente>».
"""

from __future__ import annotations

from .models import Story

# name -> context. Techniques are the actor's widely documented TTPs,
# labelled as known techniques, not as observed in the story.
ACTOR_CONTEXT: dict[str, dict] = {
    "APT28": {
        "aliases": ["Fancy Bear", "Forest Blizzard", "Sofacy"],
        "sectors": ["gobierno", "defensa", "energía"],
        "techniques": ["T1566 Phishing", "T1078 Valid Accounts", "T1110 Brute Force"],
        "mitre_group": "G0007",
    },
    "APT29": {
        "aliases": ["Cozy Bear", "Midnight Blizzard", "Nobelium"],
        "sectors": ["gobierno", "diplomacia", "tecnología"],
        "techniques": ["T1078 Valid Accounts", "T1550 Use Alternate Authentication Material"],
        "mitre_group": "G0016",
    },
    "APT41": {
        "aliases": ["Winnti", "Double Dragon"],
        "sectors": ["salud", "telecomunicaciones", "videojuegos"],
        "techniques": ["T1190 Exploit Public-Facing Application", "T1078 Valid Accounts"],
        "mitre_group": "G0096",
    },
    "Lazarus": {
        "aliases": ["Hidden Cobra", "Diamond Sleet"],
        "sectors": ["finanzas", "criptomonedas", "defensa"],
        "techniques": ["T1566 Phishing", "T1204 User Execution"],
        "mitre_group": "G0032",
    },
    "Sandworm": {
        "aliases": ["Seashell Blizzard", "Voodoo Bear"],
        "sectors": ["energía", "gobierno", "transporte"],
        "techniques": ["T1190 Exploit Public-Facing Application", "T1486 Data Encrypted for Impact"],
        "mitre_group": "G0034",
    },
    "Turla": {
        "aliases": ["Snake", "Venomous Bear"],
        "sectors": ["gobierno", "diplomacia", "defensa"],
        "techniques": ["T1566 Phishing", "T1071 Application Layer Protocol"],
        "mitre_group": "G0010",
    },
    "Kimsuky": {
        "aliases": ["Emerald Sleet", "Velvet Chollima"],
        "sectors": ["gobierno", "academia", "defensa"],
        "techniques": ["T1566 Phishing", "T1059 Command and Scripting Interpreter"],
        "mitre_group": "G0094",
    },
    "Mustang Panda": {
        "aliases": ["Bronze President", "Earth Preta"],
        "sectors": ["gobierno", "diplomacia", "ONG"],
        "techniques": ["T1566 Phishing", "T1204 User Execution"],
        "mitre_group": "G0129",
    },
    "Volt Typhoon": {
        "aliases": ["Bronze Silhouette", "Vanguard Panda"],
        "sectors": ["energía", "agua", "transporte", "telecomunicaciones"],
        "techniques": ["T1078 Valid Accounts", "T1003 OS Credential Dumping"],
        "mitre_group": "",
    },
    "Salt Typhoon": {
        "aliases": ["GhostEmperor", "Earth Estries"],
        "sectors": ["telecomunicaciones", "gobierno"],
        "techniques": ["T1190 Exploit Public-Facing Application", "T1078 Valid Accounts"],
        "mitre_group": "",
    },
    "Scattered Spider": {
        "aliases": ["UNC3944", "Octo Tempest"],
        "sectors": ["telecomunicaciones", "finanzas", "comercio"],
        "techniques": ["T1566 Phishing", "T1078 Valid Accounts", "T1621 MFA Request Generation"],
        "mitre_group": "",
    },
    "LockBit": {
        "aliases": ["LockBit 3.0"],
        "sectors": ["industria", "salud", "administración"],
        "techniques": ["T1486 Data Encrypted for Impact", "T1567 Exfiltration Over Web Service"],
        "mitre_group": "",
    },
    "Cl0p": {
        "aliases": ["Clop", "TA505"],
        "sectors": ["comercio", "finanzas", "salud"],
        "techniques": ["T1190 Exploit Public-Facing Application", "T1567 Exfiltration Over Web Service"],
        "mitre_group": "",
    },
    "Qilin": {
        "aliases": ["Agenda"],
        "sectors": ["salud", "industria", "administración"],
        "techniques": ["T1486 Data Encrypted for Impact", "T1567 Exfiltration Over Web Service"],
        "mitre_group": "",
    },
    "NoName057": {
        "aliases": ["NoName057(16)"],
        "sectors": ["administración", "transporte", "finanzas"],
        "techniques": ["T1498 Network Denial of Service"],
        "mitre_group": "",
    },
}

_ALIAS_INDEX = {alias.casefold(): name for name, ctx in ACTOR_CONTEXT.items() for alias in [name, *ctx["aliases"]]}


def actor_context(name: str) -> dict:
    """Context for an actor name or alias; {} when unknown."""
    canonical = _ALIAS_INDEX.get((name or "").strip().casefold())
    if canonical is None:
        return {}
    return {"actor": canonical, **ACTOR_CONTEXT[canonical]}


def enrich_story(story: Story) -> Story:
    """Attach local actor context when a source named a known actor."""
    if story.actor and not story.context:
        story.context = actor_context(story.actor)
    return story
