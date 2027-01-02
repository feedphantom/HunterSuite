"""Deterministic Spanish template rendering (design section 8).

Format: number and emoji outside the bold, bold only on the short title
and labels, no hyphen lists, sources with dates, closing
«Qué debería vigilar hoy». No LLM in this tranche: every sentence is
built from collected fields, and missing data is stated, not invented.
"""

from __future__ import annotations

from datetime import UTC, datetime

from .models import Briefing, Story
from .sources import source_by_id

CATEGORY_EMOJI = {
    "ransomware": "🔒",
    "vulnerabilidades explotadas": "🛠️",
    "ciberespionaje": "🕵️",
    "hacktivismo": "📣",
    "brechas de datos": "🗂️",
    "geopolítica": "🌍",
    "actores y campañas": "🎯",
    "general": "📰",
}

_WATCH_BY_CATEGORY = {
    "ransomware": "nuevas víctimas publicadas por el grupo y reutilización de los datos robados para extorsión o phishing",
    "vulnerabilidades explotadas": "parcheo de los productos afectados y búsqueda de explotación en los registros propios",
    "ciberespionaje": "nuevos indicadores de la campaña y objetivos adicionales en Europa",
    "hacktivismo": "reivindicaciones nuevas y posibles saltos de DDoS a intrusiones",
    "brechas de datos": "confirmación oficial del alcance y campañas de phishing que reutilicen los datos",
    "geopolítica": "respuesta oficial y posibles operaciones encubiertas asociadas",
    "actores y campañas": "nuevas víctimas, infraestructura y técnicas de la campaña",
    "general": "confirmación adicional y evolución en las próximas 24 horas",
}


def _short_title(title: str, limit: int = 90) -> str:
    title = title.strip()
    if len(title) <= limit:
        return title
    return title[: limit - 1].rstrip() + "…"


def _date_text(moment: datetime | None) -> str:
    if moment is None:
        return "sin fecha en la fuente"
    return moment.astimezone(UTC).strftime("%Y-%m-%d")


def _sources_line(story: Story) -> str:
    parts = []
    for item in story.items:
        source = source_by_id(item.source_id)
        name = source.name if source else item.source_id
        parts.append(f"{name} ({_date_text(item.published_at)}): {item.url}")
    return " · ".join(parts)


def _targets(story: Story) -> str:
    bits = []
    sectors = story.entities.get("sector", [])
    geo = story.entities.get("geo", [])
    if sectors:
        bits.append("sectores: " + ", ".join(sectors))
    if geo:
        bits.append("ámbito: " + ", ".join(geo))
    return "; ".join(bits) if bits else "no consta en las fuentes recogidas"


def _actor_line(story: Story) -> str:
    if story.actor:
        names = ", ".join(
            (source_by_id(item.source_id).name if source_by_id(item.source_id) else item.source_id)
            for item in story.items
        )
        return f"{story.actor} (según {names}; confianza {story.confidence})"
    return "sin atribución en las fuentes recogidas"


def _why_it_matters(story: Story) -> str:
    geo = story.entities.get("geo", [])
    if "España" in geo:
        scope = "afecta directamente a España"
    elif "Europa/OTAN" in geo:
        scope = "afecta al entorno europeo/OTAN"
    else:
        scope = "tiene alcance global y puede replicarse en Europa"
    return f"Es una historia de {story.category} que {scope}."


def render_story(index: int, story: Story) -> str:
    emoji = CATEGORY_EMOJI.get(story.category, "📰")
    techniques = story.entities.get("mitre", [])
    lines = [
        f"{index}. {emoji} **{_short_title(story.title)}**",
        f"**Qué pasó:** {story.summary or 'La fuente no aporta resumen; consultar el enlace.'}",
        f"**Actor:** {_actor_line(story)}",
        f"**Objetivos:** {_targets(story)}",
    ]
    if techniques:
        lines.append(f"**TTPs MITRE:** {', '.join(techniques)} (nombradas por la fuente)")
    if story.context:
        ctx = story.context
        bits = []
        if ctx.get("aliases"):
            bits.append("alias: " + ", ".join(ctx["aliases"]))
        if ctx.get("sectors"):
            bits.append("sectores habituales: " + ", ".join(ctx["sectors"]))
        if ctx.get("techniques"):
            bits.append("técnicas conocidas: " + ", ".join(ctx["techniques"]))
        if ctx.get("mitre_group"):
            bits.append("grupo MITRE " + ctx["mitre_group"])
        if bits:
            lines.append(
                "**Contexto APTHunter:** "
                + "; ".join(bits)
                + ". Contexto histórico del actor, no atribución de esta historia."
            )
    lines += [
        f"**Por qué importa:** {_why_it_matters(story)}",
        f"**Qué vigilar:** {_WATCH_BY_CATEGORY.get(story.category, _WATCH_BY_CATEGORY['general'])}.",
        f"**Valoración CTI:** puntuación {story.score} ({'; '.join(story.reasons)}).",
        f"**Fuentes:** {_sources_line(story)}",
    ]
    return "\n".join(lines)


def render_briefing(briefing: Briefing) -> str:
    header = [
        f"**Briefing CTI {briefing.date}**",
        "Generado por HunterSuite a partir de fuentes públicas; borrador pendiente de revisión humana.",
        "",
    ]
    if not briefing.stories:
        body = ["Sin historias en la ventana analizada. Revisar el estado de las fuentes."]
    else:
        body = []
        for index, story in enumerate(briefing.stories, start=1):
            body.append(render_story(index, story))
            body.append("")
    closing = ["**Qué debería vigilar hoy**"]
    if briefing.stories:
        top = briefing.stories[:3]
        for story in top:
            closing.append(
                f"• {_short_title(story.title, 70)}: "
                f"{_WATCH_BY_CATEGORY.get(story.category, _WATCH_BY_CATEGORY['general'])}."
            )
    else:
        closing.append("• Que las fuentes vuelvan a responder y no se haya perdido ninguna historia.")
    if briefing.failures:
        closing.append("")
        closing.append("**Fuentes con fallo en esta ejecución:** " + " · ".join(briefing.failures))
    return "\n".join(header + body + closing).strip() + "\n"
