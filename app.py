"""Local suite launcher, search, collection controls, delivery and backup UI."""
from __future__ import annotations

import ipaddress
import json
import sqlite3
from datetime import date, datetime
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

import streamlit as st

from hunter_bridge import (
    deliveries,
    index_stats,
    list_cases,
    mark_delivery,
    remove_search_items,
    render_case_handoff,
    search_count,
    search_index,
    suite_data_dir,
)
from hunter_common import make_bundle, render_brand_footer, setup_page, t
from huntersuite import backups, catalog, health, installer, manager
from huntersuite.config import APPS, app_root, backup_targets
from huntersuite.search_tools import (
    SEVERITY_ORDER,
    clean_params,
    delete_saved_search,
    empty_params,
    escape_snippet,
    facet_counts,
    facet_options,
    group_by_entity,
    load_saved_searches,
    params_from_query,
    params_to_query,
    save_search,
    search_kwargs,
)
from ui_states import (
    PRIMARY_SHORTCUT,
    empty_state,
    error_state,
    loading,
    render_ui_preferences,
)


def problem(error): error_state(error)


def display_time(value):
    if value is None or value=="": return "—"
    try:
        stamp=datetime.fromtimestamp(value,ZoneInfo("Europe/Madrid")) if isinstance(value,(int,float)) else datetime.fromisoformat(str(value).replace("Z","+00:00")).astimezone(ZoneInfo("Europe/Madrid"))
        return stamp.strftime("%d/%m/%Y %H:%M:%S %Z")
    except (ValueError,TypeError,OverflowError,OSError): return str(value)


def _prepare_application(name):
    with st.status(t("Preparando ", "Preparing ") + name, expanded=True) as progress:
        installation = installer.prepare(name, progress=lambda es, en: progress.write(t(es, en)))
        if not installation.get("ready"):
            raise ValueError(t("La aplicación no ha quedado preparada: ", "The application is not ready: ") + name)
        progress.update(label=name + t(" preparada", " ready"), state="complete", expanded=False)


def _start_application(name):
    if manager.health(name):
        st.info(name + t(" ya está abierta.", " is already open."))
        return False
    if manager.port_busy(APPS[name]):
        raise ValueError(t("Puerto ocupado; se conserva el proceso existente de ", "Port occupied; preserving the existing process for ") + name)
    _prepare_application(name)
    with loading(name):
        manager.start(name)
    return True


def control():
    st.subheader(t("Tus herramientas, en un solo lugar","Your tools in one place"))
    st.caption(t("Inicia cada aplicación con su propio entorno. El panel solo detiene procesos que él mismo haya iniciado.",
                 "Each application uses its own environment. The panel only stops processes it started."))
    st.caption(t("Al pulsar Iniciar, las aplicaciones ausentes se descargan de GitHub y se prepara su entorno. La primera instalación requiere Git y conexión; las carpetas existentes se conservan.",
                 "When you click Start, missing applications are downloaded from GitHub and their environment is prepared. The first installation requires Git and a connection; existing folders are preserved."))
    a,b,c=st.columns(3)
    if a.button(t("Preparar e iniciar todas","Prepare and start all"),type="primary",width="stretch"):
        for name in APPS:
            try:
                if _start_application(name):
                    st.success(name)
            except (ValueError,OSError) as error: problem(error)
    if b.button(t("Actualizar estado","Refresh status"),width="stretch"): pass
    stop_confirm=c.checkbox(t("Confirmar detener las gestionadas","Confirm stop managed apps"))
    if c.button(t("Detener aplicaciones gestionadas","Stop managed applications"),disabled=not stop_confirm,width="stretch"):
        for name in APPS:
            try:
                if manager.status(name)["managed"]: manager.stop(name)
            except (ValueError,OSError) as error: problem(error)
    if st.button(t("Preparar todas las aplicaciones", "Prepare all applications"), key="prepare_all_apps"):
        for name in APPS:
            try:
                if manager.health(name) or manager.port_busy(APPS[name]):
                    st.info(name + t(" está en uso; se conserva su instalación.", " is in use; its installation is preserved."))
                    continue
                _prepare_application(name)
            except (ValueError, OSError) as error:
                problem(error)
    for name,port in APPS.items():
        with st.container(border=True):
            title,launch,stop,link=st.columns([3,1,1,1])
            try:
                state=manager.status(name)
                installation=installer.installation_status(name)
            except (ValueError,OSError) as error: title.error(str(error)); continue
            title.markdown("#### "+name)
            title.caption(("🟢 " if state["running"] else "⚪ ")+t("Abierta","Running") if state["running"] else t("Detenida","Stopped"))
            title.caption(f"127.0.0.1:{port} · "+str(app_root(name)))
            installation_labels = {
                "ready": t("Lista", "Ready"),
                "missing": t("Sin descargar", "Not downloaded"),
                "needs_environment": t("Falta preparar el entorno", "Environment setup required"),
                "conflict": t("Carpeta incompatible", "Folder conflict"),
            }
            title.caption(installation_labels.get(installation["state"], installation["state"]))
            if installation.get("pinned_version"):
                version_caption=t("Versión fijada ","Pinned version ")+installation["pinned_version"]
                if installation.get("installed_version"):
                    version_caption+=t(" · instalada "," · installed ")+installation["installed_version"]
                if installation.get("matches_pin") is False:
                    version_caption+=t(" · no es la combinación fijada"," · not the pinned combination")
                elif installation.get("matches_pin") is None and installation["state"]!="missing":
                    version_caption+=t(" · procedencia sin verificar"," · provenance unverified")
                title.caption(version_caption)
            title.link_button(t("Repositorio ↗", "Repository ↗"), installation["repository"].removesuffix(".git"))
            if installation["state"] == "conflict":
                title.warning(t("La carpeta de destino existe pero no contiene una aplicación válida. Revísala o cambia la carpeta raíz; no se sobrescribe.", "The destination folder exists but does not contain a valid application. Check it or change the applications root; it is not overwritten."))
            launch_label = (t("Descargar e iniciar", "Download and start") if installation["state"] == "missing"
                            else t("Preparar e iniciar", "Prepare and start") if installation["state"] == "needs_environment"
                            else t("Iniciar", "Start"))
            if launch.button(launch_label,key="start_"+name,disabled=state["port_busy"] or installation["state"] == "conflict",width="stretch"):
                try:
                    _start_application(name)
                    st.rerun()
                except (ValueError,OSError) as error: problem(error)
            if stop.button(t("Detener","Stop"),key="stop_"+name,disabled=not state["managed"],width="stretch"):
                try: manager.stop(name); st.rerun()
                except (ValueError,OSError) as error: problem(error)
            link.link_button(t("Abrir ↗","Open ↗"),f"http://127.0.0.1:{port}",disabled=not state["running"],width="stretch")
            if state["port_busy"] and not state["running"]: st.warning(t("Puerto ocupado por un servicio que no responde como Streamlit.","Port occupied by a service that is not responding as Streamlit."))


def _search_fetch(params, page, page_size):
    """One page of results + real total; no apps selected = no search."""
    if not params["producers"]:
        return [], 0
    kwargs = search_kwargs(params)
    rows = search_index(params["query"], limit=page_size,
                        offset=page * page_size, **kwargs)
    return rows, search_count(params["query"], **kwargs)


def _search_apply(params, *, sync_widgets=False):
    """Store params and fetch the first page.

    ``sync_widgets`` also writes the widget keys, so it may only run
    before the search widgets are instantiated in this run
    (saved-search loads and shareable links go through a pending
    slot + rerun for exactly that reason). A form submit already
    holds the widget values and must not touch their keys.
    """
    params = clean_params(params)
    page_size = st.session_state.get("suite_search_page_size", 25)
    rows, total = _search_fetch(params, 0, page_size)
    st.session_state["suite_search_params"] = params
    st.session_state["suite_search_context"] = {
        "query": params["query"].strip(), "apps": list(params["producers"])}
    st.session_state["search_results"] = rows
    st.session_state["suite_search_total"] = total
    st.session_state["suite_search_page"] = 0
    st.session_state["suite_search_page_size_used"] = page_size
    st.session_state.pop("suite_search_entity_cache", None)
    if not sync_widgets:
        return
    st.session_state["suite_search_query"] = params["query"]
    st.session_state["suite_search_apps"] = list(params["producers"])
    st.session_state["suite_search_severities"] = list(params["severities"])
    st.session_state["suite_search_kinds"] = list(params["kinds"])
    st.session_state["suite_search_entity_types"] = list(params["entity_types"])
    st.session_state["suite_search_case"] = params["case_id"]
    for key, value in (("suite_search_since", params["since"]),
                       ("suite_search_until", params["until"])):
        try:
            st.session_state[key] = date.fromisoformat(value) if value else None
        except ValueError:
            st.session_state[key] = None


def _search_result_row(row):
    with st.expander(f"{row['producer']} · {row['title']}"):
        if row.get("snippet"):
            # Snippet text is unescaped in the index; escape everything
            # and let only the <mark> highlight through.
            st.markdown(escape_snippet(row["snippet"]),
                        unsafe_allow_html=True)
        st.text(row["summary"])
        meta = [row.get("severity", "info"), row.get("kind", ""),
                row["source"], row["observed_at"]]
        if row.get("case_label"):
            meta.append(t("caso: ", "case: ") + row["case_label"])
        st.caption(" · ".join(part for part in meta if part))
        if row["entity_values"]:
            st.write(row["entity_values"])
        if row["source_url"]:
            st.link_button(t("Fuente ↗", "Source ↗"), row["source_url"])
        if row["case_id"]:
            st.link_button(t("Abrir expediente ↗", "Open case ↗"),
                           "http://127.0.0.1:8512/?"
                           + urlencode({"case_id": row["case_id"]}))


def searching():
    st.subheader(t("Buscador de la suite", "Suite search"))
    st.caption(t("Busca en resultados ya guardados por las aplicaciones seleccionadas y sus expedientes, con facetas, paginación y vista por entidad. La búsqueda y la actualización del índice consultan datos locales; para una IP pública puedes abrir su consulta de reputación en InfoHunter. ReverseHunter no guarda datos propios: su índice se reconstruye desde los bundles enviados a expedientes y de los análisis que indexaste explícitamente allí (opt-in), no desde las muestras. Una coincidencia previa no establece identidad ni atribución.",
                 "Search results already saved by the selected applications and their cases, with facets, pagination and a by-entity view. Search and index refresh use local data; for a public IP you can open a reputation lookup in InfoHunter. ReverseHunter stores no data of its own: its index is rebuilt from bundles sent to cases and analyses you explicitly indexed there (opt-in), never from samples. A prior match does not establish identity or attribution."))
    # Shareable link (?q=…&sev=…) and saved-search loads apply before
    # any search widget exists in this run.
    pending = st.session_state.pop("suite_search_pending", None)
    if pending is None and "suite_search_params" not in st.session_state \
            and not st.session_state.get("suite_search_qp_done"):
        st.session_state["suite_search_qp_done"] = True
        pending = params_from_query(dict(st.query_params))
    if pending is not None:
        _search_apply(pending, sync_widgets=True)
    if st.button(t("Actualizar índice desde datos locales", "Refresh index from local data")):
        with st.spinner(t("Indexando…", "Indexing…")):
            report = catalog.refresh_index()
        st.dataframe(report, hide_index=True, width="stretch")
    stats = index_stats()
    if stats:
        st.dataframe(stats, hide_index=True, width="stretch")
    params = st.session_state.get("suite_search_params") or {
        **empty_params(), "producers": list(APPS)}
    try:
        counts = facet_counts(params)
    except (ValueError, sqlite3.Error):
        counts = {"producers": {}, "severities": {}, "kinds": {},
                  "entity_types": {}, "cases": {}, "total": 0}
    case_titles = {}
    try:
        case_titles = {case["id"]: case["title"]
                       for case in list_cases(include_closed=True)}
    except (ValueError, sqlite3.Error):
        pass

    def counted(facet):
        return lambda value: f"{value} ({counts[facet].get(value, 0)})"

    for key, default in (("suite_search_query", ""),
                         ("suite_search_apps", list(APPS)),
                         ("suite_search_severities", []),
                         ("suite_search_kinds", []),
                         ("suite_search_entity_types", []),
                         ("suite_search_case", ""),
                         ("suite_search_since", None),
                         ("suite_search_until", None)):
        st.session_state.setdefault(key, default)
    with st.form("global_search"):
        query = st.text_input(t("Dominio, IP, actor, CVE o texto", "Domain, IP, actor, CVE or text"),
                              max_chars=500, key="suite_search_query",
                              help=t("Términos con AND, \"frase exacta\", prefijo con *; sin acentos también encuentra.",
                                     "Terms are ANDed, \"exact phrase\", prefix with *; accents are folded."))
        apps = st.multiselect(t("Aplicaciones", "Applications"), list(APPS),
                              key="suite_search_apps",
                              format_func=counted("producers"))
        col_a, col_b, col_c = st.columns(3)
        severities = col_a.multiselect(
            t("Severidad", "Severity"),
            facet_options(counts["severities"],
                          st.session_state["suite_search_severities"],
                          order=SEVERITY_ORDER),
            key="suite_search_severities", format_func=counted("severities"))
        kinds = col_b.multiselect(
            "Kind",
            facet_options(counts["kinds"],
                          st.session_state["suite_search_kinds"]),
            key="suite_search_kinds", format_func=counted("kinds"))
        entity_types = col_c.multiselect(
            t("Tipo de entidad", "Entity type"),
            facet_options(counts["entity_types"],
                          st.session_state["suite_search_entity_types"]),
            key="suite_search_entity_types",
            format_func=counted("entity_types"))
        case_options = [""] + facet_options(
            counts["cases"],
            [st.session_state["suite_search_case"]]
            if st.session_state["suite_search_case"] else [])
        case_id = st.selectbox(
            t("Expediente", "Case"), case_options, key="suite_search_case",
            format_func=lambda value: "Todos / All" if not value else
            f"{case_titles.get(value, value)} ({counts['cases'].get(value, 0)})")
        col_d, col_e = st.columns(2)
        since = col_d.date_input(t("Desde", "From"), key="suite_search_since")
        until = col_e.date_input(t("Hasta", "To"), key="suite_search_until")
        submitted = st.form_submit_button(t("Buscar", "Search"), type="primary",
                                          shortcut=PRIMARY_SHORTCUT)
    if submitted:
        _search_apply({
            "query": query.strip(), "producers": list(apps),
            "severities": list(severities), "kinds": list(kinds),
            "entity_types": list(entity_types), "case_id": case_id,
            "since": since.isoformat() if since else "",
            "until": until.isoformat() if until else ""})
        params = st.session_state["suite_search_params"]
        share = params_to_query(params)
        for key in ("q", "apps", "sev", "kind", "tipo", "caso",
                    "desde", "hasta"):
            if key in share:
                st.query_params[key] = share[key]
            elif key in st.query_params:
                del st.query_params[key]
    # Saved searches (local JSON in the suite data dir, no network).
    saved = load_saved_searches()
    col_f, col_g, col_h = st.columns([3, 1, 1])
    chosen = col_f.selectbox(
        t("Búsquedas guardadas", "Saved searches"),
        [entry["name"] for entry in saved], key="suite_search_saved",
        placeholder=t("Ninguna guardada", "None saved"))
    if col_g.button(t("Cargar", "Load"), disabled=not saved,
                    width="stretch"):
        entry = next(item for item in saved if item["name"] == chosen)
        st.session_state["suite_search_pending"] = entry["params"]
        st.rerun()
    if col_h.button(t("Borrar", "Delete"), disabled=not saved,
                    width="stretch"):
        delete_saved_search(chosen)
        st.rerun()
    col_i, col_j = st.columns([3, 1])
    save_name = col_i.text_input(t("Nombre para guardar la búsqueda actual",
                                   "Name to save the current search"),
                                 key="suite_search_save_name", max_chars=80)
    if col_j.button(t("Guardar", "Save"), width="stretch",
                    disabled="suite_search_params" not in st.session_state):
        try:
            save_search(save_name, st.session_state["suite_search_params"])
            st.rerun()
        except ValueError as error:
            problem(error)
    share = params_to_query(params)
    if share and "suite_search_params" in st.session_state:
        st.caption(t("Enlace compartible (mismo panel local):",
                     "Shareable link (same local panel):"))
        st.code("?" + urlencode(share), language=None)
    rows = st.session_state.get("search_results", [])
    total = st.session_state.get("suite_search_total", 0)
    page = st.session_state.get("suite_search_page", 0)
    page_size = st.selectbox(t("Resultados por página", "Results per page"),
                             [10, 25, 50], index=1,
                             key="suite_search_page_size")
    if "suite_search_params" in st.session_state and \
            page_size != st.session_state.get("suite_search_page_size_used"):
        _search_apply(params)
        rows = st.session_state["search_results"]
        total = st.session_state["suite_search_total"]
        page = 0
    pages = max(1, -(-total // page_size)) if total else 1
    st.caption(t(f"Resultados: {total} en total · página {page + 1} de {pages} · mostrando {len(rows)}",
                 f"Results: {total} total · page {page + 1} of {pages} · showing {len(rows)}"))
    context = st.session_state.get("suite_search_context")
    if context:
        if not context["apps"]:
            st.warning(t("Selecciona al menos una aplicación para buscar en el índice local.", "Select at least one application to search the local index."))
        elif not rows:
            empty_state(t("No hay coincidencias guardadas en las aplicaciones seleccionadas. Este resultado no determina si una IP es maliciosa o segura.", "No saved matches in the selected applications. This result does not determine whether an IP is malicious or safe."), filtered=True)
        try:
            address = ipaddress.ip_address(context["query"])
        except ValueError:
            address = None
        if address is not None and address.is_global and not address.is_multicast and '%' not in context["query"]:
            url = f"http://127.0.0.1:{APPS['InfoHunter']}/?" + urlencode({"section": "ip-reputation", "ip": str(address), "lang": st.session_state.get("ui_language", "es")})
            st.link_button(t("Consultar reputación de esta IP en InfoHunter ↗", "Check this IP in InfoHunter ↗"), url)
            st.caption(t("IP de la última búsqueda: {ip}. El enlace abre InfoHunter con esa IP rellenada. Elige AbuseIPDB o RIPEstat y pulsa Consultar allí. Si la app está detenida, iníciala desde Aplicaciones.", "Last searched IP: {ip}. The link opens InfoHunter with that IP prefilled. Choose AbuseIPDB or RIPEstat and click Query there. If the app is stopped, start it from Applications.").format(ip=str(address)))
    view = st.radio(t("Vista", "View"),
                    ["results", "entities"], horizontal=True,
                    key="suite_search_view",
                    format_func=lambda value: "Resultados / Results"
                    if value == "results" else "Por entidad / By entity")
    if view == "entities" and rows:
        signature = json.dumps(params, sort_keys=True)
        cache = st.session_state.get("suite_search_entity_cache") or {}
        if cache.get("signature") != signature:
            entity_rows = search_index(params["query"], limit=1000,
                                       **search_kwargs(params)) \
                if params["producers"] else []
            cache = {"signature": signature, "rows": entity_rows}
            st.session_state["suite_search_entity_cache"] = cache
        groups = group_by_entity(cache["rows"])
        st.caption(t(f"{len(groups)} entidad(es) en {len(cache['rows'])} resultado(s) (máx. 1000). Que una entidad aparezca en varias herramientas es una pista a revisar, no una atribución.",
                     f"{len(groups)} entit(ies) across {len(cache['rows'])} result(s) (max 1000). An entity appearing in several tools is a lead to review, not attribution."))
        for group in groups:
            label = (f"{group['entity']} · "
                     f"{', '.join(group['producers'])} · "
                     f"{group['count']} resultado(s)")
            with st.expander(label):
                if group["types"]:
                    st.caption(t("Tipo: ", "Type: ")
                               + ", ".join(group["types"]))
                if group["cases"]:
                    st.caption(t("Expedientes: ", "Cases: ") + ", ".join(
                        case["label"] for case in group["cases"]))
                for row in group["rows"]:
                    st.write(f"[{row['producer']}] {row['title']}"
                             + (f" · {row['case_label']}"
                                if row.get("case_label") else ""))
    else:
        for row in rows:
            _search_result_row(row)
    col_k, col_l = st.columns(2)
    if col_k.button(t("← Anterior", "← Previous"), disabled=page <= 0,
                    width="stretch"):
        new_page = page - 1
        fetched, total = _search_fetch(params, new_page, page_size)
        st.session_state.update(search_results=fetched,
                                suite_search_total=total,
                                suite_search_page=new_page)
        st.rerun()
    if col_l.button(t("Siguiente →", "Next →"),
                    disabled=page + 1 >= pages, width="stretch"):
        new_page = page + 1
        fetched, total = _search_fetch(params, new_page, page_size)
        st.session_state.update(search_results=fetched,
                                suite_search_total=total,
                                suite_search_page=new_page)
        st.rerun()
    if rows:
        grouped = {}
        for row in rows:
            group = grouped.setdefault(row["producer"],
                                       {"findings": {}, "entities": {}})
            group["findings"][row["id"]] = row["finding"]
            for entity in row.get("entities", []):
                group["entities"][(entity["type"], entity["value"])] = entity
        for producer, items in grouped.items():
            render_case_handoff(make_bundle(producer, list(items["findings"].values()), list(items["entities"].values())), key="search_handoff_" + producer, language=st.session_state.get("ui_language", "es"))
    with st.expander(t("Mantenimiento del índice", "Index maintenance")):
        if st.button(t("Podar filas cuyo origen ya no existe", "Prune rows whose source is gone")):
            with st.spinner(t("Podando…", "Pruning…")):
                report = catalog.prune_index()
            st.dataframe(report, hide_index=True, width="stretch")
        st.caption(t("La poda solo retira filas de los namespaces que crea el refresco (grupos/técnicas/software ATT&CK, KEV cacheado, informes PDF e historial de InfoHunter, alertas) y solo cuando la fuente se pudo enumerar completa; si falta o está corrupta/con tope, ese namespace se salta. Los hallazgos indexados por otras vías (incluido el opt-in de ReverseHunter) se conservan.",
                     "Pruning only removes rows in the namespaces the refresh creates (ATT&CK groups/techniques/software, cached KEV, PDF reports and InfoHunter history, alerts) and only when the source could be enumerated completely; a missing/corrupt/capped source skips that namespace. Findings indexed through other routes (including ReverseHunter opt-in) are kept."))
        producer = st.selectbox(t("Vaciar índice de aplicación", "Clear application index"), list(APPS))
        agreed = st.checkbox(t("Confirmo vaciar solo el índice; conservar los datos originales", "Clear the index only; keep source data"))
        if st.button(t("Vaciar índice", "Clear index"), disabled=not agreed):
            remove_search_items(producer)
            st.session_state.pop("search_results", None)
            st.session_state.pop("suite_search_params", None)
            st.rerun()

def watching():
    st.subheader(t("Vigilancia de WatchHunter","WatchHunter collection"))
    try: current=manager.watcher("status")
    except (ValueError,OSError) as error: problem(error); return
    a,b,c,d=st.columns(4)
    a.metric(t("Estado","State"),current.get("state","unknown"))
    b.metric("PID",current.get("pid") or "—")
    c.metric(t("Intentos","Attempts"),current.get("attempts",0))
    d.metric(t("Intervalo (s)","Interval (s)"),current.get("interval",1800))
    st.write({t("Última consulta","Last poll"):display_time(current.get("last_run")),t("Próxima consulta","Next poll"):display_time(current.get("next_run"))})
    with st.form("schedule"):
        interval=st.number_input(t("Consultar cada (segundos)","Poll every (seconds)"),min_value=60,max_value=604800,value=int(current.get("interval",1800)),step=60)
        defaults=current.get("sources") or ["cert_eu","cert_fr","cisa_kev","ransomwhere"]
        available=list(dict.fromkeys([*defaults,"cert_eu","cert_fr","cisa_kev","ransomwhere","cisa_advisories","cert_pl","ncsc_uk","incibe","jpcert"]))
        sources=st.multiselect(t("Fuentes","Sources"),available,default=defaults)
        demo=st.checkbox(t("Usar únicamente demo sintética sin red","Use synthetic offline demo only"),value=False)
        start=st.form_submit_button(t("Iniciar vigilancia","Start monitoring"),type="primary",disabled=bool(current.get("active")))
    if start:
        try: manager.watcher("start",int(interval),sources,demo); st.rerun()
        except (ValueError,OSError) as error: problem(error)
    if st.button(t("Detener vigilancia","Stop monitoring"),disabled=not current.get("active")):
        try: manager.watcher("stop"); st.rerun()
        except (ValueError,OSError) as error: problem(error)
    if st.button(t("Actualizar estado del recolector","Refresh collector state")): st.rerun()
    st.caption(t("El proceso continúa al cerrar la pestaña. Se detiene al apagar el equipo o mediante el botón. Una petición en curso termina antes de detenerse.",
                 "The process continues when you close the tab. It stops when the computer shuts down or you press Stop. An in-flight request finishes before stopping."))
    if current.get("last_result"): st.json(current["last_result"],expanded=False)
    if current.get("error"): st.warning(str(current["error"]))


def exchanging():
    st.subheader(t("Envíos a expedientes","Case deliveries"))
    st.caption(t("CaseHunter incorpora los envíos mientras su interfaz está abierta. Los envíos pendientes sobreviven a los reinicios.",
                 "CaseHunter imports deliveries while its interface is open. Pending deliveries survive restarts."))
    records=deliveries(limit=100)
    st.dataframe(records,hide_index=True,width="stretch")
    errors={row["id"]:row for row in records if row["status"]=="error"}
    if errors:
        selected=st.selectbox(t("Envío fallido","Failed delivery"),list(errors),format_func=lambda key:errors[key]["producer"]+" · "+key[:10])
        if st.button(t("Reintentar envío","Retry delivery")):
            mark_delivery(selected,"pending",""); st.rerun()


def copying():
    st.subheader(t("Copias y restauración","Backup and restore"))
    st.caption(t("La copia guarda SQLite de expedientes, vigilancia, historial e intercambio y los PDFs terminados de InfoHunter. ReverseHunter no tiene base propia: sus hallazgos quedan cubiertos solo por el intercambio compartido (índice y envíos a expedientes) y por CaseHunter una vez entregados; las muestras analizadas y los bundles solo descargados no se copian. Excluye archivos de claves API, logs de origen, entornos, procesos y leases del recolector. Conserva el contenido de los informes y la evidencia guardada. Cada base tiene su instantánea consistente; no es una transacción conjunta entre aplicaciones.",
                 "Back up case, monitoring, history and interchange SQLite data, plus completed InfoHunter PDFs. ReverseHunter has no database of its own: its findings are covered only through the shared interchange (index and case deliveries) and CaseHunter once delivered; analysed samples and downloaded-only bundles are not copied. API key files, source logs, environments, processes and collector leases are excluded. Report content and saved evidence are preserved. Each database has a consistent snapshot; this is not a cross-application transaction."))
    st.dataframe([{t("Archivo","File"):name,t("Existe","Exists"):path.exists()} for name,path in backup_targets().items()],hide_index=True,width="stretch")
    if st.button(t("Preparar copia de la suite","Prepare suite backup"),type="primary"):
        with st.spinner(t("Creando instantáneas…","Creating snapshots…")):
            try: st.session_state["suite_backup"]=backups.create_backup()
            except (ValueError,OSError,sqlite3.Error) as error: problem(error)
    if raw:=st.session_state.get("suite_backup"):
        st.download_button(t("Descargar copia ZIP","Download ZIP backup"),raw,file_name="hunter-suite-"+datetime.now().strftime("%Y%m%d-%H%M%S")+".zip",mime="application/zip")
    st.divider()
    uploaded=st.file_uploader(t("Restaurar una copia de la suite","Restore a suite backup"),type=["zip"],key="restore_upload")
    if uploaded is not None:
        try:
            raw=uploaded.getvalue(); manifest=backups.inspect_backup(raw)
            st.json(manifest,expanded=False)
            st.info(t("Detén las seis aplicaciones y el recolector. El panel puede permanecer abierto. La restauración reemplaza las bases incluidas; conserva las bases no incluidas.",
                      "Stop the six applications and the collector. This panel may remain open. Restore replaces included databases and keeps databases absent from the archive."))
            confirmed=st.checkbox(t("Confirmo reemplazar los datos de las bases indicadas","Replace the data in the listed databases"))
            if st.button(t("Restaurar datos","Restore data"),disabled=not confirmed):
                result=backups.restore_backup(raw,confirm=confirmed)
                st.session_state.pop("search_results",None); st.session_state.pop("suite_backup",None)
                st.success(t("Bases restauradas: ","Restored databases: ")+str(len(result["restored"])))
        except (ValueError,OSError,sqlite3.Error,RuntimeError) as error: problem(error)


def suite_health_view():
    st.subheader(t("Salud de la suite","Suite health"))
    st.caption(t("Foto local y de solo lectura: versión instalada frente a la fijada, estado de cada app, última actividad del colector, tamaño de bases/datos y avisos de deriva. Un aviso es una invitación a mirar antes de una demo, no una prueba de avería. Esta vista no hace peticiones de red; solo el botón de release consulta GitHub.",
                 "Local read-only snapshot: installed vs pinned version, each app's state, last collector activity, database/data sizes and drift warnings. A warning is a prompt to look before a demo, not proof of breakage. This view makes no network requests; only the release button queries GitHub."))
    if st.button(t("Actualizar salud","Refresh health"),key="refresh_health"): pass
    report=health.suite_health()
    a,b,c,d=st.columns(4)
    a.metric(t("Versión HunterSuite","HunterSuite version"),report["suite_version"] or "—")
    b.metric(t("Apps abiertas","Apps running"),sum(1 for row in report["apps"] if row["running"]))
    c.metric(t("Avisos","Warnings"),len(report["warnings"]))
    d.metric(t("Registros en el índice","Index records"),report["exchange"].get("index_records") if report["exchange"].get("index_records") is not None else "—")
    st.caption(t("Comprobado: ","Checked: ")+report["checked_at"])
    def mb(value): return "—" if value is None else f"{value/1e6:.1f} MB"
    st.dataframe([{t("App","App"):row["app"],
                   t("Estado","State"):("🟢 "+t("Abierta","Running") if row["running"] else "⚪ "+t("Detenida","Stopped")),
                   t("Instalación","Installation"):row["installation_state"] or "—",
                   t("Versión instalada","Installed version"):row["installed_version"] or "—",
                   t("Versión fijada","Pinned version"):row["pinned_version"] or "—",
                   t("Combinación fijada","Pinned combination"):(t("Sí","Yes") if row["matches_pin"] else t("No","No") if row["matches_pin"] is False else t("Sin verificar","Unverified")),
                   t("Datos","Data"):mb(row["data"].get("size_bytes")),
                   t("Datos modificados","Data modified"):row["data"].get("modified_at") or "—"}
                  for row in report["apps"]],hide_index=True,width="stretch")
    collector=report["collector"]
    st.write({t("Colector WatchHunter: alertas guardadas","WatchHunter collector: stored alerts"):collector.get("alerts") if collector.get("alerts") is not None else "—",
              t("Última alerta vista","Last alert seen"):collector.get("last_alert_at") or "—",
              t("Envíos pendientes","Pending deliveries"):report["exchange"].get("pending_deliveries") if report["exchange"].get("pending_deliveries") is not None else "—",
              t("Envíos con error","Failed deliveries"):report["exchange"].get("error_deliveries") if report["exchange"].get("error_deliveries") is not None else "—",
              t("Base de intercambio","Exchange database"):mb(report["exchange"].get("size_bytes"))})
    st.caption(t("La actividad del colector es la última alerta guardada en su base local, no una comprobación en vivo del proceso; para eso está Vigilancia.",
                 "Collector activity is the last alert stored in its local database, not a live process check; Monitoring is the place for that."))
    warning_labels={
        "not_installed":t("sin descargar","not downloaded"),
        "needs_environment":t("falta preparar el entorno","environment setup required"),
        "installation_conflict":t("carpeta incompatible","folder conflict"),
        "version_drift":t("versión distinta de la fijada","version differs from the pin"),
        "provenance_unverified":t("procedencia sin verificar","provenance unverified"),
        "port_busy_not_running":t("puerto ocupado sin responder como Streamlit","port busy, not answering as Streamlit"),
        "data_missing":t("no existe su base/dataset local","local database/dataset missing"),
        "data_large":t("base/datos muy grande","very large database/data"),
        "dataset_stale":t("dataset MITRE con más de 90 días","MITRE dataset over 90 days old"),
        "pending_deliveries":t("envíos pendientes a expedientes","pending case deliveries"),
        "delivery_errors":t("envíos con error","failed deliveries"),
        "manifest_error":t("manifiesto de versiones ilegible","pinned-version manifest unreadable"),
        "suite_version_mismatch":t("VERSION y manifiesto no coinciden","VERSION and manifest disagree"),
        "installation_check_failed":t("no se pudo comprobar la instalación","installation check failed"),
        "status_check_failed":t("no se pudo comprobar el estado","status check failed"),
    }
    if report["warnings"]:
        for warning in report["warnings"]:
            st.warning(warning["app"]+": "+warning_labels.get(warning["code"],warning["code"])+((" · "+warning["detail"]) if warning["detail"] else ""))
    else:
        st.success(t("Sin avisos: versiones, instalaciones y datos coinciden con lo esperado.","No warnings: versions, installations and data match expectations."))
    if st.button(t("Comprobar si hay release nueva de HunterSuite (red)","Check for a newer HunterSuite release (network)"),key="check_release"):
        with st.spinner(t("Consultando GitHub…","Checking GitHub…")):
            st.session_state["suite_release_check"]=health.check_latest_release(report["suite_version"])
    release=st.session_state.get("suite_release_check")
    if release:
        if release["error"]:
            st.warning(t("No se pudo comprobar la release: ","Could not check the release: ")+release["error"])
        elif release["update_available"]:
            st.info(t(f"Hay una release más nueva: {release['latest']} (actual {release['current']}). No se descarga ni instala nada automáticamente.",
                      f"A newer release exists: {release['latest']} (current {release['current']}). Nothing is downloaded or installed automatically."))
            if release["url"]: st.link_button(t("Ver release ↗","View release ↗"),release["url"])
        else:
            st.success(t(f"Sin release más nueva que {release['current']} (última publicada: {release['latest']}).",
                         f"No release newer than {release['current']} (latest published: {release['latest']})."))


def sources():
    st.subheader(t("Fuentes y flujo de trabajo","Sources and workflow"))
    definitions=[
        ("APTHunter","MISP Galaxy ransomware · CERT-EU Threat Intelligence",t("Catálogo y avisos bajo demanda","On-demand catalog and advisories")),
        ("InfoHunter",t("Google DNS-over-HTTPS · GitHub perfiles públicos · RIPEstat · AbuseIPDB","Google DNS-over-HTTPS · GitHub public profiles · RIPEstat · AbuseIPDB"),t("Dominios, usuarios y reputación IP","Domains, usernames and IP reputation")),
        ("WatchHunter","CISA · CERT Polska · NCSC UK · INCIBE · JPCERT",t("Seguimiento manual o programado","Manual or scheduled monitoring")),
        ("DetectionHunter","CIRCL Hashlookup · RIPEstat · AbuseIPDB",t("Contexto de hashes y reputación de IP públicas","Hash context and public IP reputation")),
        ("ReverseHunter",t("Triaje estático local PE/ELF · informes sandbox/Volatility externos","Local PE/ELF static triage · external sandbox/Volatility reports"),t("La muestra nunca se ejecuta; capacidades como pistas, sin atribución","The sample is never executed; capabilities are leads, not attribution")),
        ("CaseHunter","CIRCL Hashlookup · RIPEstat · AbuseIPDB",t("Entidades con fuente y fecha","Entities with source and date")),
    ]
    st.dataframe([{"App":name,t("Fuentes nuevas","New sources"):names,t("Uso","Use"):use} for name,names,use in definitions],hide_index=True,width="stretch")
    st.caption(t("AbuseIPDB requiere una API key: Configuración en InfoHunter, o clave temporal/ABUSEIPDB_API_KEY en DetectionHunter y CaseHunter. Las consultas de IP son explícitas.",
                 "AbuseIPDB requires an API key: Settings in InfoHunter, or a temporary key/ABUSEIPDB_API_KEY in DetectionHunter and CaseHunter. IP queries are explicit."))
    st.markdown(t("**Flujo:** observar en WatchHunter → investigar en InfoHunter/APTHunter → triaje estático de la muestra en ReverseHunter (sin ejecutarla) → contrastar sus IoC en DetectionHunter → añadir los hallazgos a CaseHunter.",
                 "**Workflow:** observe in WatchHunter → investigate in InfoHunter/APTHunter → static sample triage in ReverseHunter (never executed) → check its IoCs in DetectionHunter → add findings to CaseHunter."))
    st.caption(t("Los servicios públicos pueden limitar consultas o fallar. Cada herramienta muestra el estado por fuente. Los datos de ASN, perfiles y hashes aportan contexto; las relaciones y valoraciones siguen siendo revisables.",
                 "Public services may rate-limit or fail. Each tool shows its source status. ASN, profile and hash data provide context; relationships and assessments remain reviewable."))
    st.code(str(suite_data_dir()),language=None)



def briefing_view():
    """Week-2 human review: list by status, reorder/discard stories,
    edit text, transition state and export md/html/pdf."""
    from huntersuite.briefing.export import export_briefing
    from huntersuite.briefing.storage import BriefingStore

    st.subheader(t("Briefing CTI: revisión", "CTI briefing: review"))
    st.caption(t(
        "Borradores en español generados por HunterSuite. Nada se publica sin tu revisión; "
        "reordenar o descartar historias regenera el texto y sobrescribe ediciones manuales.",
        "Spanish drafts generated by HunterSuite. Nothing is published without your review; "
        "reordering or discarding stories regenerates the text and overwrites manual edits."))
    with BriefingStore() as store:
        status_filter = st.selectbox(
            t("Estado", "Status"),
            ["", "draft", "reviewed", "published"],
            format_func=lambda value: value or t("Todos", "All"),
            key="briefing_status_filter",
        )
        rows = store.list_briefings(limit=50, status=status_filter or None)
        if not rows:
            st.info(t("Sin briefings en este estado. Genera uno con: python -m huntersuite.briefing generar",
                      "No briefings in this state. Generate one with: python -m huntersuite.briefing generar"))
            return
        chosen = st.selectbox(
            "Briefing",
            [row["id"] for row in rows],
            format_func=lambda bid: next(
                f"#{row['id']} · {row['date']} · {row['status']} · {row['profile']}"
                for row in rows if row["id"] == bid
            ),
            key="briefing_chosen",
        )
        row = store.get_briefing(chosen)
        editable = row["status"] != "published"
        stories = store.briefing_stories(chosen)
        for link in stories:
            cols = st.columns([6, 1, 1, 2])
            label = f"{link['position']}. {link['title']} · {link['category']} · {link['score']}"
            if link["excluded"]:
                label = "~~" + label + "~~"
            cols[0].markdown(label)
            if cols[1].button("↑", key=f"brief_up_{link['story_id']}", disabled=not editable):
                store.move_story(chosen, link["story_id"], -1); st.rerun()
            if cols[2].button("↓", key=f"brief_down_{link['story_id']}", disabled=not editable):
                store.move_story(chosen, link["story_id"], 1); st.rerun()
            toggle = t("Restaurar", "Restore") if link["excluded"] else t("Descartar", "Discard")
            if cols[3].button(toggle, key=f"brief_toggle_{link['story_id']}", disabled=not editable):
                store.set_story_excluded(chosen, link["story_id"], not link["excluded"]); st.rerun()
        edited = st.text_area(
            t("Texto (Markdown)", "Text (Markdown)"),
            value=row["markdown"],
            height=480,
            disabled=not editable,
            key=f"briefing_text_{chosen}_{row['status']}",
        )
        actions = st.columns(5)
        if actions[0].button(t("Guardar texto", "Save text"), disabled=not editable):
            try:
                store.update_markdown(chosen, edited); st.success(t("Guardado", "Saved"))
            except ValueError as error:
                problem(error)
        transitions = {"draft": ["reviewed"], "reviewed": ["published", "draft"], "published": []}
        for index, target in enumerate(transitions[row["status"]], start=1):
            if actions[index].button(f"→ {target}", key=f"brief_state_{target}"):
                try:
                    store.set_status(chosen, target); st.rerun()
                except ValueError as error:
                    problem(error)
        if row["status"] != "draft":
            for index, fmt in enumerate(("md", "html", "pdf")):
                actions[index].download_button(
                    fmt.upper(),
                    data=export_briefing(row["markdown"], fmt, f"Briefing CTI {row['date']}"),
                    file_name=f"briefing-cti-{row['date']}.{fmt}",
                    key=f"brief_download_{fmt}",
                )


def main():
    setup_page("HunterSuite",t("Control, búsqueda y continuidad de tus investigaciones","Control, search and continuity for your investigations"),"🧭")
    render_ui_preferences()
    views={"control":t("Aplicaciones","Applications"),"health":t("Salud","Health"),"search":t("Buscador global","Global search"),"watch":t("Vigilancia","Monitoring"),
           "exchange":t("Envíos","Deliveries"),"backups":t("Copias","Backups"),"sources":t("Fuentes","Sources"),"briefing":t("Briefing CTI","CTI briefing")}
    if "hub_view" not in st.session_state and params_from_query(dict(st.query_params)):
        st.session_state["hub_view"]="search"
    view=st.sidebar.radio(t("Sección","Section"),list(views),format_func=views.get,key="hub_view")
    try: {"control":control,"health":suite_health_view,"search":searching,"watch":watching,"exchange":exchanging,"backups":copying,"sources":sources,"briefing":briefing_view}[view]()
    except (ValueError,OSError,sqlite3.Error) as error: problem(error)


    render_brand_footer("HunterSuite")


if __name__=="__main__": main()
