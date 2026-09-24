"""Grafo multi-nodo del agente de seguridad (LangGraph).

Reemplaza el enfoque anterior de "un prompt gigante + una tool monolítica" por un
grafo donde cada nodo tiene una responsabilidad y un prompt propio y corto.

Flujo:

              router
        ┌───────┼─────────┬──────────┐
        ▼       ▼         ▼          ▼
   conceptual  sast    dast_ask   offtopic
                │         │(interrupt: ¿API lista?)
                │         ▼
                │       dast_run  (Schemathesis ‖ Nuclei)
                │         │
                └────► report ◄───┘
                         │
                        END

Modos:
- Ligero  (intención "sast"): router -> sast -> report.
- Robusto (intención "dast"): router -> sast -> dast_ask -(HITL)- dast_run -> report.

El desarrollador despliega la API; el agente NO la despliega. En el modo robusto,
el nodo dast_ask PAUSA (interrupt) y pide la base_url/OpenAPI y autorización.
"""

import json
import os
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Literal, TypedDict

from langchain_core.messages import HumanMessage, SystemMessage
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from prompts import nodes as P
from tools.nuclei import nuclei_dast_scan
from tools.reporting import new_run_dir, write_tool_report
from tools.schemathesis import schemathesis_api_scan
from tools.semgrep import semgrep_scan


# ---------------------------------------------------------------------------
# Estado compartido del grafo
# ---------------------------------------------------------------------------
class AgentState(TypedDict, total=False):
    user_input: str          # mensaje del usuario
    project_path: str        # ruta local del proyecto (para SAST)
    intent: str              # etiqueta del router: conceptual/sast/dast/offtopic
    base_url: str            # URL de la API ya desplegada por el desarrollador
    openapi_path: str        # OpenAPI que da el desarrollador
    run_authorized: bool     # el usuario autorizó el DAST
    # resultados por herramienta {semgrep, schemathesis, nuclei}
    results: dict
    run_dir: str             # carpeta output/<timestamp> de esta ejecución
    answer: str              # respuesta final para el usuario
    timings: dict            # tiempos por nodo/herramienta


def _parse(raw: str) -> dict:
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return {"raw": raw}


def _llm():
    """Modelo para los nodos que redactan texto (import perezoso)."""
    from langchain_google_genai import ChatGoogleGenerativeAI
    return ChatGoogleGenerativeAI(
        model=os.getenv("GEMINI_MODEL", "gemini-2.0-flash"))


def _say(system_prompt: str, user_content: str) -> str:
    """Llama al LLM con un prompt de sistema (del nodo) y contenido de usuario."""
    messages = [SystemMessage(system_prompt), HumanMessage(user_content)]
    response = _llm().invoke(messages)
    text = response.content
    if isinstance(text, list):
        text = "\n".join(b.get("text", "")
                         for b in text if isinstance(b, dict))
    return (text or "").strip()


# ---------------------------------------------------------------------------
# Router: decide la intención (comando explícito manda; si no, clasifica el LLM)
# ---------------------------------------------------------------------------
def router_node(state: AgentState) -> AgentState:
    text = state.get("user_input", "")
    lowered = text.lower()

    # 1) Comando explícito tiene prioridad (mapea a los modos).
    if "/dast" in lowered:
        return {"intent": "dast"}
    if "/sast" in lowered:
        return {"intent": "sast"}

    # 2) Si no hay comando, clasifica el LLM.
    label = _say(P.ROUTER_PROMPT, text).lower()
    for candidate in ("conceptual", "dast", "sast", "offtopic"):
        if candidate in label:
            return {"intent": candidate}
    return {"intent": "sast"}   # por defecto, lo ligero


def route_from_router(state: AgentState) -> Literal["conceptual", "sast", "dast_ask", "offtopic"]:
    intent = state.get("intent", "sast")
    if intent == "conceptual":
        return "conceptual"
    if intent == "dast":
        return "dast_ask"
    if intent == "offtopic":
        return "offtopic"
    return "sast"


# ---------------------------------------------------------------------------
# Nodos hoja
# ---------------------------------------------------------------------------
def conceptual_node(state: AgentState) -> AgentState:
    answer = _say(P.CONCEPTUAL_PROMPT, state.get("user_input", ""))
    return {"answer": answer}


def offtopic_node(state: AgentState) -> AgentState:
    answer = _say(P.OFFTOPIC_PROMPT, state.get("user_input", ""))
    return {"answer": answer}


def sast_node(state: AgentState) -> AgentState:
    """Ejecuta Semgrep (SAST) y guarda su reporte modular."""
    start = time.perf_counter()
    project = state.get("project_path") or state.get("user_input", "")
    raw = semgrep_scan.invoke({"target_path": project})
    result = _parse(raw)

    run_dir = state.get("run_dir") or str(new_run_dir())
    write_tool_report(run_dir, "semgrep", result)

    results = dict(state.get("results", {}))
    results["semgrep"] = result
    timings = dict(state.get("timings", {}))
    timings["sast"] = round(time.perf_counter() - start, 1)
    return {"results": results, "run_dir": run_dir, "timings": timings}


def dast_ask_node(state: AgentState) -> AgentState:
    """HITL: el desarrollador despliega la API; aquí pausamos y pedimos datos.

    El agente NO despliega. Interrumpe para pedir base_url/OpenAPI y permiso.
    La respuesta del humano se recibe al reanudar con Command(resume=...).
    """
    payload = interrupt({
        "type": "dast_authorization",
        "message": (
            "Para el análisis dinámico (DAST) necesito que la API ya esté "
            "desplegada y accesible (tú la despliegas, yo no). Indícame su URL "
            "base y, si la tienes, su OpenAPI, y confirma si autorizas ejecutar "
            "Schemathesis y Nuclei."
        ),
        "needs": ["base_url", "openapi_path", "authorization"],
    })

    # payload es lo que entrega el humano al reanudar.
    if isinstance(payload, dict):
        return {
            "base_url": payload.get("base_url", ""),
            "openapi_path": payload.get("openapi_path", ""),
            "run_authorized": bool(payload.get("authorized", False)),
        }
    return {"run_authorized": False}


def dast_run_node(state: AgentState) -> AgentState:
    """Corre Schemathesis y Nuclei en paralelo contra la API del desarrollador."""
    start = time.perf_counter()
    base_url = state.get("base_url", "")
    openapi_path = state.get("openapi_path", "")
    run_dir = state.get("run_dir") or str(new_run_dir())
    results = dict(state.get("results", {}))

    # El modo robusto incluye SAST: si aún no se corrió Semgrep, hazlo ahora
    # (en paralelo con el DAST). Así "robusto" = SAST + DAST.
    project = state.get("project_path") or state.get("user_input", "")
    need_sast = "semgrep" not in results

    if not state.get("run_authorized") or not base_url:
        skipped = {"status": "not_run",
                   "reason": "El usuario no autorizó el DAST o no dio base_url.",
                   "findings": []}
        results["schemathesis"] = skipped
        results["nuclei"] = skipped
        write_tool_report(run_dir, "schemathesis", skipped)
        write_tool_report(run_dir, "nuclei", skipped)
        if need_sast:
            sast_res = _parse(semgrep_scan.invoke({"target_path": project}))
            results["semgrep"] = sast_res
            write_tool_report(run_dir, "semgrep", sast_res)
        return {"results": results, "run_dir": run_dir}

    with ThreadPoolExecutor(max_workers=3) as pool:
        f_schema = pool.submit(lambda: _parse(schemathesis_api_scan.invoke(
            {"openapi_path": openapi_path, "base_url": base_url})))
        f_nuclei = pool.submit(lambda: _parse(nuclei_dast_scan.invoke(
            {"target_url": base_url})))
        f_sast = pool.submit(lambda: _parse(semgrep_scan.invoke(
            {"target_path": project}))) if need_sast else None
        schema_result = f_schema.result()
        nuclei_result = f_nuclei.result()
        if f_sast is not None:
            sast_res = f_sast.result()
            results["semgrep"] = sast_res
            write_tool_report(run_dir, "semgrep", sast_res)

    results["schemathesis"] = schema_result
    results["nuclei"] = nuclei_result
    write_tool_report(run_dir, "schemathesis", schema_result)
    write_tool_report(run_dir, "nuclei", nuclei_result)

    timings = dict(state.get("timings", {}))
    timings["dast"] = round(time.perf_counter() - start, 1)
    return {"results": results, "run_dir": run_dir, "timings": timings}


def report_node(state: AgentState) -> AgentState:
    """Redacta el informe combinando los resultados reales de las herramientas."""
    results = state.get("results", {})
    material = json.dumps(results, ensure_ascii=False, indent=2)
    prompt = P.DAST_REPORT_PROMPT if "schemathesis" in results else P.REPORT_PROMPT
    answer = _say(prompt, f"Resultados de las herramientas:\n\n{material}")

    run_dir = state.get("run_dir")
    if run_dir:
        write_tool_report(run_dir, "report",
                          {"answer": answer, "timings": state.get("timings", {})})
    return {"answer": answer}


# ---------------------------------------------------------------------------
# Construcción del grafo
# ---------------------------------------------------------------------------
def build_graph(checkpointer=None):
    g = StateGraph(AgentState)

    g.add_node("router", router_node)
    g.add_node("conceptual", conceptual_node)
    g.add_node("offtopic", offtopic_node)
    g.add_node("sast", sast_node)
    g.add_node("dast_ask", dast_ask_node)
    g.add_node("dast_run", dast_run_node)
    g.add_node("report", report_node)

    g.add_edge(START, "router")
    g.add_conditional_edges("router", route_from_router, {
        "conceptual": "conceptual",
        "sast": "sast",
        "dast_ask": "dast_ask",
        "offtopic": "offtopic",
    })

    # Ligero: sast -> report. Robusto: sast NO; el dast entra por dast_ask.
    g.add_edge("sast", "report")
    g.add_edge("dast_ask", "dast_run")
    g.add_edge("dast_run", "report")

    g.add_edge("conceptual", END)
    g.add_edge("offtopic", END)
    g.add_edge("report", END)

    return g.compile(checkpointer=checkpointer)
