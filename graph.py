"""Flujo de control del agente de seguridad de APIs.

                         router
             ┌─────────────┼──────────────┐
        conceptual       sast          offtopic
                          │
                 ┌────────┴─────────┐
                 │ (¿modo /sast?)   │ (modo completo)
              report            dast_ask  (interrupt: ¿API encendida?)
                 |          ┌───────┴────────┐
                 │          │ (no autoriza)  │ (autoriza + URL)
                 │       
                 └──────  report        dast_run (Schemathesis ‖ Nuclei) ─► report
                                                                              │
                                                                             END


"""

from tools.semgrep import semgrep_scan
from tools.schemathesis import schemathesis_api_scan
from tools.reporting import new_run_dir, write_tool_report
from tools.nuclei import nuclei_dast_scan
from prompts import nodes as P
import json
import logging
import os
import time
import warnings
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Literal, TypedDict

from langchain_core.messages import HumanMessage, SystemMessage
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

# Silencia avisos cosméticos de la librería de Google (no son errores).
for _name in ("google_genai", "google_genai.types", "google.genai"):
    logging.getLogger(_name).setLevel(logging.ERROR)
warnings.filterwarnings("ignore", message=".*automatic function calling.*")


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
        model=os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite"))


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
    """Clasifica la intención.

    Intenciones:
    - "security": análisis de seguridad. SIEMPRE empieza por SAST y luego pregunta
      (HITL) si la API está encendida para hacer también el DAST. Es el modo por
      defecto para cualquier pedido de "analizar/auditar" la API.
    - "sast_only": solo estático, sin preguntar por el DAST (comando /sast).
    - "conceptual" / "offtopic": ramas informativas.
    """
    text = state.get("user_input", "")
    lowered = text.lower()

    # 1) Comandos explícitos.
    if "/sast" in lowered:
        return {"intent": "sast_only"}   # solo estático, no pregunta por DAST
    if "/full" in lowered:
        return {"intent": "security"}    # completo con HITL

    # 2) Si no hay comando, clasifica el LLM.
    label = _say(P.ROUTER_PROMPT, text).lower()
    if "conceptual" in label:
        return {"intent": "conceptual"}
    if "offtopic" in label:
        return {"intent": "offtopic"}
    # Cualquier pedido de seguridad (sast o dast) va al flujo completo.
    return {"intent": "security"}


def route_from_router(state: AgentState) -> Literal["conceptual", "sast", "offtopic"]:
    """Todo lo de seguridad entra por el nodo SAST; luego el grafo decide el DAST."""
    intent = state.get("intent", "security")
    if intent == "conceptual":
        return "conceptual"
    if intent == "offtopic":
        return "offtopic"
    return "sast"   # security y sast_only empiezan por SAST


def route_after_sast(state: AgentState) -> Literal["dast_ask", "report"]:
    """Tras el SAST: si el modo es solo-estático, va al informe; si es completo,
    pasa al HITL que pregunta si la API está encendida."""
    if state.get("intent") == "sast_only":
        return "report"
    return "dast_ask"


def route_after_ask(state: AgentState) -> Literal["dast_run", "report"]:
    """Tras el HITL: si el usuario autorizó y dio URL, corre el DAST; si no,
    va directo al informe con solo el SAST."""
    if state.get("run_authorized") and state.get("base_url"):
        return "dast_run"
    return "report"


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
            "base. La OpenAPI es opcional: si no me das un endpoint, intentaré "
            "usar el archivo de especificación del proyecto si existe. Confirma "
            "si autorizas ejecutar Schemathesis y Nuclei."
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


# Nombres/carpetas típicos donde vive la especificación OpenAPI en un proyecto.
_OPENAPI_FILE_NAMES = (
    "openapi.json", "openapi.yaml", "openapi.yml",
    "openapi3.yml", "openapi3.yaml", "swagger.json", "swagger.yaml", "swagger.yml",
)


def _find_local_openapi(project_path: str) -> str:
    """Busca un archivo OpenAPI dentro del proyecto y devuelve su ruta.

    Se usa cuando el usuario NO dio una URL de OpenAPI: si el proyecto trae su
    especificación en un archivo (p. ej. VAmPI/openapi_specs/openapi3.yml),
    Schemathesis la usa directamente. Devuelve "" si no encuentra ninguna.
    """
    if not project_path:
        return ""
    root = Path(project_path)
    if not root.is_dir():
        return ""
    # 1) Nombres exactos en cualquier subcarpeta (evita venvs y node_modules).
    ignore = {".agent_venv", ".venv", "venv",
              "node_modules", "__pycache__", ".git"}
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in ignore for part in path.parts):
            continue
        if path.name.lower() in _OPENAPI_FILE_NAMES:
            return str(path)
    return ""


def dast_run_node(state: AgentState) -> AgentState:
    """Corre Schemathesis y Nuclei en paralelo contra la API del desarrollador.

    Se llega aquí SOLO si el usuario confirmó que la API está encendida y dio su
    URL (el SAST ya se ejecutó antes, en sast_node).
    """
    start = time.perf_counter()
    base_url = state.get("base_url", "")
    openapi_path = state.get("openapi_path", "")
    run_dir = state.get("run_dir") or str(new_run_dir())
    results = dict(state.get("results", {}))

    # Si el usuario no dio una URL de OpenAPI, intentamos con el archivo local
    # del proyecto (VAmPI, por ejemplo, trae openapi_specs/openapi3.yml).
    if not openapi_path:
        openapi_path = _find_local_openapi(
            state.get("project_path") or state.get("user_input", ""))

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_schema = pool.submit(lambda: _parse(schemathesis_api_scan.invoke(
            {"openapi_path": openapi_path, "base_url": base_url})))
        f_nuclei = pool.submit(lambda: _parse(nuclei_dast_scan.invoke(
            {"target_url": base_url})))
        schema_result = f_schema.result()
        nuclei_result = f_nuclei.result()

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
    ran_dast = "schemathesis" in results
    material = json.dumps(results, ensure_ascii=False, indent=2)
    prompt = P.DAST_REPORT_PROMPT if ran_dast else P.REPORT_PROMPT
    answer = _say(prompt, f"Resultados de las herramientas:\n\n{material}")

    # Si no se corrió el DAST, aclarar el porqué y dejar abierta la opción.
    if not ran_dast:
        if state.get("intent") == "sast_only":
            answer += (
                "\n\n---\n"
                "Este fue un análisis **solo estático (SAST)** porque usaste "
                "`/sast`. Si quieres también el **análisis dinámico (DAST)** "
                "contra tu API en ejecución, despliégala y escribe `/dast`."
            )
        else:
            answer += (
                "\n\n---\n"
                "Solo se realizó el **análisis estático (SAST)** porque la API no "
                "estaba disponible para las pruebas dinámicas. Cuando la tengas "
                "desplegada, escribe `/dast` para complementar con el DAST."
            )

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
        "offtopic": "offtopic",
    })

    # Flujo de seguridad: SAST primero. Tras el SAST:
    #   - modo /sast (solo estático) -> report
    #   - modo completo -> dast_ask (HITL: ¿API encendida?)
    g.add_conditional_edges("sast", route_after_sast, {
        "dast_ask": "dast_ask",
        "report": "report",
    })
    # Tras el HITL:
    #   - autorizó y dio URL -> dast_run
    #   - no -> report (solo con el SAST)
    g.add_conditional_edges("dast_ask", route_after_ask, {
        "dast_run": "dast_run",
        "report": "report",
    })
    g.add_edge("dast_run", "report")

    g.add_edge("conceptual", END)
    g.add_edge("offtopic", END)
    g.add_edge("report", END)

    return g.compile(checkpointer=checkpointer)
