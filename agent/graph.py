"""Flujo de control del agente de seguridad de APIs.

                               ┌──────────┐
                               │  router  │
                               └────┬─────┘
             ┌──────────────┬───────┼────────────┬─────────────┐
             ▼              ▼       ▼            ▼             ▼
      ┌────────────┐ ┌──────────┐ ┌───────┐ ┌───────┐    (análisis)
      │ conceptual │ │ offtopic │ │ guide │ │  ...  │        │
      └─────┬──────┘ └────┬─────┘ └───┬───┘ └───────┘        ▼
            │             │           │                 ┌─────────┐
            │             │           │                 │  setup  │
            │             │           │                 └────┬────┘
            │             │           │                      ▼
            │             │           │                 ┌─────────┐
            │             │           │                 │  sast   │
            │             │           │                 └────┬────┘
            │             │           │              ┌───────┴────────┐
            │             │           │              ▼                ▼
            │             │           │        ┌──────────┐     ┌──────────┐
            │             │           │        │ dast_ask │     │  report  │
            │             │           │        └────┬─────┘     └────┬─────┘
            │             │           │             ▼                │
            │             │           │        ┌──────────┐          │
            │             │           │        │ dast_run │───────►  │
            │             │           │        └──────────┘          ▼
            │             │           │                     ┌───────────────┐
            │             │           │                     │ propose_fixes │
            │             │           │                     └───────┬───────┘
            └─────────────┴───────────┴─────────────────────────────┴────► END

Nodos:
- router        : clasifica la intención (conceptual / guide / offtopic / análisis).
- conceptual    : explica la API, sin analizar seguridad.
- guide         : piden analizar SIN comando -> explica cómo pedirlo (/sast o /full).
- offtopic      : redirige peticiones ajenas a APIs.
- setup         : HITL, pide el nombre de la carpeta del informe.
- sast          : análisis en paralelo (Semgrep ‖ LLM, +Schemathesis ‖ ZAP si hay URL).
- dast_ask      : HITL, pide la URL de la API (solo /full por consola).
- dast_run      : DAST en paralelo (Schemathesis ‖ ZAP).
- report        : compara fuentes y genera el informe + report.md.
- propose_fixes : describe cómo corregir cada vulnerabilidad -> fixes.md.
"""

from tools.semgrep import semgrep_scan
from tools.schemathesis import schemathesis_api_scan
from tools.reporting import (new_run_dir, write_fixes_report,
                             write_markdown_report, write_tool_report)
from tools.zap import zap_dast_scan
from tools.file_loader import build_message
from agent import nodes as P
import json
import logging
import os
import re
import time
import warnings
from concurrent.futures import ThreadPoolExecutor, as_completed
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
    # carpeta base donde guardar el output (workspace del usuario)
    output_base: str
    folder_name: str         # nombre de la carpeta de salida (lo pide el HITL)
    intent: str              # etiqueta del router: conceptual/sast/dast/offtopic
    explicit_command: bool   # True si el usuario pidió el análisis con /sast o /full
    base_url: str            # URL de la API ya desplegada por el desarrollador
    openapi_path: str        # OpenAPI que da el desarrollador
    run_authorized: bool     # el usuario autorizó el DAST
    # resultados por herramienta {semgrep, schemathesis, zap}
    results: dict
    llm_findings: str        # hallazgos del propio agente (razonamiento LLM)
    run_dir: str             # carpeta de salida de esta ejecución
    answer: str              # respuesta final para el usuario
    timings: dict            # tiempos por nodo/herramienta
    # cambios estructurados (para aplicar en el editor con do/undo)
    fixes: list
    # guía de remediación en Markdown (fase propositiva)
    fixes_md: str


def _parse(raw: str) -> dict:
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return {"raw": raw}


def _llm():
    """Modelo para los nodos que redactan texto (import perezoso).

    El modelo se elige con AGENT_MODEL en formato "<proveedor>:<modelo>" (por
    defecto Gemini vía GEMINI_MODEL). Proveedores soportados:
      - google / gemini   : ChatGoogleGenerativeAI (GOOGLE_API_KEY)
      - anthropic / claude: ChatAnthropic          (ANTHROPIC_API_KEY)
      - openrouter        : ChatOpenRouter          (OPENROUTER_API_KEY)
    Se deja GEMINI_MODEL como compatibilidad hacia atrás si no se define
    AGENT_MODEL. OpenRouter da acceso a los modelos nuevos (p. ej.
    "openrouter:anthropic/claude-opus-5.5", "openrouter:openai/gpt-6-astra",
    "openrouter:google/gemini-4-argon").
    """
    spec = os.getenv("AGENT_MODEL", "").strip()
    if not spec:
        gemini = os.getenv("GEMINI_MODEL", "").strip(
        ) or "gemini-3.5-flash-lite"
        spec = f"google:{gemini}"
    provider, _, model = spec.partition(":")
    provider = provider.strip().lower()
    model = model.strip()
    if provider in ("anthropic", "claude"):
        from langchain_anthropic import ChatAnthropic
        return ChatAnthropic(model=model, temperature=0)
    if provider in ("openrouter", "or"):
        from langchain_openrouter import ChatOpenRouter
        return ChatOpenRouter(model=model, temperature=0)
    from langchain_google_genai import ChatGoogleGenerativeAI
    return ChatGoogleGenerativeAI(model=model or "gemini-3.5-flash-lite")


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

    # 1) Comandos explícitos. 'explicit_command' marca que el usuario PIDIÓ el
    #    análisis a propósito (y por tanto se le puede preguntar carpeta/URL).
    if "/sast" in lowered:
        return {"intent": "sast_only", "explicit_command": True}
    if "/full" in lowered:
        return {"intent": "security", "explicit_command": True}

    # 2) Si no hay comando, clasifica el LLM.
    label = _say(P.ROUTER_PROMPT, text).lower()
    if "conceptual" in label:
        return {"intent": "conceptual", "explicit_command": False}
    if "offtopic" in label:
        return {"intent": "offtopic", "explicit_command": False}
    # Pedido de seguridad SIN comando: no analizamos a medias en silencio;
    # guiamos al usuario para que use /sast o /full.
    return {"intent": "guide", "explicit_command": False}


def route_from_router(
    state: AgentState,
) -> Literal["conceptual", "setup", "offtopic", "guide"]:
    """Enruta según la intención.
    - conceptual/offtopic/guide: ramas que solo responden (no analizan).
    - security/sast_only (con comando): pasan por 'setup' para el análisis."""
    intent = state.get("intent", "guide")
    if intent == "conceptual":
        return "conceptual"
    if intent == "offtopic":
        return "offtopic"
    if intent == "guide":
        return "guide"
    return "setup"   # security y sast_only (comando explícito): al análisis


def route_after_sast(state: AgentState) -> Literal["dast_ask", "report"]:
    """Tras el nodo de análisis:
    - Si el DAST YA corrió ahí (teníamos la URL desde el inicio, p. ej. /full en
      VS Code), vamos directo a la comparación.
    - Si es /full pero SIN URL todavía (consola), pasamos al HITL que la pide.
    - En cualquier otro caso (/sast, o inferido sin comando), a la comparación."""
    ya_corrio_dast = "schemathesis" in state.get("results", {})
    if (state.get("intent") == "security" and state.get("explicit_command")
            and not ya_corrio_dast):
        return "dast_ask"
    return "report"


def route_after_ask(state: AgentState) -> Literal["dast_run", "report"]:
    """Tras el HITL: si el usuario autorizó y dio URL, corre el DAST; si no,
    va directo a la comparación (con lo del análisis estático)."""
    if state.get("run_authorized") and state.get("base_url"):
        return "dast_run"
    return "report"


def setup_node(state: AgentState) -> AgentState:
    """HITL: pregunta cómo nombrar la carpeta del informe y la crea.

    La carpeta se crea en la carpeta del usuario (output_base, p. ej. el
    workspace abierto en VS Code) si se proporcionó; si no, en output/ del
    proyecto. El nombre lo elige el usuario mediante una interrupción.
    """
    folder_name = state.get("folder_name", "")
    # Solo preguntamos el nombre si el usuario pidió el análisis EXPLÍCITAMENTE
    # (/sast o /full) y no lo mandó ya. Para análisis inferidos sin comando, se
    # usa un nombre por defecto (timestamp) sin molestar con una pregunta.
    if not folder_name and state.get("explicit_command"):
        payload = interrupt({
            "type": "folder_name",
            "message": ("¿Cómo quieres que se llame la carpeta donde guardaré el "
                        "informe y los reportes? (enter para usar la fecha/hora)"),
            "needs": ["folder_name"],
        })
        if isinstance(payload, dict):
            folder_name = payload.get("folder_name", "")
        elif isinstance(payload, str):
            folder_name = payload

    run_dir = new_run_dir(base_dir=state.get("output_base", ""),
                          folder_name=folder_name)
    return {"run_dir": str(run_dir), "folder_name": folder_name}


# ---------------------------------------------------------------------------
# Nodos hoja
# ---------------------------------------------------------------------------
def conceptual_node(state: AgentState) -> AgentState:
    answer = _say(P.CONCEPTUAL_PROMPT, state.get("user_input", ""))
    return {"answer": answer}


def offtopic_node(state: AgentState) -> AgentState:
    answer = _say(P.OFFTOPIC_PROMPT, state.get("user_input", ""))
    return {"answer": answer}


def guide_node(state: AgentState) -> AgentState:
    """El usuario pidió un análisis sin comando: le explica cómo pedirlo bien
    (/sast o /full) en vez de ejecutar medio análisis en silencio."""
    answer = _say(P.GUIDE_PROMPT, state.get("user_input", ""))
    return {"answer": answer}


def sast_node(state: AgentState) -> AgentState:
    """Análisis estático EN PARALELO: Semgrep ‖ razonamiento propio del agente.

    Semgrep (herramienta) y el razonamiento del LLM (el agente leyendo el código
    por su cuenta) son independientes, así que corren a la vez. El nodo espera a
    que ambos terminen; el tiempo total es ~max(semgrep, llm), no la suma.
    """
    start = time.perf_counter()
    project = state.get("project_path") or state.get("user_input", "")

    # Material de código para el razonamiento del agente.
    if project and Path(project).exists():
        code, _ = build_message(project)
    else:
        code = state.get("user_input", "")

    # Si YA tenemos la URL de la API y autorización desde el inicio (caso típico
    # de /full en VS Code, donde la URL se pide antes de arrancar), corremos TODO
    # en paralelo: Semgrep ‖ razonamiento LLM ‖ Schemathesis ‖ ZAP. Así el
    # tiempo total es ~el de la herramienta más lenta, no la suma de fases.
    base_url = state.get("base_url", "")
    run_full = bool(state.get("run_authorized") and base_url)
    openapi_path = state.get("openapi_path", "") or (
        _resolve_openapi(base_url, project) if run_full else "")

    results = dict(state.get("results", {}))
    run_dir = state.get("run_dir") or str(new_run_dir())

    # Mide el tiempo de CADA herramienta por separado (aunque corran en
    # paralelo), para mostrarlo en el chat/informe.
    def _timed(fn):
        t0 = time.perf_counter()
        value = fn()
        return value, round(time.perf_counter() - t0, 1)

    tool_times: dict = {}
    llm_findings = ""
    with ThreadPoolExecutor(max_workers=4) as pool:
        # Cada tarea se identifica con una etiqueta para saber qué terminó.
        tareas = {
            pool.submit(lambda: _timed(lambda: _parse(
                semgrep_scan.invoke({"target_path": project})))): "semgrep",
            pool.submit(lambda: _timed(lambda: _say(
                P.LLM_REASONING_PROMPT,
                f"Analiza este material y lista las vulnerabilidades:\n\n{code}"))): "razonamiento_llm",
        }
        if run_full:
            tareas[pool.submit(lambda: _timed(lambda: _parse(
                schemathesis_api_scan.invoke(
                    {"openapi_path": openapi_path, "base_url": base_url}))))] = "schemathesis"
            tareas[pool.submit(lambda: _timed(lambda: _parse(
                zap_dast_scan.invoke(
                    {"target_url": base_url, "openapi_path": openapi_path}))))] = "zap"

        # as_completed entrega cada future EN CUANTO termina: así el JSON de cada
        # herramienta se escribe apenas acaba, sin esperar a las demás.
        for future in as_completed(tareas):
            nombre = tareas[future]
            value, elapsed = future.result()
            tool_times[nombre] = elapsed
            if nombre == "razonamiento_llm":
                llm_findings = value
                write_tool_report(run_dir, "llm_reasoning",
                                  {"tool": "llm_reasoning", "status": "completed",
                                   "findings_text": value})
            else:
                results[nombre] = value
                write_tool_report(run_dir, nombre, value)

    timings = dict(state.get("timings", {}))
    timings.update(tool_times)                      # tiempo por herramienta
    timings["total_analisis"] = round(time.perf_counter() - start, 1)
    return {"results": results, "llm_findings": llm_findings,
            "run_dir": run_dir, "timings": timings}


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
            "si autorizas ejecutar Schemathesis y OWASP ZAP."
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

# Rutas donde los frameworks suelen SERVIR el OpenAPI de una API en ejecución.
_OPENAPI_URL_PATHS = (
    "/openapi.json", "/openapi.yaml", "/openapi",
    "/swagger.json", "/swagger.yaml", "/swagger/v1/swagger.json",
    "/v3/api-docs", "/v3/api-docs.yaml", "/api-docs", "/api/openapi.json",
    "/docs/openapi.json", "/swagger/doc.json", "/api/v1/openapi.json",
)


def _looks_like_openapi(text: str) -> bool:
    """Decide si un texto es REALMENTE una especificación OpenAPI/Swagger.

    Evita falsos positivos como las colecciones de Postman (que contienen la
    palabra "swagger" pero no son un OpenAPI: no tienen `openapi:`/`swagger:` de
    versión ni la combinación `info` + `paths`). ZAP falla con esos archivos
    ("attribute info.title is missing").
    """
    if not text:
        return False
    low = text.lower()
    # Las colecciones de Postman tienen este esquema: descartarlas de una.
    if "schema.getpostman.com" in low or '"_postman_id"' in low:
        return False
    has_version = ('"openapi"' in low or "openapi:" in low
                   or '"swagger"' in low or "swagger:" in low)
    has_info = '"info"' in low or "info:" in low
    has_paths = '"paths"' in low or "paths:" in low
    return has_version and has_info and has_paths


def _discover_openapi_from_url(base_url: str) -> str:
    """Intenta OBTENER el OpenAPI desde la API en ejecución probando rutas
    típicas. Devuelve la URL que sí responde un OpenAPI válido, o "".

    Esto es lo más fiable: el spec que sirve la propia API siempre es válido y
    está al día, a diferencia de adivinar un archivo del repositorio.
    """
    if not base_url:
        return ""
    import urllib.request
    base = base_url.rstrip("/")
    for path in _OPENAPI_URL_PATHS:
        url = base + path
        try:
            with urllib.request.urlopen(url, timeout=6) as resp:
                if resp.status != 200:
                    continue
                body = resp.read(200_000).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if _looks_like_openapi(body):
            return url
    return ""


def _resolve_openapi(base_url: str, project_path: str) -> str:
    """Resuelve la mejor fuente de OpenAPI para el DAST, en orden de fiabilidad:
    1) el que sirve la API en vivo (rutas típicas), 2) un archivo del proyecto
    que REALMENTE sea un OpenAPI (validado). Devuelve "" si no hay ninguno bueno,
    para que ZAP haga un baseline scan en vez de fallar con un spec inválido."""
    from_url = _discover_openapi_from_url(base_url)
    if from_url:
        return from_url
    return _find_local_openapi(project_path)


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

    ignore = {".agent_venv", ".venv", "venv",
              "node_modules", "__pycache__", ".git"}
    spec_dirs = {"openapi", "openapi_specs", "openapi-specs", "swagger",
                 "specs", "spec", "api-docs", "docs"}
    spec_exts = {".yaml", ".yml", ".json"}

    candidates = [
        p for p in root.rglob("*")
        if p.is_file() and not any(part in ignore for part in p.parts)
    ]

    def _is_valid_openapi_file(p: Path) -> bool:
        """Lee el archivo y confirma que su contenido es un OpenAPI real."""
        if p.suffix.lower() not in spec_exts:
            return False
        try:
            # Con leer el inicio basta para ver openapi/swagger + info + paths.
            text = p.read_text(encoding="utf-8", errors="ignore")[:20_000]
        except OSError:
            return False
        return _looks_like_openapi(text)

    # 1) Nombres de archivo típicos (openapi.yaml, swagger.json, openapi3.yml...),
    #    pero SOLO si su contenido es realmente un OpenAPI válido.
    for p in candidates:
        if p.name.lower() in _OPENAPI_FILE_NAMES and _is_valid_openapi_file(p):
            return str(p)

    # 2) Cualquier .yaml/.yml/.json dentro de una carpeta de specs que SEA un
    #    OpenAPI válido (así se descartan colecciones de Postman, p. ej.
    #    DVAPI/src/swagger/DVAPI.postman_collection.json).
    for p in candidates:
        if (any(part.lower() in spec_dirs for part in p.parts)
                and _is_valid_openapi_file(p)):
            return str(p)

    # 3) Último recurso: cualquier archivo del proyecto cuyo contenido sea un
    #    OpenAPI válido, esté donde esté.
    for p in candidates:
        if _is_valid_openapi_file(p):
            return str(p)

    return ""


def dast_run_node(state: AgentState) -> AgentState:
    """Corre Schemathesis y OWASP ZAP en paralelo contra la API del desarrollador.

    Se llega aquí SOLO si el usuario confirmó que la API está encendida y dio su
    URL (el SAST ya se ejecutó antes, en sast_node).
    """
    start = time.perf_counter()
    base_url = state.get("base_url", "")
    openapi_path = state.get("openapi_path", "")
    run_dir = state.get("run_dir") or str(new_run_dir())
    results = dict(state.get("results", {}))

    # Si el usuario no dio una URL de OpenAPI, la resolvemos: primero desde la
    # API en vivo (rutas típicas como /openapi.json), y si no, desde un archivo
    # del proyecto que REALMENTE sea un OpenAPI válido.
    if not openapi_path:
        openapi_path = _resolve_openapi(
            base_url,
            state.get("project_path") or state.get("user_input", ""))

    def _timed(fn):
        t0 = time.perf_counter()
        value = fn()
        return value, round(time.perf_counter() - t0, 1)

    timings = dict(state.get("timings", {}))
    with ThreadPoolExecutor(max_workers=2) as pool:
        tareas = {
            pool.submit(lambda: _timed(lambda: _parse(schemathesis_api_scan.invoke(
                {"openapi_path": openapi_path, "base_url": base_url})))): "schemathesis",
            pool.submit(lambda: _timed(lambda: _parse(zap_dast_scan.invoke(
                {"target_url": base_url, "openapi_path": openapi_path})))): "zap",
        }
        # Cada herramienta escribe su JSON apenas termina (orden de finalización).
        for future in as_completed(tareas):
            nombre = tareas[future]
            value, elapsed = future.result()
            results[nombre] = value
            timings[nombre] = elapsed
            write_tool_report(run_dir, nombre, value)

    timings["total_dast"] = round(time.perf_counter() - start, 1)
    return {"results": results, "run_dir": run_dir, "timings": timings}


def report_node(state: AgentState) -> AgentState:
    """Nodo de COMPARACIÓN e informe final.

    Fusiona el razonamiento propio del agente (llm_findings) con los hallazgos
    reales de TODAS las herramientas (Semgrep, Schemathesis, ZAP), cruza las
    fuentes (coincidencias / solo-agente / solo-herramientas) y redacta el
    informe integrado. Además genera un report.md por secciones en output/.
    """
    results = state.get("results", {})
    ran_dast = "schemathesis" in results
    llm_findings = state.get("llm_findings", "")

    # Material para la comparación: lo del agente + lo de las herramientas.
    material = (
        "=== (A) RAZONAMIENTO DEL AGENTE (LLM) ===\n"
        f"{llm_findings or 'No disponible.'}\n\n"
        "=== (B) HALLAZGOS DE LAS HERRAMIENTAS ===\n"
        f"{json.dumps(results, ensure_ascii=False, indent=2)}"
    )
    answer = _say(P.COMPARISON_PROMPT, material)

    if not ran_dast:
        if state.get("intent") == "sast_only":
            answer += (
                "\n\n---\n"
                "Este fue un análisis **solo estático (SAST + razonamiento del "
                "agente)** porque usaste `/sast`. Para el **análisis dinámico "
                "(DAST)**, despliega tu API y escribe `/full`."
            )
        else:
            answer += (
                "\n\n---\n"
                "Solo se realizó el **análisis estático** porque la API no estaba "
                "disponible para las pruebas dinámicas. Despliégala y escribe "
                "`/full` para complementar con el DAST."
            )

    run_dir = state.get("run_dir")
    if run_dir:
        timings = state.get("timings", {})
        # Único artefacto en output/: el informe Markdown por secciones.
        write_markdown_report(run_dir, results, llm_findings, answer, timings)

    return {"answer": answer}


def propose_fixes_node(state: AgentState) -> AgentState:
    """Fase PROPOSITIVA: por cada vulnerabilidad del informe describe cómo
    corregirla (explicación + ubicación + línea actual + sugerencia de código).

    El modelo devuelve Markdown directamente; se guarda tal cual en fixes.md como
    guía de remediación. NO se aplica nada en el editor.

    No es bloqueante: si no hay informe, sigue sin romper el flujo.
    """
    answer = state.get("answer", "")
    project = state.get("project_path", "")
    run_dir = state.get("run_dir")

    # Sin informe no hay de dónde proponer; salimos limpio.
    if not answer:
        return {"fixes_md": ""}

    # Carga el código del proyecto para anclar las sugerencias en líneas reales.
    if project and Path(project).exists():
        code, _ = build_message(project)
    else:
        code = ""

    material = (
        "=== INFORME DE VULNERABILIDADES (consolidado) ===\n"
        f"{answer}\n\n"
        "=== CÓDIGO FUENTE DEL PROYECTO ===\n"
        f"{code or 'No disponible.'}"
    )
    raw = _say(P.PROPOSE_FIXES_PROMPT, material)
    data = _parse_json_loose(raw)
    fixes = data.get("fixes") or [] if isinstance(data, dict) else []

    # De los fixes estructurados generamos la guía legible (fixes.md) y, al
    # mismo tiempo, los devolvemos para que la extensión pueda aplicarlos en el
    # editor con do/undo.
    fixes_md = ""
    if run_dir:
        fixes_md = str(write_fixes_report(run_dir, fixes).get("text", ""))

    return {"fixes": fixes, "fixes_md": fixes_md}


def _parse_json_loose(raw: str) -> dict:
    """Parsea JSON que a veces llega envuelto en ```json ... ``` o con texto
    alrededor. Devuelve {} si no se puede extraer un objeto válido."""
    if not raw:
        return {}
    text = raw.strip()
    if text.startswith("```"):
        text = re.sub(r"^```[a-zA-Z]*\n?", "", text)
        text = re.sub(r"\n?```$", "", text).strip()
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        pass
    i, j = text.find("{"), text.rfind("}")
    if i != -1 and j != -1 and j > i:
        try:
            return json.loads(text[i:j + 1])
        except (json.JSONDecodeError, TypeError):
            return {}
    return {}


# ---------------------------------------------------------------------------
# Construcción del grafo
# ---------------------------------------------------------------------------
def build_graph(checkpointer=None):
    g = StateGraph(AgentState)

    g.add_node("router", router_node)
    g.add_node("conceptual", conceptual_node)
    g.add_node("offtopic", offtopic_node)
    # guía cuando piden análisis sin comando
    g.add_node("guide", guide_node)
    g.add_node("setup", setup_node)     # HITL: nombre de la carpeta de salida
    # El nodo "sast" corre Semgrep ‖ razonamiento del agente EN PARALELO.
    g.add_node("sast", sast_node)
    g.add_node("dast_ask", dast_ask_node)
    g.add_node("dast_run", dast_run_node)
    g.add_node("report", report_node)   # nodo de comparación + informe final
    # Fase propositiva (reflex): propone parches de código sobre los hallazgos.
    g.add_node("propose_fixes", propose_fixes_node)

    g.add_edge(START, "router")
    g.add_conditional_edges("router", route_from_router, {
        "conceptual": "conceptual",
        "setup": "setup",
        "offtopic": "offtopic",
        "guide": "guide",
    })
    g.add_edge("setup", "sast")   # tras elegir carpeta, arranca el análisis

    # Análisis estático (Semgrep ‖ razonamiento LLM) primero. Luego:
    #   - modo /sast (solo estático) -> comparación
    #   - modo completo -> dast_ask (HITL: ¿API encendida?)
    g.add_conditional_edges("sast", route_after_sast, {
        "dast_ask": "dast_ask",
        "report": "report",
    })
    # Tras el HITL:
    #   - autorizó y dio URL -> dast_run -> comparación
    #   - no -> comparación (solo con el análisis estático)
    g.add_conditional_edges("dast_ask", route_after_ask, {
        "dast_run": "dast_run",
        "report": "report",
    })
    g.add_edge("dast_run", "report")

    g.add_edge("conceptual", END)
    g.add_edge("offtopic", END)
    g.add_edge("guide", END)
    # Tras el informe, la fase propositiva (reflex) genera los parches y termina.
    g.add_edge("report", "propose_fixes")
    g.add_edge("propose_fixes", END)

    return g.compile(checkpointer=checkpointer)
