from dotenv import load_dotenv
from pathlib import Path

from langchain_core.utils.uuid import uuid7
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command
from pydantic import BaseModel

from fastapi import FastAPI

from agent.graph import build_graph
from tools.file_loader import build_message

load_dotenv()

app = FastAPI(title="API Security Agent")

# Archivo-marca: existe tras la primera ejecución. Sirve para avisar al usuario
# que la PRIMERA corrida tarda más (Semgrep baja reglas, Docker baja la imagen ZAP).
_FIRST_RUN_MARK = Path(__file__).resolve().parent / \
    "tools" / "bin" / ".first_run_done"


@app.get("/first-run")
def first_run():
    """Indica si es la primera vez que se usa el agente (para avisar al usuario)."""
    return {"first_run": not _FIRST_RUN_MARK.exists()}


# Un grafo con checkpointer en memoria para que cada request sea unico
_graph = build_graph(checkpointer=InMemorySaver())


class AnalyzeRequest(BaseModel):
    """Lo que envía la extensión de VS Code."""
    prompt: str
    command: str = ""
    # carpeta del proyecto (workspace del usuario)
    project_path: str = ""
    # dónde guardar el informe (workspace del usuario)
    output_base: str = ""
    folder_name: str = ""         # nombre de la carpeta del informe (HITL)
    base_url: str = ""
    openapi_path: str = ""
    authorized: bool = False


class AnalyzeResponse(BaseModel):
    answer: str
    intent: str = ""
    run_dir: str = ""
    timings: dict = {}
    needs_api_url: bool = False       # True si el DAST se saltó por falta de URL
    # Cambios estructurados propuestos (para aplicar en el editor con do/undo).
    fixes: list = []
    # Guía de remediación (Markdown) de la fase propositiva. Queda en fixes.md.
    fixes_md: str = ""


def _interrupts(result) -> list:
    if not isinstance(result, dict):
        return []
    value = result.get("__interrupt__")
    if not value:
        return []
    return list(value) if isinstance(value, (list, tuple)) else [value]


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/analyze", response_model=AnalyzeResponse)
def analyze(req: AnalyzeRequest) -> AnalyzeResponse:
    """Ejecuta el análisis. Traduce el slash command a la entrada del grafo y
    resuelve el HITL con los datos que envió la extensión."""
    config = {"configurable": {"thread_id": str(uuid7())}}

    prefix = f"/{req.command} " if req.command in ("sast", "full") else ""

    project_path = req.project_path or ""
    if project_path:
        loaded, _ = build_message(project_path)
        user_input = f"{prefix}{req.prompt}\n\n{loaded}"
    else:
        user_input = prefix + req.prompt

    state = {
        "user_input": user_input,
        "project_path": project_path or req.prompt,
        # El informe se guarda en el workspace del usuario (o en su proyecto).
        "output_base": req.output_base or project_path,
        "folder_name": req.folder_name,
    }

    result = _graph.invoke(state, config=config)

    # El grafo puede pausar en dos puntos (HITL): nombre de carpeta y datos del
    # DAST. Resolvemos cada interrupción según su tipo con lo que mandó la
    # extensión.
    needs_url = False
    while _interrupts(result):
        payload = getattr(_interrupts(result)[0], "value", {}) or {}
        if payload.get("type") == "folder_name":
            result = _graph.invoke(
                Command(resume={"folder_name": req.folder_name}), config=config)
        elif req.base_url and req.authorized:
            result = _graph.invoke(
                Command(resume={"base_url": req.base_url,
                                "openapi_path": req.openapi_path,
                                "authorized": True}),
                config=config)
        else:
            result = _graph.invoke(
                Command(resume={"authorized": False}), config=config)
            needs_url = True

    # Marca que ya hubo al menos una ejecución (para el aviso de "primera vez").
    try:
        _FIRST_RUN_MARK.parent.mkdir(parents=True, exist_ok=True)
        _FIRST_RUN_MARK.touch(exist_ok=True)
    except OSError:
        pass

    return AnalyzeResponse(
        answer=result.get("answer", "") if isinstance(result, dict) else "",
        intent=result.get("intent", "") if isinstance(result, dict) else "",
        run_dir=result.get("run_dir", "") if isinstance(result, dict) else "",
        timings=result.get("timings", {}) if isinstance(result, dict) else {},
        needs_api_url=needs_url,
        fixes=result.get("fixes", []) if isinstance(result, dict) else [],
        fixes_md=result.get("fixes_md", "") if isinstance(
            result, dict) else "",
    )
