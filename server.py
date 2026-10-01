from dotenv import load_dotenv
from langchain_core.utils.uuid import uuid7
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command
from pydantic import BaseModel

from fastapi import FastAPI

from graph import build_graph
from tools.file_loader import build_message

load_dotenv()

app = FastAPI(title="API Security Agent")

# Un grafo con checkpointer en memoria para que cada request sea unico
_graph = build_graph(checkpointer=InMemorySaver())


class AnalyzeRequest(BaseModel):
    """Lo que envía la extensión de VS Code."""
    prompt: str
    command: str = ""
    project_path: str = ""
    base_url: str = ""
    openapi_path: str = ""
    authorized: bool = False


class AnalyzeResponse(BaseModel):
    answer: str
    intent: str = ""
    run_dir: str = ""
    timings: dict = {}
    needs_api_url: bool = False       # True si el DAST se saltó por falta de URL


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

    prefix = f"/{req.command} " if req.command in ("sast", "dast") else ""

    project_path = req.project_path or ""
    if project_path:
        loaded, _ = build_message(project_path)
        user_input = f"{prefix}{req.prompt}\n\n{loaded}"
    else:
        user_input = prefix + req.prompt

    state = {
        "user_input": user_input,
        "project_path": project_path or req.prompt,
    }

    result = _graph.invoke(state, config=config)

    # Si el grafo pausó pidiendo la URL de la API (HITL), lo reanudamos con lo
    # que la extensión ya nos mandó.
    needs_url = False
    if _interrupts(result):
        if req.base_url and req.authorized:
            result = _graph.invoke(
                Command(resume={
                    "base_url": req.base_url,
                    "openapi_path": req.openapi_path,
                    "authorized": True,
                }),
                config=config,
            )
        else:
            # No hay URL: cancelamos el DAST y dejamos que el grafo cierre con SAST.
            result = _graph.invoke(
                Command(resume={"authorized": False}),
                config=config,
            )
            needs_url = True

    return AnalyzeResponse(
        answer=result.get("answer", "") if isinstance(result, dict) else "",
        intent=result.get("intent", "") if isinstance(result, dict) else "",
        run_dir=result.get("run_dir", "") if isinstance(result, dict) else "",
        timings=result.get("timings", {}) if isinstance(result, dict) else {},
        needs_api_url=needs_url,
    )
