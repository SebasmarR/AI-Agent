"""Agente de tratamiento de vulnerabilidades en APIs REST (rediseño multi-nodo).

Arquitectura: un grafo de LangGraph (ver graph.py) con un router que clasifica la
intención y nodos especializados, cada uno con su prompt propio y corto:

    router -> {conceptual | sast | dast_ask -> dast_run | offtopic} -> report

Cambios de la iteración semana 7:
- El agente NO despliega la API. El desarrollador la despliega y da su URL.
- Human-in-the-loop: en el modo dinámico el agente pregunta si la API está
  encendida y pide autorización antes de correr Schemathesis y Nuclei.
- Modos: ligero (solo SAST, /sast) y robusto (SAST + DAST, /dast).
- Reportes JSON modulares por herramienta en output/.
- Observabilidad con LangSmith (si están las variables de entorno).
"""

import logging
import os
import warnings

from dotenv import load_dotenv
from langchain_core.utils.uuid import uuid7
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from agent.graph import build_graph
from tools.file_loader import build_message

load_dotenv()
# Silencia avisos cosméticos de la librería de Google (no son errores).
logging.getLogger("google_genai.types").setLevel(logging.ERROR)
logging.getLogger("google_genai").setLevel(logging.ERROR)
logging.getLogger("google.genai").setLevel(logging.ERROR)
warnings.filterwarnings(
    "ignore", message="there are non-text parts in the response")


def _init_langsmith() -> None:
    """Activa el trazado con LangSmith si el usuario configuró la clave.

    Basta con LANGSMITH_API_KEY en el entorno; aquí ponemos el resto de valores
    por defecto para que las trazas aparezcan agrupadas por proyecto.
    """
    if os.getenv("LANGSMITH_API_KEY"):
        os.environ.setdefault("LANGSMITH_TRACING", "true")
        os.environ.setdefault("LANGSMITH_PROJECT", "api-sec-agent")
        print("[LangSmith] Trazado activado "
              f"(proyecto: {os.environ['LANGSMITH_PROJECT']}).")


def _ask_dast_authorization(payload: dict) -> dict:
    """Pide en consola los datos que el nodo DAST necesita (HITL)."""
    print("\n" + "=" * 70)
    print("  CONFIRMACIÓN REQUERIDA (Human-in-the-loop) — Pruebas dinámicas")
    print("=" * 70)
    print(f"  {payload.get('message', '')}")
    print("-" * 70)
    print("  Recuerda: TÚ despliegas la API; el agente solo la prueba.")

    base_url = input("  URL base de la API (enter para cancelar): ").strip()
    if not base_url:
        return {"authorized": False}
    openapi_path = input(
        "  URL/ruta del OpenAPI (opcional, enter para omitir): ").strip()
    choice = input(
        "  ¿Autorizas ejecutar Schemathesis y OWASP ZAP? [s/n]: ").strip().lower()
    authorized = choice in {"s", "si", "sí", "y", "yes"}
    return {"base_url": base_url, "openapi_path": openapi_path,
            "authorized": authorized}


def _interrupts(result) -> list:
    """Devuelve las interrupciones pendientes de un resultado del grafo."""
    if not isinstance(result, dict):
        return []
    value = result.get("__interrupt__")
    if not value:
        return []
    return list(value) if isinstance(value, (list, tuple)) else [value]


def _ask_folder_name(payload: dict) -> dict:
    """Pide en consola el nombre de la carpeta del informe (HITL)."""
    print("\n" + "=" * 70)
    print("  NOMBRE DEL INFORME (Human-in-the-loop)")
    print("=" * 70)
    print(f"  {payload.get('message', '')}")
    name = input("  Nombre de la carpeta: ").strip()
    return {"folder_name": name}


def _resume(graph, result, config):
    """Atiende las interrupciones HITL en consola y reanuda el grafo.

    Según el tipo de interrupción, pide el nombre de la carpeta o los datos del
    DAST (URL + autorización).
    """
    while _interrupts(result):
        interrupt_obj = _interrupts(result)[0]
        payload = getattr(interrupt_obj, "value", {}) or {}
        if payload.get("type") == "folder_name":
            decision = _ask_folder_name(payload)
        else:
            decision = _ask_dast_authorization(payload)
        result = graph.invoke(Command(resume=decision), config=config)
    return result


def main():
    print("Agente de vulnerabilidades REST API (multi-nodo)")
    print("Pídele 'analiza mi API <ruta>' y hará el análisis estático (SAST) y")
    print("luego te preguntará si tu API está encendida para el dinámico (DAST).")
    print("Comandos: '/sast' solo estático (no pregunta) · '/dast' fuerza el completo.")
    print("Tú despliegas la API; el agente te pedirá su URL antes del DAST.")
    print("Usa 'salir' o Ctrl+C para terminar.\n")

    _init_langsmith()
    graph = build_graph(checkpointer=InMemorySaver())
    config = {"configurable": {"thread_id": str(uuid7())}}

    while True:
        try:
            user_input = input("Tú: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nSesión terminada.")
            break

        if not user_input:
            continue
        if user_input.lower() in {"salir", "exit", "quit"}:
            print("Sesión terminada.")
            break

        message, scan_target = build_message(user_input)
        state = {"user_input": message}
        if scan_target is not None:
            state["project_path"] = str(scan_target)
            # El informe se guarda dentro de la carpeta del proyecto analizado.
            state["output_base"] = str(scan_target)

        try:
            result = graph.invoke(state, config=config)
            if _interrupts(result):
                result = _resume(graph, result, config)
        except Exception as error:  # noqa: BLE001
            print(f"Error al ejecutar el agente: {error}")
            continue

        answer = result.get("answer") if isinstance(result, dict) else None
        print(f"\nAgente:\n{answer or 'No se generó una respuesta.'}\n")
        run_dir = result.get("run_dir") if isinstance(result, dict) else None
        if run_dir:
            print(f"[Reportes guardados en: {run_dir}]\n")


if __name__ == "__main__":
    main()
