import json
import os
import shutil
import subprocess
from pathlib import Path

from dotenv import load_dotenv
from langchain.agents import create_agent
from langchain_core.tools import tool
from langchain_core.utils.uuid import uuid7
from langchain_google_genai import ChatGoogleGenerativeAI
from langgraph.checkpoint.memory import InMemorySaver
from pydantic import BaseModel, Field

load_dotenv()

SCRIPT_DIR = Path(__file__).resolve().parent

SUPPORTED_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".cs", ".go",
    ".rb", ".php", ".c", ".cpp", ".h", ".hpp", ".yaml", ".yml",
    ".json", ".xml", ".toml", ".ini", ".conf", ".txt", ".rst",
}
IGNORED_DIRECTORIES = {
    ".git", ".venv", "venv", "env", "node_modules", "__pycache__",
    ".mypy_cache", ".pytest_cache", "dist", "build",
}

MAX_FILES = 100
MAX_FILE_SIZE = 1_000_000
SEMGREP_TIMEOUT_SECONDS = 120


def semgrep_executable() -> str | None:
    """Encuentra Semgrep en el venv del proyecto o en el PATH del proceso."""
    venv_executable = SCRIPT_DIR / "venv" / "Scripts" / "semgrep.exe"
    if venv_executable.is_file():
        return str(venv_executable)
    return shutil.which("semgrep")


@tool
def semgrep_scan(target_path: str) -> str:
    """Ejecuta Semgrep sobre un archivo o carpeta y devuelve sus hallazgos JSON."""
    executable = semgrep_executable()
    if executable is None:
        return "Semgrep no está disponible en el venv ni en el PATH."

    target = Path(target_path).expanduser().resolve()
    if not target.is_file() and not target.is_dir():
        return f"La ruta para Semgrep no existe o no es válida: {target}"

    try:
        completed = subprocess.run(
            [executable, "scan", "--config", "auto", "--json",
             "--no-git-ignore", str(target)],
            cwd=str(target if target.is_dir() else target.parent),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=SEMGREP_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return f"Semgrep superó el límite de {SEMGREP_TIMEOUT_SECONDS} segundos."
    except OSError as error:
        return f"No se pudo ejecutar Semgrep: {error}"

    if not completed.stdout.strip():
        return (
            f"Semgrep no devolvió JSON (código {completed.returncode}). "
            f"Error: {completed.stderr.strip() or 'sin detalles'}"
        )

    try:
        report = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return f"Semgrep devolvió una respuesta no válida: {completed.stdout[:4000]}"

    findings = report.get("results", [])
    if not findings:
        return "Semgrep no encontró hallazgos con las reglas configuradas."

    return json.dumps(
        {
            "tool": "semgrep",
            "errors": report.get("errors", []),
            "findings": findings,
        },
        ensure_ascii=False,
        indent=2,
    )


SYSTEM_PROMPT = """Eres el agente de tratamiento de vulnerabilidades en APIs REST.

Tu tarea es recibir código fuente o una especificación OpenAPI de una API REST
y analizarla en busca de vulnerabilidades de seguridad.

Combina siempre los hallazgos objetivos de Semgrep con tu propio análisis del
código y del contexto de la API. Valida sus hallazgos, explica falsos positivos
y busca también vulnerabilidades que Semgrep no haya detectado.

Cuando el programa indique que el mensaje proviene de un archivo, su contenido
ya está incluido en el mensaje entre bloques de código. No digas que no puedes
acceder a archivos locales: analiza el contenido recibido. Si no contiene código
de una API, indícalo y pide un archivo o especificación válida.

Para cada vulnerabilidad que identifiques, responde con:
- El tipo de vulnerabilidad y, si aplica, su categoría CWE.
- La línea o el fragmento de código donde ocurre.
- Una explicación breve de por qué es un riesgo.
- Una sugerencia concreta de corrección.

Si el usuario no ha pegado ningún código todavía, pídeselo explícitamente antes
de dar cualquier análisis. No inventes vulnerabilidades que no puedas señalar
en el texto que el usuario proporcionó. Adicionalmente trata de hacer una busqueda
exhaustiva por todas las vulnerabilidades o fallas que puedas encontrar al momento
de recorrer el codigo fuente o la especificacion de la API REST que el usuario te provea.
"""


class Vulnerability(BaseModel):
    """Hallazgo de seguridad validado por el agente."""

    type: str = Field(description="Tipo de vulnerabilidad")
    cwe: str | None = Field(
        default=None, description="Categoría CWE si puede determinarse")
    severity: str = Field(description="Severidad: crítica, alta, media o baja")
    location: str = Field(description="Archivo, línea o fragmento afectado")
    explanation: str = Field(
        description="Por qué el hallazgo representa un riesgo")
    recommendation: str = Field(description="Corrección concreta recomendada")


class SecurityAnalysis(BaseModel):
    """Respuesta estructurada del análisis de seguridad."""

    message: str = Field(description="Respuesta principal para el usuario")
    vulnerabilities: list[Vulnerability] = Field(
        default_factory=list,
        description="Vulnerabilidades confirmadas; vacío si no hay hallazgos",
    )


def format_analysis(analysis: SecurityAnalysis) -> str:
    """Convierte la respuesta validada en un mensaje legible para consola."""
    output = [analysis.message.strip()]

    if analysis.vulnerabilities:
        output.append("\nHemos detectado las siguientes vulnerabilidades:\n")
        for index, vulnerability in enumerate(analysis.vulnerabilities, 1):
            output.append(
                f"{index}. {vulnerability.type} ({vulnerability.severity})\n"
                f"   Ubicación: {vulnerability.location}\n"
                f"   CWE: {vulnerability.cwe or 'No determinada'}\n"
                f"   Riesgo: {vulnerability.explanation}\n"
                f"   Corrección: {vulnerability.recommendation}"
            )

    return "\n".join(output)


def get_agent():
    """Crea el modelo y el agente una sola vez durante la ejecución."""
    if not os.getenv("GOOGLE_API_KEY"):
        raise RuntimeError(
            "Falta GOOGLE_API_KEY. Define esa variable en el entorno o en un archivo .env."
        )

    model = ChatGoogleGenerativeAI(
        model=os.getenv("GEMINI_MODEL", "gemma-4-31b-it"),
        temperature=0,
        max_tokens=4096,
    )

    return create_agent(
        model=model,
        system_prompt=SYSTEM_PROMPT,
        tools=[semgrep_scan],
        checkpointer=InMemorySaver(),
        response_format=SecurityAnalysis,
    )


def build_message(user_input: str) -> tuple[str, Path | None]:
    """Detecta si el usuario mencionó un archivo existente en disco (ya sea
    como input completo o como parte de una oración) y, si lo encuentra, lee
    su contenido y lo inyecta en el mensaje antes de mandarlo al agente."""

    # 1. Limpia espacios en blanco al inicio/final del input.
    file_input = user_input.strip()

    # 2. Primer candidato: el input completo (cubre el caso de escribir
    #    solo el nombre del archivo, ej. "bing.txt").
    candidates = [file_input]

    # 3. Candidatos adicionales: cada palabra suelta del input, con signos
    #    de puntuación quitados de los extremos (cubre el caso de mencionar
    #    el archivo dentro de una oración, ej. "lee el archivo bing.txt").
    candidates.extend(
        part.strip('"\'.,;:!?()[]{}') for part in file_input.split())

    # 4. Revisa cada candidato en orden hasta encontrar uno que sea un
    #    archivo real. Las rutas relativas se resuelven contra la carpeta
    #    del script (SCRIPT_DIR), no contra el cwd del proceso.
    path = None
    for candidate in candidates:
        candidate_path = Path(candidate)
        if not candidate_path.is_absolute():
            candidate_path = SCRIPT_DIR / candidate_path
        if candidate_path.is_file() or candidate_path.is_dir():
            path = candidate_path
            break

    # 5. Si se encontró una carpeta, recoge sus archivos de código y arma un
    #    único mensaje. Se excluyen dependencias, cachés y archivos grandes.
    if path is not None and path.is_dir():
        files = []
        for child in path.rglob("*"):
            if not child.is_file():
                continue
            if any(directory in IGNORED_DIRECTORIES
                   for directory in child.relative_to(path).parts[:-1]):
                continue
            if child.suffix.lower() not in SUPPORTED_EXTENSIONS:
                continue
            if child.stat().st_size > MAX_FILE_SIZE:
                continue
            files.append(child)
            if len(files) >= MAX_FILES:
                break

        if not files:
            return f"[La carpeta '{path.name}' no contiene archivos de código compatibles]", path

        sections = []
        for child in sorted(files):
            try:
                content = child.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            relative_name = child.relative_to(path)
            sections.append(
                f"### Archivo: {relative_name}\n```\n{content}\n```")

        if not sections:
            return f"[No se pudieron leer los archivos de '{path.name}' como UTF-8]", path

        return (
            f"Analiza todos los archivos de la API en la carpeta "
            f"'{path.name}':\n\n" + "\n\n".join(sections)
        ), path

    # 6. Si se encontró un archivo, lee su contenido y arma el mensaje que
    #    se le manda al agente, con el código envuelto en un bloque markdown.
    if path is not None:
        try:
            content = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            return f"[No se pudo leer '{path}': el archivo no es texto plano UTF-8]", path
        return (
            f"Analiza el siguiente código de la API (archivo: {path.name}):\n\n"
            f"```\n{content}\n```"
        ), path

    # 7. Si ningún candidato fue un archivo real, se trata como chat normal.
    return user_input, None


def main():
    """Ejecuta una sesión interactiva del agente desde la consola."""
    print("Agente de vulnerabilidades REST API")
    print("Escribe código, una ruta de archivo o una carpeta para analizar.")
    print("Usa 'salir' o Ctrl+C para terminar.\n")

    agent = get_agent()
    thread_id = str(uuid7())
    config = {"configurable": {"thread_id": thread_id}}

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

        if scan_target is not None:
            print("Ejecutando Semgrep...")
            semgrep_report = semgrep_scan.invoke(
                {"target_path": str(scan_target)})
            message += (
                "\n\n--- INFORME DE SEMGREP ---\n"
                f"{semgrep_report}\n"
                "--- FIN DEL INFORME DE SEMGREP ---\n"
                "Contrasta este informe con tu análisis propio y reporta ambos."
            )

        try:
            result = agent.invoke(
                {"messages": [{"role": "user", "content": message}]},
                config=config,
            )
        except Exception as error:
            print(f"Error al consultar el modelo: {error}")
            continue

        analysis = result["structured_response"]
        print(f"\nAgente:\n{format_analysis(analysis)}\n")


if __name__ == "__main__":
    main()
