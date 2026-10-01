"""Pruebas dinámicas (DAST) con Schemathesis sobre una API en ejecución.

Se usa el CLI oficial de Schemathesis (v4), que es la interfaz estable, en
lugar de su API interna de Python (que cambia entre versiones). El CLI genera
casos de prueba a partir de la especificación OpenAPI y los lanza contra la API
desplegada, y escribe un informe JSON que aquí resumimos para el agente.

Flujo típico:
1. El desarrollador despliega la API por su cuenta y da su base_url y openapi.
2. schemathesis_api_scan(openapi_path, base_url) ejecuta el CLI contra ella.
"""

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from langchain_core.tools import tool

ROOT = Path(__file__).resolve().parents[1]
# Límite duro del subprocess (red de seguridad). El presupuesto real lo marca
# MAX_TIME, que hace que Schemathesis termine solo mucho antes.
TIMEOUT = int(os.getenv("SCHEMATHESIS_TIMEOUT", "150"))
# Ejemplos por operación. Un valor moderado da buena cobertura sin alargar el run.
MAX_EXAMPLES = int(os.getenv("SCHEMATHESIS_MAX_EXAMPLES", "10"))
# Presupuesto de tiempo total del run; Schemathesis para al agotarlo. Alineado
# con Nuclei (~60s) para que el DAST en paralelo termine en ~1 min.
MAX_TIME = int(os.getenv("SCHEMATHESIS_MAX_TIME", "60"))
# Fases a ejecutar. coverage detecta muchos fallos de contrato (status/tipos no
# documentados), así que la incluimos; stateful queda fuera por lenta.
PHASES = os.getenv("SCHEMATHESIS_PHASES", "examples,coverage,fuzzing")
# Workers concurrentes: "auto" ajusta según CPU.
WORKERS = os.getenv("SCHEMATHESIS_WORKERS", "auto")


def _schemathesis() -> str | None:
    """Localiza el ejecutable de Schemathesis en el venv del proyecto o el PATH."""
    for name in ("schemathesis.exe", "st.exe", "schemathesis", "st"):
        candidate = ROOT / "venv" / "Scripts" / name
        if candidate.is_file():
            return str(candidate)
    return shutil.which("schemathesis") or shutil.which("st")


def _result(status: str, spec: str, reason: str, extra: dict | None = None) -> str:
    payload = {
        "tool": "schemathesis",
        "status": status,
        "specification": spec,
        "reason": reason,
        "findings": [],
    }
    if extra:
        payload.update(extra)
    return json.dumps(payload, ensure_ascii=False, indent=2)


def _summarize_report(report: dict) -> dict:
    """Extrae lo esencial del informe JSON de Schemathesis para el LLM.

    El esquema del report puede variar entre versiones, así que leemos de forma
    defensiva y conservamos el objeto crudo recortado por si acaso.
    """
    summary: dict = {}

    # Estadísticas de operaciones (total/probadas/errores) y casos generados.
    operations = report.get("operations")
    if isinstance(operations, dict):
        summary["operations"] = {
            k: operations.get(k)
            for k in ("total", "selected", "tested", "errored", "skipped")
            if k in operations
        }
    test_cases = report.get("test_cases")
    if isinstance(test_cases, dict):
        summary["test_cases"] = {
            k: test_cases.get(k)
            for k in ("generated", "with_failures", "unique_failures")
            if k in test_cases
        }
    if isinstance(report.get("stop_reason"), str):
        summary["stop_reason"] = report["stop_reason"]

    # Fallos: en v4 cada entrada es un TIPO de fallo con su recuento y las
    # operaciones (método + ruta) donde ocurrió. Extraemos todo ese detalle.
    failures = []
    for item in report.get("failures", []) or []:
        if not isinstance(item, dict):
            continue
        ops = []
        for op in item.get("operations", []) or []:
            if isinstance(op, dict):
                label = " ".join(str(op.get(k, ""))
                                 for k in ("method", "path")).strip()
                ops.append(label or op.get("verbose_name") or str(op))
            else:
                ops.append(str(op))
        failures.append({
            "type": item.get("type"),
            "title": item.get("title"),
            "severity": item.get("severity"),
            "count": item.get("count"),
            "operations": ops[:20],
        })
    summary["failures"] = failures

    # Errores de ejecución (p. ej. de conexión) reportados aparte de los fallos.
    errors = []
    for item in report.get("errors", []) or []:
        if isinstance(item, dict):
            errors.append({"title": item.get("title"),
                          "count": item.get("count")})
    if errors:
        summary["errors"] = errors

    return summary


@tool
def schemathesis_api_scan(openapi_path: str, base_url: str = "") -> str:
    """Ejecuta Schemathesis (DAST) contra una API desplegada.

    openapi_path: ruta local o URL de la especificación OpenAPI que indica el
    desarrollador.
    base_url: URL de la API que el desarrollador ya tiene en marcha, por ejemplo
    http://127.0.0.1:5000.

    Genera casos desde OpenAPI y los lanza contra la API real. Devuelve un JSON
    con status (completed / completed_no_cases / timeout / error / not_run) y
    los hallazgos.
    """
    exe = _schemathesis()
    if exe is None:
        return _result("not_run", openapi_path,
                       "Schemathesis no está disponible en el venv ni en el PATH.")

    if not openapi_path or not openapi_path.strip():
        return _result("not_run", openapi_path,
                       "Falta openapi_path (la API no expuso una especificación OpenAPI).")

    is_url_spec = openapi_path.startswith(("http://", "https://"))
    if not is_url_spec:
        spec_file = Path(openapi_path).expanduser()
        if not spec_file.is_file():
            return _result("error", openapi_path,
                           f"No existe la especificación OpenAPI: {spec_file}")

    if not base_url.startswith(("http://", "https://")):
        return _result("error", openapi_path,
                       "base_url debe ser una URL HTTP(S) de la API desplegada.")

    with tempfile.TemporaryDirectory() as tmp:
        report_path = Path(tmp) / "schemathesis-report.json"
        command = [
            exe, "run", openapi_path,
            "--url", base_url.rstrip("/"),
            "--max-examples", str(MAX_EXAMPLES),
            "--max-time", str(MAX_TIME),
            "--phases", PHASES,
            "--workers", str(WORKERS),
            "--report", "json",
            "--report-json-path", str(report_path),
            "--no-color",
        ]

        # En Windows la salida de Schemathesis usa caracteres que cp1252 no
        # puede codificar y el proceso muere con UnicodeEncodeError. Forzar
        # UTF-8 en el entorno del subproceso lo evita.
        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"

        try:
            completed = subprocess.run(
                command,
                capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=TIMEOUT, check=False, env=env,
            )
        except subprocess.TimeoutExpired:
            return _result("timeout", openapi_path,
                           f"Schemathesis superó el límite de {TIMEOUT} segundos.")
        except OSError as error:
            return _result("error", openapi_path,
                           f"No se pudo ejecutar Schemathesis: {error}")

        report = None
        if report_path.is_file():
            try:
                report = json.loads(report_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                report = None

    stdout_tail = (completed.stdout or "")[-1500:]
    stderr_tail = (completed.stderr or "")[-1500:]

    if report is None:
        # Sin informe JSON: devolvemos la salida de consola como diagnóstico.
        status = "completed_no_cases" if completed.returncode == 0 else "error"
        return _result(
            status, openapi_path,
            "Schemathesis terminó sin generar informe JSON.",
            {"exit_code": completed.returncode,
             "stdout_tail": stdout_tail, "stderr_tail": stderr_tail},
        )

    summary = _summarize_report(report)
    tested = (summary.get("operations") or {}).get("tested")
    status = "completed" if (summary.get("failures")
                             or tested) else "completed_no_cases"

    return json.dumps({
        "tool": "schemathesis",
        "status": status,
        "specification": openapi_path,
        "base_url": base_url,
        "exit_code": completed.returncode,
        "max_examples": MAX_EXAMPLES,
        "summary": summary,
        "stdout_tail": stdout_tail,
    }, ensure_ascii=False, indent=2)
