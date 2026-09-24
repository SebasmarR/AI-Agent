"""Análisis estático (SAST) con Semgrep.

Devuelve SIEMPRE un JSON con un campo "status" (igual que schemathesis y nuclei)
para que el manejo de resultados sea uniforme:
completed / completed_no_findings / timeout / error / not_run.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path

from langchain_core.tools import tool

ROOT = Path(__file__).resolve().parents[1]
TIMEOUT = int(os.getenv("SEMGREP_TIMEOUT", "300"))


def _semgrep() -> str | None:
    """Busca Semgrep en el venv del proyecto o en el PATH."""
    venv = ROOT / "venv" / "Scripts" / "semgrep.exe"
    return str(venv) if venv.is_file() else shutil.which("semgrep")


def _result(status: str, reason: str, findings=None) -> str:
    return json.dumps({"tool": "semgrep", "status": status, "reason": reason,
                       "findings": findings or []}, ensure_ascii=False, indent=2)


@tool
def semgrep_scan(target_path: str) -> str:
    """Ejecuta Semgrep sobre un archivo o carpeta y devuelve sus hallazgos JSON."""
    exe = _semgrep()
    if exe is None:
        return _result("not_run", "Semgrep no está disponible en el venv ni en el PATH.")

    target = Path(target_path).expanduser().resolve()
    if not target.exists():
        return _result("error", f"La ruta para Semgrep no existe: {target}")

    try:
        r = subprocess.run(
            [exe, "scan", "--config", "auto", "--json",
                "--no-git-ignore", str(target)],
            cwd=str(target if target.is_dir() else target.parent),
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=TIMEOUT, check=False,
        )
    except subprocess.TimeoutExpired:
        return _result("timeout", f"Semgrep superó el límite de {TIMEOUT} segundos.")
    except OSError as e:
        return _result("error", f"No se pudo ejecutar Semgrep: {e}")

    if not r.stdout.strip():
        return _result("error",
                       f"Semgrep no devolvió JSON: {r.stderr.strip() or 'sin detalles'}")
    try:
        report = json.loads(r.stdout)
    except json.JSONDecodeError:
        return _result("error", f"Respuesta no válida de Semgrep: {r.stdout[:1000]}")

    findings = report.get("results", [])
    if not findings:
        return _result("completed_no_findings", "Semgrep no encontró hallazgos.")
    return json.dumps({
        "tool": "semgrep",
        "status": "completed",
        "errors": report.get("errors", []),
        "findings": findings,
    }, ensure_ascii=False, indent=2)
