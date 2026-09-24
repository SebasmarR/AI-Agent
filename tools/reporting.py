"""Escritura de reportes JSON modulares en la carpeta output/.

Cada herramienta escribe su PROPIO archivo, sin mezclar resultados:

    output/
      2026-09-16_23-40-12/
        semgrep.json
        schemathesis.json
        nuclei.json
        report.json        (informe del agente, separado de las herramientas)

Se crea una subcarpeta por ejecución (timestamp) para no pisar corridas
anteriores.
"""

import json
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT_DIR = ROOT / "output"


def new_run_dir() -> Path:
    """Crea y devuelve una carpeta nueva para esta ejecución (por timestamp)."""
    stamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    run_dir = OUTPUT_DIR / stamp
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir


def write_tool_report(run_dir: Path, tool_name: str, data) -> Path:
    """Guarda el resultado de UNA herramienta en output/<run>/<tool>.json.

    `data` puede ser un dict o el string JSON que devuelve la herramienta; se
    normaliza a JSON legible. No se mezcla con el de otras herramientas.
    """
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except json.JSONDecodeError:
            data = {"raw": data}

    run_dir = Path(run_dir)   # el estado del grafo lo guarda como str
    path = run_dir / f"{tool_name}.json"
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2),
                    encoding="utf-8")
    return path
