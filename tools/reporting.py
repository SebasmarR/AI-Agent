"""Escritura de los reportes en la carpeta de salida.

Cada ejecución genera una carpeta con:
    <salida>/
      report.md          (informe por secciones)
      semgrep.json       (resultado crudo de Semgrep)
      schemathesis.json  (resultado crudo de Schemathesis)
      zap.json           (resultado crudo de OWASP ZAP)
      llm_reasoning.json (razonamiento propio del agente)

La carpeta base por defecto es la del proyecto (output/), pero se puede dirigir a
la carpeta que el usuario tenga abierta (p. ej. en VS Code) y darle el nombre que
quiera (lo pregunta el Human-in-the-loop).
"""

import json
import re
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT_DIR = ROOT / "output"


def _safe_name(name: str) -> str:
    """Convierte el nombre que da el usuario en un nombre de carpeta válido."""
    name = (name or "").strip()
    # caracteres no válidos en Windows
    name = re.sub(r'[<>:"/\\|?*]', "_", name)
    return name or datetime.now().strftime("%Y-%m-%d_%H-%M-%S")


def new_run_dir(base_dir: str = "", folder_name: str = "") -> Path:
    """Crea y devuelve la carpeta de salida de esta ejecución.

    - base_dir: dónde crear la carpeta. Si se da (p. ej. el workspace del
      usuario), se usa esa; si no, la carpeta output/ del proyecto.
    - folder_name: nombre de la carpeta. Si no se da, se usa un timestamp.
    """
    parent = Path(base_dir) if base_dir and Path(
        base_dir).is_dir() else OUTPUT_DIR
    run_dir = parent / _safe_name(folder_name)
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


def write_fixes_report(run_dir, fixes: list) -> dict:
    """Guarda la guía de remediación (fase propositiva) en fixes.md a partir de
    los cambios estructurados.

    `fixes` es la lista de cambios propuestos (cada uno con: vulnerability,
    severity, owasp, how_to_fix, file, line, current_code, suggested_code). Aquí
    se arma el Markdown legible por vulnerabilidad. Es solo una guía: aplicar el
    cambio en el editor lo hace la extensión (do/undo).

    Devuelve {"md": <ruta>, "text": <markdown>}.
    """
    run_dir = Path(run_dir)
    fixes = fixes or []

    parts = ["# Soluciones propuestas\n"]
    if not fixes:
        parts.append("_No se propusieron soluciones en este análisis._\n")
    else:
        parts.append(
            f"Se proponen soluciones para **{len(fixes)} vulnerabilidad(es)**. "
            "Para cada una se indica cómo corregirla y el cambio de código.\n")

    for fx in fixes:
        if not isinstance(fx, dict):
            continue
        num = fx.get("id", "")
        vuln = fx.get("vulnerability", "vulnerabilidad")
        sev = fx.get("severity", "")
        owasp = fx.get("owasp", "")
        file = fx.get("file", "")
        line = fx.get("line", "")
        how = fx.get("how_to_fix", "")
        current = fx.get("current_code", "")
        suggested = fx.get("suggested_code", "")
        lang = _lang_for(file)

        meta = " · ".join(x for x in (str(sev), str(owasp)) if x)
        parts.append(f"## {num}. {vuln}" + (f"\n\n_{meta}_" if meta else ""))

        parts.append("\n**Cómo se soluciona**\n")
        parts.append(f"{how or '_Sin descripción._'}\n")

        parts.append("**En qué parte**\n")
        if file:
            ubic = f"`{file}`" + (f" (línea {line})" if line else "")
        else:
            ubic = "_No se pudo ubicar en un archivo concreto._"
        parts.append(f"{ubic}\n")

        if current:
            parts.append("**Línea de código actual**\n")
            parts.append(f"```{lang}\n{current}\n```\n")

        parts.append("**Cómo corregirlo**\n")
        if suggested:
            parts.append(f"```{lang}\n{suggested}\n```\n")
        else:
            parts.append("_Ver la descripción de arriba._\n")

    text = "\n".join(parts)
    md_path = run_dir / "fixes.md"
    md_path.write_text(text, encoding="utf-8")
    return {"md": str(md_path), "text": text}


# Extensiones -> etiqueta de lenguaje para los bloques de código del fixes.md.
_LANG_BY_EXT = {
    ".py": "python", ".js": "javascript", ".ts": "typescript",
    ".java": "java", ".go": "go", ".rb": "ruby", ".php": "php",
    ".cs": "csharp", ".yaml": "yaml", ".yml": "yaml", ".json": "json",
    ".sql": "sql", ".sh": "bash",
}


def _lang_for(file: str) -> str:
    """Etiqueta de lenguaje para resaltar el bloque de código según el archivo."""
    name = (file or "").lower()
    if name.endswith("dockerfile") or name == "dockerfile":
        return "dockerfile"
    ext = Path(name).suffix
    return _LANG_BY_EXT.get(ext, "")


def _semgrep_line(f: dict) -> str:
    """Resume UN hallazgo de Semgrep a una sola línea compacta y legible.

    Semgrep devuelve objetos enormes (campo `extra` con metadatos, el código,
    etc.). Aquí extraemos solo lo útil: regla, archivo:línea y severidad.
    """
    check_id = f.get("check_id") or f.get("name") or "regla"
    # El nombre de la regla suele ser larguísimo (p. ej.
    # "python.flask.security.audit.hardcoded-config..."). Nos quedamos con la
    # última parte, que es la legible.
    short_rule = str(check_id).split(".")[-1].replace("-", " ")

    extra = f.get("extra", {}) if isinstance(f.get("extra"), dict) else {}
    sev = (extra.get("severity") or f.get("severity") or "").upper()
    sev_map = {"ERROR": "alta", "WARNING": "media", "INFO": "baja"}
    sev_es = sev_map.get(sev, sev.lower())

    path = f.get("path", "")
    line = ""
    start = f.get("start", {})
    if isinstance(start, dict) and start.get("line"):
        line = f":{start['line']}"
    # Ruta corta: solo el nombre de archivo + línea.
    loc = (Path(path).name + line) if path else ""

    out = f"`{short_rule}`"
    if sev_es:
        out += f" ({sev_es})"
    if loc:
        out += f" — `{loc}`"
    return out


def _findings_block(tool_data: dict, tool: str = "") -> str:
    """Resumen legible y compacto de los hallazgos de una herramienta."""
    if not isinstance(tool_data, dict) or not tool_data:
        return "_No ejecutado en este análisis._"
    status = tool_data.get("status", "desconocido")
    reason = tool_data.get("reason", "")
    lines = [f"- **Estado:** `{status}`"]
    if reason:
        lines.append(f"- **Detalle:** {reason}")

    findings = tool_data.get("findings") or []
    summary = tool_data.get("summary") or {}
    failures = summary.get("failures") or []

    if tool == "semgrep" and findings:
        lines.append(f"- **Hallazgos:** {len(findings)}")
        for f in findings[:40]:
            if isinstance(f, dict):
                lines.append(f"  - {_semgrep_line(f)}")
    elif findings:
        lines.append(f"- **Hallazgos:** {len(findings)}")
        for f in findings[:40]:
            if isinstance(f, dict):
                name = f.get("name") or f.get("template_id") or "hallazgo"
                sev = f.get("severity", "")
                loc = f.get("matched_url") or f.get("path") or ""
                lines.append(f"  - {name}"
                             + (f" ({sev})" if sev else "")
                             + (f" — `{loc}`" if loc else ""))
    elif failures:
        lines.append(f"- **Fallos de contrato:** {len(failures)}")
        for f in failures[:40]:
            if isinstance(f, dict):
                title = f.get("title") or f.get("type") or "fallo"
                sev = f.get("severity", "")
                count = f.get("count", "")
                lines.append(f"  - {title}"
                             + (f" ({sev})" if sev else "")
                             + (f" ×{count}" if count else ""))
    else:
        lines.append("- **Hallazgos:** ninguno.")
    return "\n".join(lines)


def write_markdown_report(run_dir, results: dict, llm_reasoning: str,
                          comparison: str, timings: dict | None = None) -> Path:
    """Genera el informe Markdown en output/<run>/report.md.

    Estructura de lo general a lo granular:
      1. Índice de navegación.
      2. Informe consolidado (resumen + métricas + tabla + detalle) -> viene del
         nodo de comparación (ya formateado por el LLM).
      3. Evidencia cruda por herramienta, en bloques COLAPSABLES (details).
    """
    run_dir = Path(run_dir)
    results = results or {}
    dast_tools = [k for k in ("schemathesis", "zap") if k in results]

    parts = ["# Informe de seguridad de la API\n"]
    if timings:
        t = " · ".join(f"{k}: {v}s" for k, v in timings.items())
        parts.append(f"_Tiempos:_ {t}\n")

    # 1) Índice de navegación (anclas).
    parts.append("## Índice\n")
    parts.append(
        "- [Informe consolidado](#informe-consolidado)\n"
        "- [Evidencia por herramienta](#evidencia-por-herramienta)\n")

    # 2) Informe consolidado (el LLM ya lo trae con resumen + métricas + tabla).
    parts.append('\n<a id="informe-consolidado"></a>\n')
    parts.append("# Informe consolidado\n")
    parts.append((comparison or "_No disponible._") + "\n")

    # 3) Evidencia cruda por herramienta, colapsable.
    parts.append('\n<a id="evidencia-por-herramienta"></a>\n')
    parts.append("# Evidencia por herramienta\n")
    parts.append(
        "_Resultados crudos de cada fuente. Expande el que quieras revisar._\n")

    def _collapsible(titulo: str, contenido: str) -> str:
        return (f"<details>\n<summary><b>{titulo}</b></summary>\n\n"
                f"{contenido}\n\n</details>\n")

    parts.append(_collapsible(
        "Semgrep (SAST)", _findings_block(results.get("semgrep", {}), "semgrep")))
    for t in dast_tools:
        parts.append(_collapsible(
            f"{t.capitalize()} (DAST)", _findings_block(results.get(t, {}), t)))
    parts.append(_collapsible(
        "Razonamiento propio del agente (LLM)",
        (llm_reasoning or "_No disponible._")))

    path = run_dir / "report.md"
    path.write_text("\n".join(parts), encoding="utf-8")
    return path
