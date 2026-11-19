"""Escaneo dinámico (DAST) con OWASP ZAP vía Docker.

Reemplaza a Nuclei como herramienta DAST. ZAP es una app Java pesada, así que en
lugar de instalar el binario se usa su **imagen Docker oficial** (zaproxy/zap-stable),
que trae todo autocontenido. Se usan los scripts de automatización de ZAP:

- `zap-api-scan.py`  : escaneo orientado a APIs, consume el OpenAPI directamente.
- `zap-baseline.py`  : escaneo pasivo contra la URL si no hay OpenAPI.

Diseño robusto (requisito de la reunión): si Docker no está disponible, la imagen
no se puede descargar o el escaneo falla, se devuelve status "not_run"/"error"
SIN romper el resto del análisis. Ningún detalle técnico puntual bloquea el flujo.

El resultado se escribe en formato JSON dentro de un directorio temporal montado
como volumen, y aquí lo resumimos a la estructura común (status + findings).

Nota sobre Windows: ZAP corre dentro del contenedor como usuario no-root, lo que
en volúmenes montados desde Windows suele impedirle ESCRIBIR el reporte JSON (el
contenedor termina pero no deja el archivo). Para evitarlo ejecutamos el
contenedor con `--user root`. Si aun así no aparece el reporte, se intenta
localizar cualquier .json dejado en el volumen y, en último caso, se devuelve el
stdout/stderr real de ZAP en el campo `reason` para poder diagnosticar.
"""

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from langchain_core.tools import tool

TIMEOUT = int(os.getenv("ZAP_TIMEOUT", "300"))
ZAP_IMAGE = os.getenv("ZAP_DOCKER_IMAGE", "zaproxy/zap-stable")

# Rutas típicas de Docker Desktop en Windows por si 'docker' no está en el PATH
# del proceso que ejecuta el agente (p. ej. uvicorn lanzado desde otra shell).
_local = os.environ.get("LOCALAPPDATA", "")
_DOCKER_CANDIDATES = (
    # Docker Desktop instalado desde Microsoft Store (por usuario).
    os.path.join(_local, "Programs", "DockerDesktop",
                 "resources", "bin", "docker.exe"),
    # Instalación clásica (para todos los usuarios).
    r"C:\Program Files\Docker\Docker\resources\bin\docker.exe",
    r"C:\ProgramData\DockerDesktop\version-bin\docker.exe",
)


def _docker() -> str | None:
    """Localiza el ejecutable de Docker: PATH o rutas típicas de Docker Desktop."""
    found = shutil.which("docker")
    if found:
        return found
    for candidate in _DOCKER_CANDIDATES:
        if candidate and Path(candidate).is_file():
            return candidate
    return None


def _docker_env(docker: str) -> dict:
    """Entorno para ejecutar docker, con su carpeta bin en el PATH.

    Docker necesita utilidades vecinas (p. ej. docker-credential-desktop) que
    viven junto al ejecutable. Si llamamos a docker por ruta absoluta sin esa
    carpeta en el PATH, falla al obtener credenciales. Aquí la añadimos.
    """
    env = dict(os.environ)
    bin_dir = str(Path(docker).parent)
    env["PATH"] = bin_dir + os.pathsep + env.get("PATH", "")
    return env


def _docker_running(docker: str) -> bool:
    """Comprueba que el daemon de Docker responde (Docker Desktop encendido)."""
    try:
        r = subprocess.run([docker, "info"], capture_output=True,
                           text=True, timeout=20, env=_docker_env(docker))
        return r.returncode == 0
    except (subprocess.SubprocessError, OSError):
        return False


def _tail(text: str, limit: int = 600) -> str:
    """Últimos `limit` caracteres de la salida de ZAP, en una línea, para el
    campo reason (sirve para diagnosticar sin volcar logs enormes)."""
    text = (text or "").strip()
    if not text:
        return ""
    text = " ".join(text.split())
    return text[-limit:]


def _rewrite_host(text: str) -> str:
    """Reemplaza localhost/127.0.0.1 por host.docker.internal en el OpenAPI.

    El contenedor de ZAP no puede resolver 'localhost' del host; traduciendo el
    host embebido en el spec, ZAP ataca la API real a través de la pasarela de
    Docker. Cubre http(s)://localhost[:puerto] y http(s)://127.0.0.1[:puerto]."""
    return (text
            .replace("127.0.0.1", "host.docker.internal")
            .replace("localhost", "host.docker.internal"))


def _looks_like_openapi(text: str) -> bool:
    """True si el texto es REALMENTE un OpenAPI/Swagger (no una colección de
    Postman ni otro JSON/YAML). Requiere la clave de versión (openapi/swagger)
    más `info` y `paths`. Evita el error de ZAP 'info.title is missing'."""
    if not text:
        return False
    low = text.lower()
    if "schema.getpostman.com" in low or '"_postman_id"' in low:
        return False
    has_version = ('"openapi"' in low or "openapi:" in low
                   or '"swagger"' in low or "swagger:" in low)
    has_info = '"info"' in low or "info:" in low
    has_paths = '"paths"' in low or "paths:" in low
    return has_version and has_info and has_paths


def _load_spec_text(openapi_path: str, docker: str) -> str | None:
    """Devuelve el texto del OpenAPI, sea una URL o un archivo local.

    - URL: se descarga DESDE EL HOST (donde 'localhost' sí es la API), así no
      dependemos de que el contenedor la alcance para leer el spec.
    - Archivo: se lee directamente.
    Devuelve None si no se puede obtener.
    """
    if openapi_path.startswith(("http://", "https://")):
        try:
            import urllib.request
            with urllib.request.urlopen(openapi_path, timeout=20) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except Exception:
            return None
    try:
        return Path(openapi_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _result(status: str, target: str, reason: str, findings=None) -> str:
    return json.dumps({"tool": "zap", "status": status, "target_url": target,
                       "reason": reason, "findings": findings or []},
                      ensure_ascii=False, indent=2)


# Mapa de riesgo de ZAP (0-3) a severidad legible.
_RISK = {"3": "alta", "2": "media", "1": "baja", "0": "informativa",
         "High": "alta", "Medium": "media", "Low": "baja",
         "Informational": "informativa"}


def _parse_report(report_path: Path, target_url: str) -> str:
    """Convierte el JSON de ZAP (traditional-json) a la estructura común."""
    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return _result("error", target_url,
                       f"No se pudo leer el reporte de ZAP: {error}")

    findings = []
    for site in data.get("site", []) or []:
        for alert in site.get("alerts", []) or []:
            findings.append({
                "name": alert.get("alert") or alert.get("name"),
                "severity": _RISK.get(str(alert.get("riskcode", "")),
                                      alert.get("riskdesc", "")),
                "cwe": alert.get("cweid"),
                "description": (alert.get("desc") or "")[:300],
                "solution": (alert.get("solution") or "")[:300],
                "instances": len(alert.get("instances", []) or []),
                "matched_url": (alert.get("instances", [{}]) or [{}])[0].get("uri", ""),
            })

    status = "completed" if findings else "completed_no_findings"
    reason = (f"ZAP reportó {len(findings)} alertas."
              if findings else "ZAP no detectó alertas.")
    return json.dumps({"tool": "zap", "status": status,
                       "target_url": target_url, "reason": reason,
                       "findings": findings}, ensure_ascii=False, indent=2)


@tool
def zap_dast_scan(target_url: str, openapi_path: str = "") -> str:
    """Escaneo dinámico (DAST) con OWASP ZAP vía Docker contra una API en marcha.

    target_url: la base_url de la API ya desplegada (p. ej. http://127.0.0.1:5000).
    openapi_path: ruta/URL del OpenAPI (opcional). Si se da, ZAP hace un
    api-scan dirigido por la especificación; si no, un baseline pasivo.

    Devuelve JSON con status (completed / completed_no_findings / timeout /
    error / not_run) y los hallazgos. Si Docker/ZAP no están disponibles,
    devuelve not_run sin romper el análisis.
    """
    if not target_url.startswith(("http://", "https://")):
        return _result("error", target_url,
                       "target_url debe ser una URL HTTP(S) de la API desplegada.")

    docker = _docker()
    if docker is None:
        return _result("not_run", target_url,
                       "Docker no está disponible. Instala/arranca Docker Desktop "
                       "para habilitar el DAST con OWASP ZAP.")
    if not _docker_running(docker):
        return _result("not_run", target_url,
                       "El daemon de Docker no responde. Abre Docker Desktop y "
                       "espera a que esté 'running'.")

    # ZAP corre dentro del contenedor: 'localhost' del host no es accesible desde
    # el contenedor. Se traduce a host.docker.internal para que ZAP alcance la API.
    container_target = target_url.replace(
        "127.0.0.1", "host.docker.internal").replace(
        "localhost", "host.docker.internal")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        report_name = "zap-report.json"

        # Montamos el tmp como /zap/wrk (directorio de trabajo de ZAP) para
        # recoger el reporte generado.
        mount = f"{tmp_path}:/zap/wrk/:rw"

        # Solo usamos api-scan si hay un OpenAPI y además es VÁLIDO. Si el spec
        # no es un OpenAPI real (p. ej. una colección de Postman), api-scan falla
        # con "info.title missing"; en ese caso usamos el baseline scan, que no
        # necesita spec. Esta validación evita el error que rompía el DAST.
        spec_text = None
        use_api_scan = False
        if openapi_path and (openapi_path.startswith(("http://", "https://"))
                             or Path(openapi_path).is_file()):
            spec_text = _load_spec_text(openapi_path, docker)
            use_api_scan = _looks_like_openapi(spec_text or "")

        if use_api_scan:
            # El OpenAPI casi siempre trae el host embebido (servers/paths) como
            # 'localhost'/'127.0.0.1', que DENTRO del contenedor apunta al propio
            # contenedor, no a la API del host -> "Connection refused". Para
            # evitarlo: (1) traemos el spec a un archivo local, (2) reescribimos
            # localhost/127.0.0.1 -> host.docker.internal en su contenido, y
            # (3) además pasamos -O con el target real para forzar el host.
            spec_name = "openapi-spec"
            spec_local = tmp_path / spec_name
            spec_local.write_text(_rewrite_host(spec_text), encoding="utf-8")

        baseline_cmd = [
            docker, "run", "--rm", "--user", "root",
            "--add-host", "host.docker.internal:host-gateway",
            "-v", mount, ZAP_IMAGE,
            "zap-baseline.py", "-t", container_target,
            "-J", report_name, "-I",
        ]
        api_scan_cmd = [
            docker, "run", "--rm", "--user", "root",
            "--add-host", "host.docker.internal:host-gateway",
            "-v", mount, ZAP_IMAGE,
            "zap-api-scan.py", "-t", "openapi-spec", "-f", "openapi",
            "-O", container_target,
            "-J", report_name, "-I",
        ]

        def _run(cmd):
            """Ejecuta ZAP y devuelve (report_path|None, proc|None, timeout?)."""
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True,
                                      encoding="utf-8", errors="replace",
                                      timeout=TIMEOUT, check=False,
                                      env=_docker_env(docker))
            except subprocess.TimeoutExpired:
                return None, None, True
            except OSError:
                return None, None, False
            # El reporte puede quedar con otro nombre/ruta dentro del volumen.
            rp = tmp_path / report_name
            if not rp.is_file():
                found = sorted(tmp_path.rglob("*.json"))
                rp = found[0] if found else None
            return rp, proc, False

        # 1) Intento principal: api-scan si hay spec válido; si no, baseline.
        report_path, proc, timed_out = _run(api_scan_cmd if use_api_scan
                                            else baseline_cmd)
        if timed_out:
            return _result("timeout", target_url,
                           f"ZAP superó el límite de {TIMEOUT} segundos.")

        # 2) Si el api-scan NO generó reporte (p. ej. el spec es válido para
        #    Schemathesis pero ZAP lo rechaza por ser más estricto), reintentamos
        #    con el baseline scan, que no necesita spec y siempre funciona contra
        #    la URL en vivo. Así el DAST SIEMPRE da resultados si la API responde.
        used_fallback = False
        if use_api_scan and (report_path is None or not report_path.is_file()):
            # Limpia cualquier .json parcial que haya quedado del api-scan.
            for leftover in tmp_path.rglob("*.json"):
                try:
                    leftover.unlink()
                except OSError:
                    pass
            report_path, proc, timed_out = _run(baseline_cmd)
            used_fallback = True
            if timed_out:
                return _result("timeout", target_url,
                               f"ZAP superó el límite de {TIMEOUT} segundos.")

        if report_path is None or not report_path.is_file():
            tail = (_tail(proc.stderr) or _tail(proc.stdout)
                    if proc else "") or "sin salida."
            code = proc.returncode if proc else "?"
            return _result(
                "error", target_url,
                f"ZAP terminó (código {code}) pero no generó el reporte JSON. "
                f"Detalle de ZAP: {tail}")

        parsed = _parse_report(report_path, target_url)
        if used_fallback:
            # Deja constancia de que se usó el baseline tras fallar el api-scan.
            try:
                data = json.loads(parsed)
                base = data.get("reason", "")
                data["reason"] = (
                    "El OpenAPI no fue aceptado por ZAP (api-scan); se usó el "
                    "baseline scan contra la URL. " + base).strip()
                parsed = json.dumps(data, ensure_ascii=False, indent=2)
            except (json.JSONDecodeError, TypeError):
                pass
        return parsed
