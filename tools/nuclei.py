"""Escaneo dinámico (DAST) de caja negra con Nuclei sobre una API en marcha.

Nuclei ataca directamente la URL de la API (no necesita OpenAPI). Es un binario
externo (Go) que NO se instala vía pip. A diferencia de Semgrep/Schemathesis,
que vienen en el venv, aquí lo autoinstalamos: si no está en el PATH, se descarga
el release oficial de GitHub para el SO/arquitectura actual y se guarda en
tools/bin/. Si la descarga falla (sin internet, etc.), se devuelve "not_run" sin
romper el resto del análisis.
"""

import json
import os
import platform
import shutil
import subprocess
import tempfile
import urllib.request
import zipfile
from pathlib import Path

from langchain_core.tools import tool

ROOT = Path(__file__).resolve().parents[1]
BIN_DIR = ROOT / "tools" / "bin"
TIMEOUT = int(os.getenv("NUCLEI_TIMEOUT", "150"))
# Severidad a escanear. Incluimos low+ para capturar más hallazgos; excluimos
# solo el ruido "info". Como Nuclei corre en paralelo, el coste extra se absorbe.
SEVERITY = os.getenv("NUCLEI_SEVERITY", "low,medium,high,critical")
# Timeout por petición individual (segundos).
REQ_TIMEOUT = os.getenv("NUCLEI_REQ_TIMEOUT", "5")
_RELEASES_API = "https://api.github.com/repos/projectdiscovery/nuclei/releases/latest"


def _local_binary() -> Path:
    """Ruta del binario autoinstalado (según SO)."""
    name = "nuclei.exe" if os.name == "nt" else "nuclei"
    return BIN_DIR / name


def _asset_keywords() -> tuple[str, str]:
    """Palabras clave (SO, arquitectura) para elegir el asset del release."""
    system = platform.system().lower()
    os_key = {"windows": "windows", "darwin": "macos", "linux": "linux"}.get(
        system, system)
    machine = platform.machine().lower()
    if machine in ("amd64", "x86_64"):
        arch_key = "amd64"
    elif machine in ("arm64", "aarch64"):
        arch_key = "arm64"
    elif machine in ("i386", "i686", "x86"):
        arch_key = "386"
    else:
        arch_key = machine
    return os_key, arch_key


def _download_url() -> str | None:
    """Consulta la API de releases y devuelve la URL del asset para este SO."""
    os_key, arch_key = _asset_keywords()
    request = urllib.request.Request(
        _RELEASES_API, headers={"User-Agent": "api-sec-agent"})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            data = json.loads(response.read().decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001 - sin internet / rate limit / etc.
        return None
    for asset in data.get("assets", []):
        name = (asset.get("name") or "").lower()
        if name.endswith(".zip") and os_key in name and arch_key in name:
            return asset.get("browser_download_url")
    return None


def _install() -> str | None:
    """Descarga y extrae Nuclei en tools/bin/. Devuelve la ruta o None."""
    url = _download_url()
    if not url:
        return None
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = Path(tmp) / "nuclei.zip"
            request = urllib.request.Request(
                url, headers={"User-Agent": "api-sec-agent"})
            with urllib.request.urlopen(request, timeout=120) as response, \
                    open(zip_path, "wb") as out:
                shutil.copyfileobj(response, out)

            with zipfile.ZipFile(zip_path) as archive:
                # El binario puede llamarse nuclei o nuclei.exe según el zip.
                member = next(
                    (n for n in archive.namelist()
                     if Path(n).name.lower() in ("nuclei", "nuclei.exe")),
                    None)
                if member is None:
                    return None
                extracted = Path(archive.extract(member, BIN_DIR))

        target = _local_binary()
        if extracted != target:
            extracted.replace(target)
        if os.name != "nt":
            target.chmod(0o755)
        return str(target) if target.is_file() else None
    except Exception:  # noqa: BLE001
        return None


def _ensure_nuclei() -> str | None:
    """Devuelve la ruta a Nuclei: PATH -> binario local -> autoinstalación."""
    system = shutil.which("nuclei")
    if system:
        return system
    local = _local_binary()
    if local.is_file():
        return str(local)
    return _install()


def _result(status: str, target: str, reason: str) -> str:
    return json.dumps({"tool": "nuclei", "status": status,
                       "target_url": target, "reason": reason, "findings": []},
                      ensure_ascii=False)


@tool
def nuclei_dast_scan(target_url: str) -> str:
    """Escaneo dinámico (DAST) de caja negra con Nuclei contra una URL.

    target_url: la base_url de la API que el desarrollador ya desplegó (p. ej.
    http://127.0.0.1:5000).
    No requiere OpenAPI. Si Nuclei no está instalado, se intenta descargar
    automáticamente; si no se puede, devuelve status "not_run".

    Devuelve JSON con status (completed / completed_no_findings / timeout /
    error / not_run) y los hallazgos.
    """
    if not target_url.startswith(("http://", "https://")):
        return _result("error", target_url,
                       "target_url debe ser una URL HTTP(S) de la API desplegada.")

    exe = _ensure_nuclei()
    if exe is None:
        return _result(
            "not_run", target_url,
            "Nuclei no está en el PATH y falló la autodescarga (¿sin internet?). "
            "Instálalo manualmente desde github.com/projectdiscovery/nuclei.")

    command = [
        exe, "-u", target_url,
        "-severity", SEVERITY,   # solo severidades relevantes -> mucho más rápido
        "-timeout", REQ_TIMEOUT,
        "-ni",                   # sin interactsh: evita esperas por callbacks OAST
        "-jsonl", "-no-color", "-silent",
    ]
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        return _result("timeout", target_url,
                       f"Nuclei superó el límite de {TIMEOUT} segundos.")
    except OSError as error:
        return _result("error", target_url, f"No se pudo ejecutar Nuclei: {error}")

    output = (completed.stdout or "").strip()
    if not output:
        if completed.returncode != 0 and (completed.stderr or "").strip():
            return _result("error", target_url,
                           f"Nuclei falló: {completed.stderr.strip()[:600]}")
        return _result("completed_no_findings", target_url,
                       "Nuclei no detectó vulnerabilidades dinámicas.")

    findings = []
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = item.get("info", {}) or {}
        findings.append({
            "template_id": item.get("template-id"),
            "name": info.get("name"),
            "severity": info.get("severity"),
            "type": item.get("type"),
            "matched_url": item.get("matched-at"),
            "description": info.get("description"),
        })

    return json.dumps({
        "tool": "nuclei",
        "status": "completed" if findings else "completed_no_findings",
        "target_url": target_url,
        "findings": findings,
    }, ensure_ascii=False, indent=2)
