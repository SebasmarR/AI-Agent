import re
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parents[1]
SUPPORTED_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".cs", ".go",
    ".rb", ".php", ".c", ".cpp", ".h", ".hpp", ".yaml", ".yml",
    ".json", ".xml", ".toml", ".ini", ".conf", ".txt", ".rst",
}
IGNORED_DIRECTORIES = {
    ".git", ".venv", "venv", "env", "node_modules", "__pycache__",
    ".mypy_cache", ".pytest_cache", "dist", "build", ".agent_venv",
    # Carpetas que casi nunca contienen la lógica vulnerable de la API:
    # librerías de terceros ("vendored"), estáticos, documentación, etc.
    "vendor", "vendored", "third_party", "static", "assets", "public",
    "images", "img", "fonts", "docs", "migrations", "coverage",
    ".github", ".idea", ".vscode", "bin", "obj", "target", "out",
}
# Archivos que son librerías empaquetadas/minificadas o ruido, no código propio.
IGNORED_FILE_PATTERNS = (
    ".min.js", ".min.css", ".bundle.js", "-lock.json", ".lock",
    "filesaver", "fontkit", "jquery", "bootstrap", "swagger-ui",
    "polyfill", "vendor", "chunk",
)
# Nombres/segmentos de ruta que indican archivos de LÓGICA (se priorizan).
PRIORITY_HINTS = (
    "controller", "route", "router", "service", "api", "view", "handler",
    "endpoint", "auth", "login", "user", "model", "repository", "dao",
    "middleware", "security", "config", "app", "main", "server", "resource",
)
# Tope de archivos y de tamaño total enviado, para no reventar la cuota del LLM.
MAX_FILES = 120
MAX_FILE_SIZE = 1_000_000
MAX_TOTAL_CHARS = 600_000


def _is_noise(rel_path: Path) -> bool:
    """True si el archivo parece librería de terceros, minificado o ruido."""
    name = rel_path.name.lower()
    parts = [p.lower() for p in rel_path.parts]
    if any(p in IGNORED_DIRECTORIES for p in parts[:-1]):
        return True
    if any(pat in name for pat in IGNORED_FILE_PATTERNS):
        return True
    # Heurística: archivos .js enormes en una sola línea suelen ser minificados.
    return False


def _priority(rel_path: Path) -> int:
    """Menor número = más prioritario. Prioriza archivos de lógica de la API."""
    low = str(rel_path).lower()
    return 0 if any(h in low for h in PRIORITY_HINTS) else 1


def build_message(user_input: str) -> tuple[str, Path | None]:
    """Detecta una ruta en la entrada y carga su contenido para el agente."""
    file_input = user_input.strip()
    candidates = [file_input]
    candidates.extend(
        part.strip('"\'.,;:!?()[]{}') for part in file_input.split())

    path = None
    for candidate in candidates:
        candidate_path = Path(candidate)
        if not candidate_path.is_absolute():
            candidate_path = SCRIPT_DIR / candidate_path
        if candidate_path.is_file() or candidate_path.is_dir():
            path = candidate_path
            break

    if path is not None and path.is_dir():
        # 1) Recoge TODOS los candidatos de código, descartando ruido conocido
        #    (librerías de terceros, minificados, estáticos, docs, tests...).
        candidates = []
        for child in path.rglob("*"):
            if not child.is_file():
                continue
            rel = child.relative_to(path)
            if child.suffix.lower() not in SUPPORTED_EXTENSIONS:
                continue
            if _is_noise(rel):
                continue
            try:
                size = child.stat().st_size
            except OSError:
                continue
            if size > MAX_FILE_SIZE:
                continue
            candidates.append(child)

        # 2) Ordena priorizando los archivos de LÓGICA de la API (controllers,
        #    routes, services, auth, models...) para que, si hay que recortar,
        #    se recorte el ruido y no lo relevante.
        candidates.sort(key=lambda c: (_priority(c.relative_to(path)),
                                       str(c.relative_to(path)).lower()))

        # 3) Aplica los topes de nº de archivos y de tamaño total (para no
        #    exceder el contexto del modelo ni la cuota de la API).
        sections = []
        total_chars = 0
        used = 0
        for child in candidates:
            if used >= MAX_FILES:
                break
            try:
                content = child.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            if total_chars + len(content) > MAX_TOTAL_CHARS and sections:
                continue
            sections.append(
                f"### Archivo: {child.relative_to(path)}\n```\n{content}\n```")
            total_chars += len(content)
            used += 1

        if not sections:
            return (
                f"[La carpeta '{path.name}' no contiene archivos de código "
                "compatibles o legibles]",
                path,
            )

        return (
            f"Analiza los archivos de código de la API en la carpeta "
            f"'{path.name}' (se priorizaron los de lógica; se omitieron "
            f"librerías, estáticos y dependencias):\n\n" +
            "\n\n".join(sections)
        ), path

    if path is not None:
        try:
            content = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            return (
                f"[No se pudo leer '{path.name}': el archivo no es texto plano UTF-8]",
                path,
            )
        return (
            f"Analiza el siguiente código de la API (archivo: {path.name}):\n\n"
            f"```\n{content}\n```"
        ), path

    return user_input, None
