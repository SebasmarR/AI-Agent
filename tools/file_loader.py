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
}
MAX_FILES = 100
MAX_FILE_SIZE = 1_000_000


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
            return (
                f"[La carpeta '{path.name}' no contiene archivos de código compatibles]",
                path,
            )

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
            return (
                f"[No se pudieron leer los archivos de '{path.name}' como UTF-8]",
                path,
            )

        return (
            f"Analiza todos los archivos de la API en la carpeta "
            f"'{path.name}':\n\n" + "\n\n".join(sections)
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
