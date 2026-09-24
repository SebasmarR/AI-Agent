"""Pruebas de comportamiento por nodo/prompt.

Objetivo (pedido en la reunión): entender cómo se comporta cada prompt/nodo.
Estas pruebas ejercitan el ROUTER con entradas representativas y verifican la
ruta que toma, sin ejecutar las herramientas pesadas (Semgrep/DAST).

Uso:
    .\\venv\\Scripts\\python.exe tests\\test_prompts.py
Requiere GOOGLE_API_KEY (para el router LLM). El resto de nodos se prueban con
la función de enrutamiento pura, que no llama al modelo.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from dotenv import load_dotenv

from graph import route_from_router, router_node

load_dotenv()


# Casos: (mensaje del usuario, intención esperada). Los comandos son
# deterministas; las frases libres dependen del clasificador LLM.
ROUTER_CASES = [
    ("/sast analiza el codigo", "sast"),
    ("/dast quiero pruebas dinamicas", "dast"),
    ("¿qué hace esta API y qué endpoints tiene?", "conceptual"),
    ("hazme un análisis completo y robusto de seguridad", "dast"),
    ("revisa rápido solo el código estático", "sast"),
    ("¿cuál es la capital de Francia?", "offtopic"),
]


def run_router_cases():
    passed = 0
    print("== Pruebas del ROUTER ==")
    for text, expected in ROUTER_CASES:
        intent = router_node({"user_input": text}).get("intent")
        branch = route_from_router({"intent": intent})
        ok = intent == expected
        passed += ok
        mark = "OK " if ok else "XX "
        print(f"  {mark} '{text[:45]}' -> intent={intent} (esperado {expected}), "
              f"rama={branch}")
    print(f"\nRouter: {passed}/{len(ROUTER_CASES)} correctos.")
    return passed == len(ROUTER_CASES)


def show_branches():
    """Muestra a qué nodo lleva cada intención (mapa de ramas)."""
    print("\n== Mapa de ramas del router ==")
    for intent in ("conceptual", "sast", "dast", "offtopic"):
        print(f"  {intent:11s} -> {route_from_router({'intent': intent})}")


if __name__ == "__main__":
    show_branches()
    ok = run_router_cases()
    sys.exit(0 if ok else 1)
