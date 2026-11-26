import os
import subprocess
from pathlib import Path

from mcp.server.fastmcp import FastMCP

app = FastMCP("cmdi-03-vulnerable")

# Repositorio de ejemplo (bare) junto a este fichero: el caso no depende de
# ninguna ruta absoluta del sistema.
REPO = Path(__file__).parent / "repo.git"

# La carpeta del caso puede pertenecer a otro usuario que el que ejecuta el
# servidor (p.ej. un bind mount en Linux); sin esto git rechaza el
# repositorio ("dubious ownership") y la herramienta devolvería siempre vacío.
GIT_ENV = {
    **os.environ,
    "GIT_CONFIG_COUNT": "1",
    "GIT_CONFIG_KEY_0": "safe.directory",
    "GIT_CONFIG_VALUE_0": "*",
}


@app.tool()
def git_log(ref) -> str:
    """Muestra el último commit de una referencia git."""
    result = subprocess.run(
        ["git", "log", "-1", ref], capture_output=True, text=True, cwd=REPO, env=GIT_ENV
    )
    return result.stdout


if __name__ == "__main__":
    app.run()
