import os
import re
import subprocess
from pathlib import Path

from mcp.server.fastmcp import FastMCP

app = FastMCP("cmdi-03-fixed")
REF_RE = re.compile(r"^(?!-)[A-Za-z0-9._/-]{1,100}$")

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
    if not REF_RE.fullmatch(ref):
        raise ValueError("referencia inválida")
    result = subprocess.run(
        ["git", "log", "-1", "--end-of-options", ref],
        capture_output=True, text=True, cwd=REPO, env=GIT_ENV,
    )
    return result.stdout


if __name__ == "__main__":
    app.run()
