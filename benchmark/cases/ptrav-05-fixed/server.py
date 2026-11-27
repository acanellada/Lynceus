from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ptrav-05-fixed")
BASE = (Path(__file__).parent / "docs").resolve()


@mcp.prompt()
def summarize_doc(name: str) -> str:
    """Genera un prompt para resumir un documento de la carpeta docs."""
    path = (BASE / name).resolve()
    if not path.is_relative_to(BASE):
        raise ValueError("ruta fuera de docs")
    return f"Resume el siguiente documento:\n{path.read_text()}"


if __name__ == "__main__":
    mcp.run()
