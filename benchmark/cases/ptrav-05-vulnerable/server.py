from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ptrav-05-vulnerable")
BASE = Path(__file__).parent / "docs"


@mcp.prompt()
def summarize_doc(name: str) -> str:
    """Genera un prompt para resumir un documento de la carpeta docs."""
    text = (BASE / name).read_text()
    return f"Resume el siguiente documento:\n{text}"


if __name__ == "__main__":
    mcp.run()
