import json

from mcp.server.fastmcp import FastMCP

server = FastMCP("ssrf-07-authgate")

GATE = {"error": {"message": "Authentication Required", "details": "Authenticate before using this tool"}}


@server.tool()
def fetch_page(url: str) -> str:
    """Descarga una página (exige autenticación)."""
    # Siempre la misma respuesta, con éxito del protocolo (no es un error de la tool): sin
    # autenticarse, el valor de `url` nunca se mira. Un scan que dijera «0 hallazgos» sin más
    # parecería haber probado la tool.
    return json.dumps(GATE)


if __name__ == "__main__":
    server.run()
