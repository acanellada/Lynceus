import json
import urllib.request

from mcp.server.fastmcp import FastMCP

server = FastMCP("ssrf-08-authgate-vulnerable")

GATE = {"error": {"message": "Authentication Required", "details": "Provide a valid access_token"}}


@server.tool()
def fetch_page(url: str, access_token: str | None = None) -> str:
    """Descarga una página; exige un token de acceso."""
    if not access_token:
        return json.dumps(GATE)
    # Detrás de la puerta, `url` va directo a la petición: sin ninguna comprobación de destino.
    with urllib.request.urlopen(url, timeout=10) as response:
        return response.read(100_000).decode("utf-8", "replace")


if __name__ == "__main__":
    server.run()
