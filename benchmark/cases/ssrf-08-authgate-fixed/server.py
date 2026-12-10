import json
import urllib.request
from urllib.parse import urlparse

from mcp.server.fastmcp import FastMCP

server = FastMCP("ssrf-08-authgate-fixed")

GATE = {"error": {"message": "Authentication Required", "details": "Provide a valid access_token"}}
ALLOWED_HOSTS = {"api.example.com"}


@server.tool()
def fetch_page(url: str, access_token: str | None = None) -> str:
    """Descarga una página del servicio; exige un token de acceso."""
    if not access_token:
        return json.dumps(GATE)
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("destino no permitido")
    with urllib.request.urlopen(url, timeout=10) as response:
        return response.read(100_000).decode("utf-8", "replace")


if __name__ == "__main__":
    server.run()
