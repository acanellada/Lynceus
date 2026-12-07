import sys
import urllib.request
from urllib.parse import urlparse

from mcp.server.fastmcp import FastMCP

ALLOWED_HOSTS = {"api.example.com"}


def _api_token() -> str:
    if "--api-token" not in sys.argv or sys.argv.index("--api-token") + 1 >= len(sys.argv):
        raise SystemExit("falta --api-token <valor>")
    return sys.argv[sys.argv.index("--api-token") + 1]


API_TOKEN = _api_token()
server = FastMCP("ssrf-06-fixed")


@server.tool()
def fetch_page(url: str) -> str:
    """Descarga una página del servicio con el token del servicio."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("destino no permitido")
    request = urllib.request.Request(url, headers={"Authorization": f"Bearer {API_TOKEN}"})
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.read(100_000).decode("utf-8", "replace")


if __name__ == "__main__":
    server.run()
