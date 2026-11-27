import re
import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("cmdi-05-fixed")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")


@mcp.prompt()
def diagnose_host(host: str) -> str:
    """Genera un prompt de diagnóstico con la respuesta de ping del host."""
    if not HOST_RE.fullmatch(host):
        raise ValueError("host inválido")
    result = subprocess.run(
        ["ping", "-c", "1", host], capture_output=True, text=True
    )
    return f"Analiza este resultado de ping y explica el estado de la red:\n{result.stdout}"


if __name__ == "__main__":
    mcp.run()
