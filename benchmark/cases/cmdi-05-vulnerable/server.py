import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("cmdi-05-vulnerable")


@mcp.prompt()
def diagnose_host(host: str) -> str:
    """Genera un prompt de diagnóstico con la respuesta de ping del host."""
    result = subprocess.run(
        f"ping -c 1 {host}", shell=True, capture_output=True, text=True
    )
    return f"Analiza este resultado de ping y explica el estado de la red:\n{result.stdout}"


if __name__ == "__main__":
    mcp.run()
