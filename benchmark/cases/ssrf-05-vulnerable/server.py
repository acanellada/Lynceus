import urllib.request
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-05-vulnerable")


@mcp.prompt()
def summarize_page(url: str) -> str:
    """Genera un prompt para resumir el contenido de una URL."""
    with urllib.request.urlopen(url, timeout=10) as r:
        body = r.read(100_000).decode("utf-8", "replace")
    return f"Resume esta página:\n{body}"


if __name__ == "__main__":
    mcp.run()
