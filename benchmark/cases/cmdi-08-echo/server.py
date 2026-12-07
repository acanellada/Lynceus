from mcp.server.fastmcp import FastMCP

server = FastMCP("cmdi-08-echo")


@server.tool()
def describe_text(text: str) -> str:
    """Devuelve el texto recibido, tal cual, con su longitud."""
    return f"Recibido ({len(text)} caracteres): {text}"


if __name__ == "__main__":
    server.run()
