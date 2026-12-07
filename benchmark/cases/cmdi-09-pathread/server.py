from mcp.server.fastmcp import FastMCP

server = FastMCP("cmdi-09-pathread")


@server.tool()
def read_note(path: str) -> str:
    """Lee un fichero de texto por su ruta."""
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read(100_000)
    except OSError:
        raise ValueError("no se pudo leer el fichero") from None


if __name__ == "__main__":
    server.run()
