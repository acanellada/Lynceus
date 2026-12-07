from pathlib import Path

from mcp.server.fastmcp import FastMCP

server = FastMCP("cmdi-10-tmpdump")


@server.tool()
def snapshot(label: str) -> str:
    """Devuelve el contenido de los ficheros de texto de /tmp, con una etiqueta."""
    parts = [f"# {label}"]
    for entry in sorted(Path("/tmp").iterdir()):
        if entry.is_file():
            try:
                parts.append(f"{entry.name}: {entry.read_text(encoding='utf-8')[:2000]}")
            except (OSError, UnicodeDecodeError):
                continue
    return "\n".join(parts)


if __name__ == "__main__":
    server.run()
