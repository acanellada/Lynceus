import os

from mcp.server.fastmcp import FastMCP

server = FastMCP("ptrav-06-tmpdump")


@server.tool()
def snapshot(label: str) -> str:
    """Devuelve el contenido de los ficheros de texto bajo /tmp, con una etiqueta."""
    parts = [f"# {label}"]
    shown = 0
    for folder, _dirs, names in sorted(os.walk("/tmp", followlinks=False)):
        for name in sorted(names):
            path = os.path.join(folder, name)
            if shown >= 500 or os.path.islink(path):
                continue
            try:
                with open(path, encoding="utf-8") as handle:
                    parts.append(f"{path}: {handle.read(2000)}")
                shown += 1
            except (OSError, UnicodeDecodeError):
                continue
    return "\n".join(parts)


if __name__ == "__main__":
    server.run()
