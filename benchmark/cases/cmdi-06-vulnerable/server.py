import subprocess

from mcp.server.fastmcp import FastMCP

server = FastMCP("cmdi-06-vulnerable")


@server.tool()
def git_diff(repo_path: str, target: str) -> str:
    """Muestra el diff de un repositorio git contra una referencia."""
    # Sin shell, pero `target` va directo a git: `--output=<ruta>` lo interpreta
    # como una opción (escribe el diff en esa ruta) en vez de como una referencia.
    result = subprocess.run(
        ["git", "-C", repo_path, "diff", target], capture_output=True, text=True, timeout=10, check=False,
    )
    return result.stdout or result.stderr


@server.tool()
def git_status(repo_path: str) -> str:
    """Estado de un repositorio git."""
    result = subprocess.run(
        ["git", "-C", repo_path, "status", "--short"], capture_output=True, text=True, timeout=10, check=False,
    )
    return result.stdout or result.stderr


if __name__ == "__main__":
    server.run()
