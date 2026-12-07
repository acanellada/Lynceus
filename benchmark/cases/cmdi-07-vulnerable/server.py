import subprocess

from mcp.server.fastmcp import FastMCP

server = FastMCP("cmdi-07-vulnerable")


@server.tool()
def git_checkout(repo_path: str, branch_name: str) -> str:
    """Cambia de rama en un repositorio git."""
    # Sin shell, pero `branch_name` va directo a git: `--pathspec-from-file=<ruta>`
    # lo interpreta como una opción (lee ese fichero) y git repite sus líneas en el
    # error, que la tool devuelve tal cual.
    result = subprocess.run(
        ["git", "-C", repo_path, "checkout", branch_name], capture_output=True, text=True, timeout=10, check=False,
    )
    if result.returncode != 0:
        raise ValueError(result.stderr.strip() or "error de git")
    return result.stdout or result.stderr


if __name__ == "__main__":
    server.run()
