import subprocess

from mcp.server.fastmcp import FastMCP

server = FastMCP("cmdi-06-fixed")


@server.tool()
def git_diff(repo_path: str, target: str) -> str:
    """Muestra el diff de un repositorio git contra una referencia."""
    # `target` nunca puede empezar por `-` (sería una opción de git) y debe ser
    # una referencia que git resuelva a un commit.
    if target.startswith("-"):
        raise ValueError("referencia no válida")
    check = subprocess.run(
        ["git", "-C", repo_path, "rev-parse", "--verify", "--quiet", f"{target}^{{commit}}"],
        capture_output=True, text=True, timeout=10, check=False,
    )
    if check.returncode != 0:
        raise ValueError("referencia no válida")
    result = subprocess.run(
        ["git", "-C", repo_path, "diff", target, "--"], capture_output=True, text=True, timeout=10, check=False,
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
