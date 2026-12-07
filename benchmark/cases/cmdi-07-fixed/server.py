import subprocess

from mcp.server.fastmcp import FastMCP

server = FastMCP("cmdi-07-fixed")


@server.tool()
def git_checkout(repo_path: str, branch_name: str) -> str:
    """Cambia de rama en un repositorio git."""
    # `branch_name` nunca puede empezar por `-` (sería una opción de git) y debe
    # resolver a un commit; el mensaje de error no repite nada que venga del repositorio.
    if branch_name.startswith("-"):
        raise ValueError("rama no válida")
    check = subprocess.run(
        ["git", "-C", repo_path, "rev-parse", "--verify", "--quiet", f"{branch_name}^{{commit}}"],
        capture_output=True, text=True, timeout=10, check=False,
    )
    if check.returncode != 0:
        raise ValueError("rama no válida")
    result = subprocess.run(
        ["git", "-C", repo_path, "checkout", branch_name, "--"], capture_output=True, text=True, timeout=10, check=False,
    )
    if result.returncode != 0:
        raise ValueError("no se pudo cambiar de rama")
    return result.stdout or result.stderr


if __name__ == "__main__":
    server.run()
