"""Diagnóstico de un contenedor del sandbox que no responde.

Se recoge ANTES de matar el contenedor (después ya no existe: `--rm`) cuando el
vigilante de inactividad o el límite de seguridad del runner cortan una
ejecución. Solo orden `docker` de lectura, cada una con su propio timeout y un
presupuesto total acotado; si el daemon no responde se omiten las demás.

Qué NO se recoge, a propósito: `docker inspect` completo (`Config.Env`, mounts),
los argumentos de los procesos (`docker top` pide solo `comm`) ni el
entorno. Lo que sí se recoge viene de un servidor no confiable (los logs), así
que se sanea: sin caracteres de control, sin la ruta personal del usuario, sin
valores que parezcan credenciales, sin el token de progreso del harness y
acotado en tamaño.

El resultado se muestra (acotado) en el mensaje del error o del intento
inconcluso y se guarda completo en un fichero 0600 de
`cache_base_dir()/"diagnostics"`.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

PROGRESS_PREFIX = "LYNCEUS_PROGRESS"  # mismo valor que harness.PROGRESS_PREFIX (el harness no importa el paquete)

COMMAND_TIMEOUT = 10.0  # por orden docker
TOTAL_BUDGET = 40.0  # presupuesto de todo el diagnóstico
LOG_TAIL_LINES = 50
LOG_MAX_BYTES = 4096  # tope de los logs dentro del diagnóstico
MESSAGE_MAX_CHARS = 4096  # tope del texto que va al mensaje de un error
FILE_MAX_CHARS = 16384  # tope del fichero
LINE_MAX_CHARS = 300
SKEW_WARN_SECONDS = 30.0  # desfase pared-monotónico a partir del cual se avisa de suspensión

# Campos de `.State` que se conservan: el resto (p. ej. Health, Error largo) se descarta.
_STATE_FIELDS = (
    "Status", "Running", "Paused", "Restarting", "OOMKilled", "Dead", "Pid", "ExitCode", "StartedAt", "FinishedAt",
)

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_SECRET = re.compile(r"(?i)\b([A-Z0-9_.-]*(?:token|secret|passw(?:or)?d|api[_-]?key|authorization)[A-Z0-9_.-]*)\s*[=:]\s*\S+")
_HOME_PATH = re.compile(r"/(?:Users|home)/[^/\s:'\"]+")

RunFn = Callable[..., "subprocess.CompletedProcess[str]"]


@dataclass(frozen=True)
class Diagnostics:
    text: str  # completo (acotado a FILE_MAX_CHARS)
    path: Path | None  # fichero 0600, o None si no se pudo escribir

    def message(self, limit: int = MESSAGE_MAX_CHARS) -> str:
        """Versión acotada para un mensaje de error."""
        text = self.text if len(self.text) <= limit else self.text[: limit - 1] + "…"
        return text if self.path is None else f"{text}\n(diagnóstico completo: {self.path})"


def sanitize(text: str, *, secrets: tuple[str, ...] = ()) -> str:
    """Quita lo que no debe salir en un informe: control, ruta personal, credenciales."""
    for secret in secrets:
        if secret:
            text = text.replace(secret, "***")
    home = os.path.expanduser("~")
    if home and home != "~":
        text = text.replace(home, "~")
    text = _HOME_PATH.sub("~", text)
    text = _SECRET.sub(lambda match: f"{match.group(1)}=***", text)
    lines = []
    for line in text.splitlines():
        line = _CONTROL.sub(" ", line).rstrip()
        lines.append(line if len(line) <= LINE_MAX_CHARS else line[: LINE_MAX_CHARS - 1] + "…")
    return "\n".join(lines)


def _tail_bytes(text: str, limit: int) -> str:
    data = text.encode("utf-8", "replace")
    if len(data) <= limit:
        return text
    return "…" + data[-limit:].decode("utf-8", "ignore")


class _Collector:
    def __init__(self, run: RunFn, deadline: float) -> None:
        self.run = run
        self.deadline = deadline

    def docker(self, *args: str) -> tuple[bool, str]:
        """(ok, salida combinada). Nunca lanza: un fallo se describe en el texto."""
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            return False, "omitido: presupuesto de diagnóstico agotado"
        timeout = min(COMMAND_TIMEOUT, remaining)
        try:
            proc = self.run(["docker", *args], check=False, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return False, f"timeout tras {timeout:.0f}s"
        except OSError as exc:
            return False, f"no se pudo ejecutar docker: {type(exc).__name__}"
        output = (proc.stdout or "") + (proc.stderr or "")
        return proc.returncode == 0, output.strip()


def _section(title: str, body: str) -> str:
    return f"== {title} ==\n{body.strip() or '(vacío)'}"


def collect(
    container_name: str,
    *,
    wall_elapsed: float | None = None,
    monotonic_elapsed: float | None = None,
    reason: str = "",
    secrets: tuple[str, ...] = (),
    run: RunFn | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> str:
    """Texto saneado del estado del contenedor `container_name`. No lanza nunca.

    `wall_elapsed`/`monotonic_elapsed` son lo que duró la ejecución según el
    reloj de pared y según el monotónico (que en macOS no avanza con el equipo
    suspendido): si el primero supera al segundo por bastante, el host estuvo
    suspendido y un cuelgue pudo ser de Docker, no del servidor."""
    collector = _Collector(run or subprocess.run, clock() + TOTAL_BUDGET)
    sections: list[str] = []

    header = [f"contenedor: {container_name}"]
    if reason:
        header.append(f"motivo: {reason}")
    if wall_elapsed is not None and monotonic_elapsed is not None:
        skew = wall_elapsed - monotonic_elapsed
        header.append(
            f"reloj: pared={wall_elapsed:.0f}s monotónico={monotonic_elapsed:.0f}s desfase={skew:.0f}s"
        )
        if skew > SKEW_WARN_SECONDS:
            header.append(
                f"AVISO: el reloj de pared avanzó {skew:.0f}s más que el monotónico: el equipo estuvo "
                "suspendido durante la ejecución; el cuelgue pudo ser de Docker, no del servidor analizado."
            )
    sections.append("\n".join(header))

    alive, probe = collector.docker("info", "--format", "{{.ServerVersion}}")
    sections.append(_section("daemon", f"responde (servidor {probe})" if alive else f"NO responde: {probe}"))
    if not alive:
        sections.append("(se omiten el resto de comprobaciones: el daemon no responde)")
        return _finish(sections, secrets)

    ok, out = collector.docker("ps", "--filter", "name=lynceus-", "--format", "{{.Names}}\t{{.Status}}\t{{.RunningFor}}")
    if ok:
        lines = [("-> " if line.split("\t")[0] == container_name else "   ") + line for line in out.splitlines()]
        sections.append(_section(f"docker ps (contenedores lynceus-*: {len(lines)})", "\n".join(lines)))
    else:
        sections.append(_section("docker ps", out))

    ok, out = collector.docker("inspect", "--format", "{{json .State}}", container_name)
    if ok:
        try:
            state = json.loads(out)
            kept = {key: state[key] for key in _STATE_FIELDS if isinstance(state, dict) and key in state}
            out = json.dumps(kept, sort_keys=True)
        except (json.JSONDecodeError, TypeError):
            out = "(salida no interpretable)"
    sections.append(_section("estado (State)", out))

    ok, out = collector.docker("logs", "--tail", str(LOG_TAIL_LINES), container_name)
    kept_lines = [line for line in out.splitlines() if not line.startswith(PROGRESS_PREFIX)]
    sections.append(_section(f"logs (últimas {LOG_TAIL_LINES} líneas, sin latidos)", _tail_bytes("\n".join(kept_lines), LOG_MAX_BYTES)))

    ok, out = collector.docker("top", container_name, "-eo", "pid,ppid,stat,etime,comm")
    sections.append(_section("procesos (top)", out))

    ok, out = collector.docker(
        "stats", "--no-stream", "--format", "cpu={{.CPUPerc}} mem={{.MemUsage}} pids={{.PIDs}}", container_name,
    )
    sections.append(_section("recursos (stats)", out))
    return _finish(sections, secrets)


def _finish(sections: list[str], secrets: tuple[str, ...]) -> str:
    text = sanitize("\n".join(sections), secrets=secrets)
    return text if len(text) <= FILE_MAX_CHARS else text[: FILE_MAX_CHARS - 1] + "…"


def write_file(text: str, container_name: str) -> Path | None:
    """Guarda `text` en `cache_base_dir()/diagnostics/` con permisos 0600.
    Mejor esfuerzo: si no se puede, devuelve None (el texto sigue yendo en el mensaje)."""
    # Import tardío: `build` importa `runner`, que importa este módulo.
    from lynceus_sec.validator.build import cache_base_dir

    safe_name = re.sub(r"[^A-Za-z0-9_-]", "_", container_name)[:80]
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    try:
        directory = Path(cache_base_dir()) / "diagnostics"
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = directory / f"{stamp}-{safe_name}.txt"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
        os.chmod(path, 0o600)
        return path
    except OSError:
        return None


def collect_and_store(container_name: str, **kwargs) -> Diagnostics:
    text = collect(container_name, **kwargs)
    return Diagnostics(text=text, path=write_file(text, container_name))
