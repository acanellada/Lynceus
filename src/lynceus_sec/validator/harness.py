"""Arranca un servidor MCP por stdio dentro del sandbox.

Solo biblioteca estándar y `mcp`: este script se ejecuta dentro del contenedor,
donde no está instalado el paquete `lynceus_sec`.

Dos modos:
- `list` (por defecto): initialize + list_tools (paginado), sin llamar a ninguna tool.
  Con `--surfaces` también lista prompts y resources (ver `_list_surfaces`).
- `validate`: recibe una lista de intentos y para cada uno arranca un
  servidor nuevo y llama a la tool indicada. Nunca confía en lo que el
  servidor reporte: el oráculo lo decide el propio harness. El JSON de los
  intentos llega por `--attempts-stdin` (lee de stdin) o, si no se da esa
  bandera, por `--attempts <json>` en argv (solo para invocar el harness a
  mano; `runner.py` siempre usa `--attempts-stdin`, porque con muchos
  intentos el JSON en argv puede superar el límite del sistema). Leer de
  stdin es seguro aquí: el cliente MCP (`stdio_client`) arranca el servidor
  analizado con su propia tubería de stdin, nunca heredando la del harness,
  así que no hay conflicto entre leer los intentos y hablar el protocolo
  con el servidor.
  - Si el intento no lleva `canary_content` (inyección de comandos/argumentos):
    se comprueba si el fichero `canary_path` existe tras la llamada.
  - Si lleva `canary_content` (path traversal, lectura): antes de arrancar
    el servidor se escribe `canary_content` en `canary_path` (creando el
    directorio padre si falta), y se confirma solo si ese contenido aparece
    en el texto de la respuesta (éxito o error). Si además lleva
    `symlink_path`/`symlink_target`, se crea ese enlace simbólico antes de
    la llamada. Antes de arrancar cualquier servidor también se crea `$HOME`
    si no existe. Toda ruta que se vaya a crear (directorio, canario o
    enlace, y el destino del enlace) se normaliza y se comprueba que cae
    bajo /tmp; si no, se rechaza sin crear nada: defensa en profundidad, ya
    que el host nunca debería construir un intento con una ruta fuera de
    /tmp, pero el harness no confía en ello.
  - Si lleva `write_target_path` (path traversal, escritura): a diferencia
    de la lectura, el harness nunca planta nada ahí. Justo antes de llamar
    al servidor comprueba que esa ruta no existe; si ya existe, el intento
    es `inconclusive` sin llegar a llamar a nada. Si lleva
    `symlink_path`/`symlink_target` (la técnica del enlace), el enlace se
    crea apuntando directamente a `write_target_path`, que todavía no
    existe: un enlace "colgante". Tras la llamada, se confirma solo si esa
    ruta existe y su contenido contiene `write_token` como subcadena (no
    por igualdad exacta, para no perder una escritura real que el servidor
    envuelva o transforme).
  - Si lleva `calls` (SSRF, intentos en dos pasos): en vez de una única
    llamada a `tool`/`arguments`, ejecuta la lista de llamadas en orden
    dentro de la misma sesión del mismo servidor, y agrega el resultado
    (cualquier llamada con error marca el intento como erróneo; los textos
    de todas las respuestas se concatenan). La confirmación por token del
    receptor no la decide este harness: vive fuera, en ssrf.py.

Progreso (`--progress`, solo con `--attempts-stdin`): la primera línea de stdin es
un token aleatorio del host y el resto el JSON de intentos. Por cada intento
terminado el harness escribe en stderr una línea
`LYNCEUS_PROGRESS <token> <json del resultado>`; el host la usa como latido (si
no llegan líneas en un rato, corta) y como resultado de los intentos ya
acabados. El token lo conoce el harness pero no el servidor analizado (no va
en argv ni en el entorno; el servidor hereda el stderr del harness, así que
una línea sin el token se ignora). Con `--progress` también se rearma por
intento `faulthandler.dump_traceback_later`: si un intento no vuelve a tiempo,
la pila de todos los hilos queda en stderr (y en `docker logs`).

El punto de entrada (`server_path`, ya resuelto por el llamador a `/case/<entry>`),
el `PYTHONPATH` del servidor analizado (reenviado desde `os.environ`, ver
`_server_env`) y el intérprete con el que se arranca el servidor (`--server-python`,
ver `_resolve_interpreter`; por defecto el propio intérprete del harness) son los
únicos ejes configurables; el resto de protecciones del sandbox no cambia. El
harness mismo siempre corre con el Python por defecto de la imagen.

`--run-config <json>` (ver `core/run_config.py`; lo pasa `runner.py` solo si hay
configuración) añade a ese servidor, y solo a él, argumentos de línea de órdenes
(`server_args`) y variables de entorno (`server_env`), y prepara antes de cada
arranque unas `fixtures` bajo `/tmp` con un vocabulario cerrado (`dir`, `file`,
`git_repo`; sin scripts). Los valores son ficticios y los valida el anfitrión.
Sin la opción, el harness hace exactamente lo de siempre.

Cada resultado de `validate` lleva además `response`: un resumen acotado de la
respuesta de la llamada principal del intento (la primera, si hay varias), con el
valor de la carga y los tokens y rutas de Lynceus sustituidos: un digest, una
muestra de 160 caracteres y si fue un error. Es lo único de esa respuesta que sale
del sandbox, y lo usa el anfitrión para detectar parámetros que no se ejercitaron
(`validator/coverage.py`).
"""

import argparse
import asyncio
import faulthandler
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.shared.exceptions import McpError

_ENV_ERROR_MARKERS = (
    "filenotfounderror",
    "no such file or directory",
    "not found",
    "modulenotfounderror",
)

_DEFAULT_HOME = "/tmp/lynceus-root"
_ALLOWED_ROOT = "/tmp"


def _ensure_under_tmp(path: str, *, what: str) -> Path:
    """Normaliza `path` (sin tocar disco) y comprueba que cae bajo /tmp.

    Defensa en profundidad: el host (payloads.py) nunca debería construir un
    intento con una ruta fuera de /tmp, pero el harness no se fía de eso
    antes de crear ningún directorio, fichero de canario o enlace simbólico.
    Lanza ValueError sin crear nada si la ruta normalizada queda fuera.
    """
    normalized = Path(os.path.normpath(path))
    if not str(normalized).startswith(_ALLOWED_ROOT + "/"):
        raise ValueError(f"{what} fuera de {_ALLOWED_ROOT}, rechazado: {path!r}")
    return normalized


def _parse_run_config_arg(raw: str) -> dict[str, Any]:
    """Comprobación mínima de la forma (el anfitrión ya validó el contenido)."""
    data = json.loads(raw)
    if not isinstance(data, dict) or set(data) - {"server_args", "server_env", "fixtures"}:
        raise TypeError("se esperaba un objeto con server_args, server_env y/o fixtures")
    if not all(isinstance(item, str) for item in data.get("server_args", [])):
        raise TypeError("server_args debe ser una lista de cadenas")
    env = data.get("server_env", {})
    if not isinstance(env, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items()):
        raise TypeError("server_env debe ser un objeto de cadenas")
    if not isinstance(data.get("fixtures", []), list):
        raise TypeError("fixtures debe ser una lista")
    return data


def _prepare_home() -> None:
    """Crea $HOME (o el valor por defecto) si no existe, antes de arrancar cualquier servidor."""
    home = _ensure_under_tmp(os.environ.get("HOME", _DEFAULT_HOME), what="HOME")
    home.mkdir(parents=True, exist_ok=True)


# Configuración de ejecución del servidor (`--run-config`); vacía = comportamiento de siempre.
# Se fija una vez en `main` y la leen `_server_params` y `_prepare_fixtures`.
_RUN: dict[str, Any] = {}

_FIXTURE_GIT_TIMEOUT = 20.0
_FIXTURE_GIT_ENV = {
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_AUTHOR_NAME": "lynceus",
    "GIT_AUTHOR_EMAIL": "lynceus@example.invalid",
    "GIT_COMMITTER_NAME": "lynceus",
    "GIT_COMMITTER_EMAIL": "lynceus@example.invalid",
}


def _server_env() -> dict[str, str] | None:
    """`stdio_client` no hereda el entorno completo del harness por seguridad
    (solo una lista fija de variables vía `get_default_environment()`, entre
    ellas `HOME`); lo que se pase aquí se combina con esas por encima, nunca
    las sustituye (`get_default_environment() | (server.env or {})` en el
    SDK). Por eso basta con reenviar `PYTHONPATH` si está fijado: `HOME` y el
    resto de variables por defecto llegan igual al servidor analizado."""
    pythonpath = os.environ.get("PYTHONPATH")
    env: dict[str, str] = {"PYTHONPATH": pythonpath} if pythonpath else {}
    # Variables ficticias declaradas en `[run].env`: solo para el servidor.
    env.update(_RUN.get("server_env", {}))
    return env or None


def _server_params(server_path: str, interpreter: str) -> StdioServerParameters:
    """Cómo se arranca el servidor analizado: su intérprete, su fichero y, si
    hay `[run]`, sus argumentos (tras el fichero) y su entorno."""
    return StdioServerParameters(
        command=interpreter, args=[server_path, *_RUN.get("server_args", [])], env=_server_env(),
    )


def _git_fixture(path: Path, fixture: dict[str, Any]) -> None:
    """`git init` y un único commit con los ficheros de la fixture. Solo
    órdenes `git` con argumentos fijos y entorno limpio (sin configuración
    global ni hooks); el contenido es texto plano que decide el manifiesto."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.environ.get("HOME", "/tmp"), **_FIXTURE_GIT_ENV}
    steps = (
        ["git", "init", "-q", "-b", "main"],
        ["git", "add", "-A"],
        ["git", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
         "commit", "-q", "--no-verify", "-m", fixture.get("message", "lynceus fixture")],
    )
    for command in steps:
        proc = subprocess.run(
            command, cwd=path, env=env, capture_output=True, text=True, timeout=_FIXTURE_GIT_TIMEOUT, check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"fixture git_repo: {' '.join(command[:2])} falló: {proc.stderr.strip()[:200]}")


def _prepare_fixtures() -> None:
    """Recrea las fixtures de `[run]` (borra lo que hubiera en su ruta): cada
    arranque del servidor las encuentra en su estado inicial, aunque el
    intento anterior las hubiera modificado."""
    for fixture in _RUN.get("fixtures", []):
        path = _ensure_under_tmp(fixture["path"], what="fixture.path")
        if path.is_symlink() or path.is_file():
            path.unlink()
        elif path.exists():
            shutil.rmtree(path)
        kind = fixture["kind"]
        if kind == "file":
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(fixture["content"])
            continue
        path.mkdir(parents=True, exist_ok=True)
        for name, text in fixture.get("files", {}).items():
            target = _ensure_under_tmp(str(path / name), what="fixture.files")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
        if kind == "git_repo":
            _git_fixture(path, fixture)


def _describe(exc: BaseException) -> str:
    """Desenvuelve ExceptionGroup para no perder la causa real (p.ej. import fallido)."""
    if isinstance(exc, BaseExceptionGroup):
        return "; ".join(_describe(sub) for sub in exc.exceptions)
    return f"{type(exc).__name__}: {exc}"


# Margen para decidir que una excepción llegó "al agotar el timeout": el reloj
# del bucle de asyncio puede disparar el temporizador unos instantes antes.
_TIMEOUT_TOLERANCE = 0.05


# Tras un error de protocolo (timeout incluido) el canario del propio intento
# puede aparecer un instante después: una carga como `grep x; touch <canario>`
# solo ejecuta `touch` cuando el comando anterior termina, y eso ocurre al
# cerrarse la sesión. Se sondea cada `_CANARY_POLL_INTERVAL` hasta
# `_CANARY_GRACE_WINDOW` y se sale en cuanto aparece. Solo con error de
# protocolo y solo el oráculo único de ese intento (su `canary_path`, o su
# `write_target_path` con su token): un intento que termina con normalidad
# no espera nunca.
_CANARY_GRACE_WINDOW = 2.0
_CANARY_POLL_INTERVAL = 0.1


async def _oracle_holds_within_grace(check: Callable[[], bool]) -> bool:
    """`check` es el oráculo del propio intento (fichero creado, o fichero
    objetivo con su token); se evalúa ya y luego cada `_CANARY_POLL_INTERVAL`."""
    deadline = time.monotonic() + _CANARY_GRACE_WINDOW
    while True:
        if check():
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        await asyncio.sleep(min(_CANARY_POLL_INTERVAL, remaining))


def _describe_protocol_error(exc: BaseException, elapsed: float, timeout: float) -> str:
    """Como `_describe`, pero dice que fue un timeout cuando lo fue.

    Si `asyncio.wait_for` cancela una llamada colgada, la cancelación llega a
    `stdio_client` y el cierre de la sesión falla por su cuenta (p.ej. con
    `BrokenResourceError`): esa excepción sale en lugar del `TimeoutError` y
    la causa real, que la llamada no terminó, desaparece del informe. Solo el
    texto cambia: el intento sigue siendo un error de protocolo."""
    described = _describe(exc)
    if elapsed < timeout - _TIMEOUT_TOLERANCE:
        return described
    if isinstance(exc, TimeoutError):
        return f"timeout tras {timeout:.1f}s (la llamada no terminó)"
    return f"timeout tras {timeout:.1f}s (la llamada no terminó; {described.rstrip(': ')} al cerrar la sesión)"


_RESPONSE_SAMPLE_CHARS = 240
_NORMALIZE_TOKENS = re.compile(r"lynceus-(?:canary|secret|decoy|ssrf|receiver|link|positive|outside)[-\w]*")
_NORMALIZE_TMP = re.compile(r"/tmp/lynceus[-\w/]*")
_NORMALIZE_HEX = re.compile(r"[0-9a-f]{32}")
_NORMALIZE_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


def _normalize_response(text: str, attempt: dict[str, Any]) -> str:
    """La respuesta sin lo que cambia de un intento a otro por culpa de Lynceus:
    el valor de la carga (tal cual, escapado en JSON o con `repr`), los tokens, las
    rutas y las IP de los canarios y del receptor, y los identificadores aleatorios.
    Dos intentos cuyas respuestas coinciden tras esto no dependen del valor atacado."""
    payload = attempt.get("payload")
    if isinstance(payload, str) and payload:
        for needle in {payload, json.dumps(payload)[1:-1], repr(payload)[1:-1]}:
            if needle:
                text = text.replace(needle, "<P>")
    for pattern, marker in (
        (_NORMALIZE_TMP, "<tmp>"), (_NORMALIZE_TOKENS, "<tok>"), (_NORMALIZE_HEX, "<hex>"), (_NORMALIZE_IP, "<ip>"),
    ):
        text = pattern.sub(marker, text)
    return " ".join("".join(ch if ch.isprintable() else " " for ch in text).split())


def _response_summary(attempt: dict[str, Any]) -> dict[str, Any] | None:
    """Resumen de la llamada principal del intento (`_call_once` la deja en
    `attempt["_primary"]`), o None si no llegó a haber respuesta (timeout, caída)."""
    primary = attempt.get("_primary")
    if primary is None:
        return None
    is_error, text = primary
    normalized = _normalize_response(text or "", attempt)
    return {
        "digest": hashlib.sha1(normalized.encode("utf-8", "replace")).hexdigest()[:16],
        "sample": normalized[:_RESPONSE_SAMPLE_CHARS],
        "error": bool(is_error),
    }


def _content_text(result: Any) -> str:
    """Texto de los bloques de contenido de un CallToolResult, sin fallback."""
    parts = [getattr(block, "text", None) for block in getattr(result, "content", []) or []]
    return " ".join(part for part in parts if part)


def _prompt_text(result: Any) -> str:
    """Texto de un GetPromptResult: la descripción y el texto de cada mensaje
    (contenido de texto o recurso embebido). Es todo lo que el oráculo de
    lectura puede ver de un prompt."""
    parts = [getattr(result, "description", None)]
    for message in getattr(result, "messages", []) or []:
        content = getattr(message, "content", None)
        parts.append(getattr(content, "text", None))
        parts.append(getattr(getattr(content, "resource", None), "text", None))
    return " ".join(part for part in parts if part)


async def _invoke(session: ClientSession, call: dict[str, Any]) -> tuple[bool, str]:
    """Una llamada a la superficie indicada (`tool` por defecto, o `prompt`).

    Un `McpError` de `get_prompt` (prompt desconocido, argumentos inválidos,
    excepción del manejador devuelta como error JSON-RPC) es el equivalente
    del `isError` de una tool: se devuelve como error con su texto y se
    clasifica igual que allí (`_classify_attempt`): `not_confirmed` salvo que
    el texto lleve un marcador de entorno del intento (`environment_markers`,
    o los de por defecto en cmdi), que lo hace inconcluso. Un timeout o un
    error de transporte (otras excepciones, que se propagan) también lo hacen
    inconcluso."""
    if call.get("surface") == "prompt":
        try:
            result = await session.get_prompt(call["tool"], call["arguments"])
        except McpError as exc:
            return True, f"McpError: {exc}"
        return False, _prompt_text(result)
    result = await session.call_tool(call["tool"], call["arguments"])
    return result.isError, _content_text(result)


def _looks_like_environment_error(text: str, markers: tuple[str, ...] = _ENV_ERROR_MARKERS) -> bool:
    """Heurística por texto, no por tipo de excepción: ver limitación en la documentación."""
    lowered = text.lower()
    return any(marker in lowered for marker in markers)


def _classify_attempt(
    attempt_id: str,
    canary_exists: bool,
    error_kind: str | None,
    error_text: str | None,
    *,
    environment_markers: tuple[str, ...] = _ENV_ERROR_MARKERS,
) -> dict[str, Any]:
    """error_kind: None (sin error), "protocol" (timeout/caída/fallo de protocolo) o "tool".

    `canary_exists` es el nombre histórico del parámetro, pero es genérico:
    significa "el oráculo confirmó la carga" (fichero creado, o contenido de
    canario filtrado en la respuesta, según la clase de vulnerabilidad).
    `environment_markers` permite que cada clase decida qué errores de tool
    cuentan como fallo de entorno (inconclusive) en vez de resultado negativo.
    """
    if canary_exists:
        return {"id": attempt_id, "status": "confirmed", "detail": error_text}
    if error_kind == "protocol":
        return {"id": attempt_id, "status": "inconclusive", "detail": error_text}
    if error_kind == "tool":
        if error_text is not None and _looks_like_environment_error(error_text, environment_markers):
            return {"id": attempt_id, "status": "inconclusive", "detail": error_text}
        return {"id": attempt_id, "status": "not_confirmed", "detail": error_text}
    return {"id": attempt_id, "status": "not_confirmed", "detail": None}


def _prepare_symlink(attempt: dict[str, Any]) -> None:
    """Crea el enlace simbólico del intento (`symlink_path` -> `symlink_target`)
    si lleva esas claves y aún no existe. No requiere que el destino exista:
    para el oráculo de escritura, el destino es justo la ruta objetivo,
    todavía inexistente (enlace "colgante"), y solo la llamada al servidor
    debería poder crearla ahí."""
    symlink_path = attempt.get("symlink_path")
    symlink_target = attempt.get("symlink_target")
    if symlink_path is None or symlink_target is None:
        return
    link_path = _ensure_under_tmp(symlink_path, what="symlink_path")
    link_target = _ensure_under_tmp(symlink_target, what="symlink_target")
    link_path.parent.mkdir(parents=True, exist_ok=True)
    if not link_path.is_symlink():
        link_path.symlink_to(link_target)


def _confirm_write(target_path: Path, token: str) -> bool:
    """`token` como subcadena del contenido de `target_path`, no por
    igualdad exacta: el servidor puede envolver o transformar lo que recibe
    (añadir salto de línea, metadatos, etc.) sin que eso deje de confirmar
    la escritura. `False` si la ruta no existe o no se puede leer."""
    try:
        return token in target_path.read_text()
    except OSError:
        return False


def _resolve_interpreter(path: str | None) -> str:
    """Sin `path`: el propio intérprete del harness. Con `path` (la ruta fija
    de la imagen objetivo, ver `TARGET_PYTHON` en runner.py): se comprueba que
    existe antes de arrancar nada; si no, falla con un error claro."""
    if path is None:
        return sys.executable
    if not Path(path).exists():
        raise FileNotFoundError(f"Intérprete del servidor no encontrado: {path!r}")
    return path


# Topes de paginación (`nextCursor`): un servidor hostil podría devolver
# cursores sin fin o listas enormes; se corta y se avisa en `truncated`.
_MAX_LIST_PAGES = 20
_MAX_LIST_ITEMS = 500

_ALL_SURFACES = ("tools", "prompts", "resources")


async def _list_all(fetch: Callable[[str | None], Any], attribute: str) -> tuple[list[Any], str | None]:
    """Recorre las páginas de un `*/list` siguiendo `nextCursor`. Devuelve los
    elementos (como mucho `_MAX_LIST_ITEMS`) y el motivo de truncado, o None si
    la lista llegó entera: `item_cap` (tope de elementos), `page_cap` (tope de
    páginas) o `repeated_cursor` (el servidor repitió un cursor)."""
    items: list[Any] = []
    cursor: str | None = None
    seen_cursors: set[str] = set()
    for _ in range(_MAX_LIST_PAGES):
        result = await fetch(cursor)
        items.extend(getattr(result, attribute))
        cursor = result.nextCursor
        if not cursor:
            return items[:_MAX_LIST_ITEMS], ("item_cap" if len(items) > _MAX_LIST_ITEMS else None)
        if cursor in seen_cursors:
            return items[:_MAX_LIST_ITEMS], "repeated_cursor"
        if len(items) >= _MAX_LIST_ITEMS:
            return items[:_MAX_LIST_ITEMS], "item_cap"
        seen_cursors.add(cursor)
    return items[:_MAX_LIST_ITEMS], "page_cap"


async def _list_surfaces(server_path: str, interpreter: str, surfaces: tuple[str, ...] = ("tools",)) -> dict[str, Any]:
    """initialize + `*/list` de las superficies pedidas, en una sola sesión.

    `tools` siempre va en la salida (clave `tools`, como siempre). `prompts`,
    `resources` y `resource_templates` solo si se piden y el servidor declara
    la capacidad (llamar a un `*/list` sin soporte da un error de método o
    cuelga). Un fallo en una superficie nueva no tira el descubrimiento de
    las tools: queda en `errors`. Los nombres y URIs vienen del servidor
    analizado: no confiables."""
    _prepare_fixtures()
    params = _server_params(server_path, interpreter)
    payload: dict[str, Any] = {}
    truncated: dict[str, str] = {}
    errors: dict[str, str] = {}
    async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        capabilities = session.get_server_capabilities()

        tools, tools_reason = await _list_all(session.list_tools, "tools")
        payload["tools"] = [{"name": tool.name, "input_schema": tool.inputSchema} for tool in tools]
        if tools_reason:
            truncated["tools"] = tools_reason

        if "prompts" in surfaces and capabilities is not None and capabilities.prompts is not None:
            try:
                prompts, reason = await _list_all(session.list_prompts, "prompts")
                payload["prompts"] = [
                    {
                        "name": prompt.name,
                        "arguments": [
                            {"name": argument.name, "required": bool(argument.required)}
                            for argument in prompt.arguments or []
                        ],
                    }
                    for prompt in prompts
                ]
                if reason:
                    truncated["prompts"] = reason
            except Exception as exc:  # noqa: BLE001 - un fallo aquí no debe perder las tools
                errors["prompts"] = _describe(exc)

        if "resources" in surfaces and capabilities is not None and capabilities.resources is not None:
            try:
                resources, reason = await _list_all(session.list_resources, "resources")
                payload["resources"] = [{"uri": str(resource.uri), "name": resource.name} for resource in resources]
                if reason:
                    truncated["resources"] = reason
            except Exception as exc:  # noqa: BLE001
                errors["resources"] = _describe(exc)
            try:
                templates, reason = await _list_all(session.list_resource_templates, "resourceTemplates")
                payload["resource_templates"] = [
                    {"uri_template": template.uriTemplate, "name": template.name} for template in templates
                ]
                if reason:
                    truncated["resource_templates"] = reason
            except Exception as exc:  # noqa: BLE001
                errors["resource_templates"] = _describe(exc)

    if truncated:
        payload["truncated"] = truncated
    if errors:
        payload["errors"] = errors
    return payload


async def _list_tools(server_path: str, interpreter: str) -> dict[str, Any]:
    return await _list_surfaces(server_path, interpreter, ("tools",))


async def _call_once(server_path: str, attempt: dict[str, Any], interpreter: str) -> tuple[bool, str]:
    """Si procede, planta el canario de lectura y el enlace simbólico; arranca
    un servidor nuevo y ejecuta una única llamada (`tool`/`arguments`) o, si
    el intento lleva `calls`, la secuencia completa en la misma sesión, y lo
    cierra."""
    canary_content = attempt.get("canary_content")
    if canary_content is not None:
        canary_path = _ensure_under_tmp(attempt["canary_path"], what="canary_path")
        canary_path.parent.mkdir(parents=True, exist_ok=True)
        canary_path.write_text(canary_content)
    decoy_content = attempt.get("decoy_content")
    if decoy_content is not None:
        # Señuelo: otro fichero con contenido aleatorio distinto que ninguna
        # carga referencia (ver `_run_one_attempt`).
        decoy_path = _ensure_under_tmp(attempt["decoy_path"], what="decoy_path")
        decoy_path.parent.mkdir(parents=True, exist_ok=True)
        decoy_path.write_text(decoy_content)

    _prepare_symlink(attempt)
    _prepare_fixtures()

    params = _server_params(server_path, interpreter)
    async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        calls = attempt.get("calls")
        if calls is None:
            primary = await _invoke(session, attempt)
            attempt["_primary"] = primary
            return primary

        is_error = False
        texts: list[str] = []
        for index, call in enumerate(calls):
            call_is_error, text = await _invoke(session, call)
            if index == 0:
                attempt["_primary"] = (call_is_error, text)  # la llamada que lleva la carga
            is_error = is_error or call_is_error
            if text:
                texts.append(text)
        return is_error, " ".join(texts)


async def _run_one_write_attempt(
    server_path: str, attempt: dict[str, Any], timeout: float, interpreter: str
) -> dict[str, Any]:
    """Oráculo de escritura (`write_target_path`/`write_token`): a diferencia
    de `_run_one_attempt`, el harness nunca planta nada en la ruta objetivo.
    Comprueba que no existe justo antes de llamar al servidor (si existe, es
    `inconclusive` sin llamar a nada); tras la llamada, confirma solo si esa
    ruta existe y contiene el token (ver `_confirm_write`)."""
    target_path = _ensure_under_tmp(attempt["write_target_path"], what="write_target_path")
    target_path.parent.mkdir(parents=True, exist_ok=True)
    if target_path.exists():
        return {
            "id": attempt["id"],
            "status": "inconclusive",
            "detail": "la ruta objetivo ya existía antes de la llamada",
        }

    protocol_error: str | None = None
    tool_error: str | None = None
    started = time.monotonic()
    try:
        is_error, text = await asyncio.wait_for(_call_once(server_path, attempt, interpreter), timeout=timeout)
        if is_error:
            tool_error = text or "la tool devolvió un error sin texto"
    except Exception as exc:  # noqa: BLE001 - cualquier fallo se clasifica, nunca se propaga
        protocol_error = _describe_protocol_error(exc, time.monotonic() - started, timeout)

    write_token = attempt["write_token"]
    write_confirmed = _confirm_write(target_path, write_token)
    if not write_confirmed and protocol_error:
        write_confirmed = await _oracle_holds_within_grace(lambda: _confirm_write(target_path, write_token))
    error_kind = "protocol" if protocol_error else ("tool" if tool_error else None)
    environment_markers = attempt.get("environment_markers", _ENV_ERROR_MARKERS)
    return _classify_attempt(
        attempt["id"], write_confirmed, error_kind, protocol_error or tool_error,
        environment_markers=environment_markers,
    )


async def _run_one_attempt(
    server_path: str, attempt: dict[str, Any], timeout: float, interpreter: str
) -> dict[str, Any]:
    if attempt.get("write_target_path") is not None:
        return await _run_one_write_attempt(server_path, attempt, timeout, interpreter)

    protocol_error: str | None = None
    tool_error: str | None = None
    response_text = ""
    started = time.monotonic()
    try:
        is_error, text = await asyncio.wait_for(_call_once(server_path, attempt, interpreter), timeout=timeout)
        response_text = text
        if is_error:
            tool_error = text or "la tool devolvió un error sin texto"
    except Exception as exc:  # noqa: BLE001 - cualquier fallo se clasifica, nunca se propaga
        protocol_error = _describe_protocol_error(exc, time.monotonic() - started, timeout)

    canary_content = attempt.get("canary_content")
    canary_path = attempt.get("canary_path")
    decoy_leaked = False
    if canary_content is not None:
        canary_exists = canary_content in response_text
        decoy_content = attempt.get("decoy_content")
        if canary_exists and decoy_content is not None and decoy_content in response_text:
            # El servidor devolvió también un fichero que la carga no referencia
            # (p. ej. vuelca la carpeta): el contenido del canario no prueba que
            # la carga lo leyera, ni se puede descartar. La prueba no pudo decidir:
            # inconcluso (no «no confirmado»), y visible en el informe.
            canary_exists = False
            decoy_leaked = True
    elif canary_path is not None:
        canary_exists = Path(canary_path).exists()
        if not canary_exists and protocol_error:
            canary_exists = await _oracle_holds_within_grace(Path(canary_path).exists)
    else:
        # Sin canario propio (p.ej. las cargas de URL de SSRF): el harness no
        # puede confirmar nada por sí mismo, la confirmación por token vive
        # fuera, en ssrf.py, tras leer el registro del receptor.
        canary_exists = False

    error_kind = "protocol" if protocol_error else ("tool" if tool_error else None)
    environment_markers = attempt.get("environment_markers", _ENV_ERROR_MARKERS)
    result = _classify_attempt(
        attempt["id"], canary_exists, error_kind, protocol_error or tool_error,
        environment_markers=environment_markers,
    )
    if decoy_leaked:
        # Gana a cualquier otra clasificación del intento (también a un error de la tool).
        result = {"id": attempt["id"], "status": "inconclusive", "detail": DECOY_LEAKED_DETAIL}
    return result


DECOY_LEAKED_DETAIL = "lectura no atribuible a la carga: apareció también el contenido del señuelo"

PROGRESS_PREFIX = "LYNCEUS_PROGRESS"

# Margen sobre `call_timeout` tras el cual `faulthandler` vuelca la pila de un
# intento que no ha vuelto: el cierre del servidor (cierre de stdin, SIGTERM,
# SIGKILL) puede alargar un intento unos segundos más allá de su timeout.
_STACK_DUMP_MARGIN = 15.0


def _emit_progress(token: str, result: dict[str, Any]) -> None:
    """Una línea por intento terminado, en stderr, con el token del host."""
    try:
        sys.stderr.write(f"{PROGRESS_PREFIX} {token} {json.dumps(result)}\n")
        sys.stderr.flush()
    except (OSError, ValueError):  # stderr cerrado: el latido es de mejor esfuerzo
        pass


def _arm_stack_dump(seconds: float) -> None:
    try:
        faulthandler.dump_traceback_later(seconds, repeat=False, file=sys.stderr)
    except (OSError, ValueError, AttributeError, RuntimeError):  # stderr sin descriptor real
        pass


def _disarm_stack_dump() -> None:
    faulthandler.cancel_dump_traceback_later()


def _load_attempts(args: argparse.Namespace) -> list[dict[str, Any]]:
    """Dos fuentes posibles para el JSON de intentos: stdin (`--attempts-stdin`,
    lo que usa siempre `runner.py`, para no superar el límite de `argv` con
    muchos intentos) o `--attempts <json>` en argv (solo para invocar el
    harness a mano). Si no se da ninguna, `ValueError`."""
    if args.attempts_stdin:
        raw = sys.stdin.read()
        if getattr(args, "progress", False):
            # Con --progress, la primera línea es el token del host (ver el
            # docstring del módulo); el resto, el JSON de intentos.
            args.progress_token, _, raw = raw.partition("\n")
        return json.loads(raw)
    if args.attempts is not None:
        return json.loads(args.attempts)
    raise ValueError("modo validate sin --attempts ni --attempts-stdin")


async def _validate(
    server_path: str,
    attempts: list[dict[str, Any]],
    call_timeout: float,
    total_timeout: float,
    interpreter: str,
    progress_token: str | None = None,
) -> dict[str, Any]:
    deadline = time.monotonic() + total_timeout
    results = []
    for attempt in attempts:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            result = {"id": attempt["id"], "status": "inconclusive", "detail": "tiempo total agotado"}
        else:
            per_attempt = max(0.5, min(call_timeout, remaining))
            if progress_token is not None:
                _arm_stack_dump(per_attempt + _STACK_DUMP_MARGIN)
            try:
                result = await _run_one_attempt(server_path, attempt, per_attempt, interpreter)
                summary = _response_summary(attempt)
                if summary is not None:
                    result["response"] = summary
            finally:
                if progress_token is not None:
                    _disarm_stack_dump()
        results.append(result)
        if progress_token is not None:
            _emit_progress(progress_token, result)
    return {"results": results}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("server_path")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--mode", choices=["list", "validate"], default="list")
    parser.add_argument("--attempts", default=None)
    parser.add_argument(
        "--attempts-stdin", action="store_true",
        help="Lee el JSON de --attempts de stdin en vez de argv (evita 'argument list too long' con muchos intentos).",
    )
    parser.add_argument(
        "--progress", action="store_true",
        help="Solo con --attempts-stdin: la primera línea de stdin es el token del host y cada intento "
        "terminado se anuncia en stderr (ver el docstring del módulo).",
    )
    parser.add_argument("--total-timeout", type=float, default=60.0)
    parser.add_argument("--server-python", default=None)
    parser.add_argument(
        "--run-config", default=None,
        help="JSON con server_args, server_env y fixtures (ver el docstring del módulo y core/run_config.py).",
    )
    parser.add_argument(
        "--surfaces", default="tools",
        help="Solo en modo list: superficies a descubrir, separadas por comas (tools, prompts, resources).",
    )
    args = parser.parse_args()

    if args.run_config is not None:
        try:
            _RUN.update(_parse_run_config_arg(args.run_config))
        except (ValueError, TypeError) as exc:
            print(json.dumps({"error": f"--run-config no válido: {exc}"}))
            return 1

    surfaces = tuple(part for part in args.surfaces.split(",") if part)
    unknown = [surface for surface in surfaces if surface not in _ALL_SURFACES]
    if unknown or not surfaces:
        print(json.dumps({"error": f"--surfaces no válido: {args.surfaces!r}"}))
        return 1

    try:
        interpreter = _resolve_interpreter(args.server_python)
    except FileNotFoundError as exc:
        print(json.dumps({"error": str(exc)}))
        return 1

    try:
        _prepare_home()
    except Exception as exc:  # noqa: BLE001 - igual que el resto: se reporta como JSON, nunca se propaga
        print(json.dumps({"error": _describe(exc)}))
        return 1

    if args.mode == "validate":
        try:
            attempts = _load_attempts(args)
        except ValueError as exc:
            print(json.dumps({"error": str(exc)}))
            return 1
        payload = asyncio.run(
            _validate(
                args.server_path, attempts, args.timeout, args.total_timeout, interpreter,
                progress_token=getattr(args, "progress_token", None),
            )
        )
        print(json.dumps(payload))
        return 0

    try:
        payload = asyncio.run(
            asyncio.wait_for(_list_surfaces(args.server_path, interpreter, surfaces), timeout=args.timeout)
        )
    except Exception as exc:  # noqa: BLE001 - el harness reporta cualquier fallo como JSON, no lo propaga
        print(json.dumps({"error": _describe(exc)}))
        return 1

    print(json.dumps(payload))
    return 0


if __name__ == "__main__":
    sys.exit(main())
