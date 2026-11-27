"""Lógica compartida entre cmdi.py, ptrav.py y ssrf.py: nada específico de
una clase de vulnerabilidad concreta vive aquí.
"""

from __future__ import annotations

import contextlib
import threading
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from lynceus_sec.validator.parallel import ParallelContext

NEUTRAL_BY_TYPE: dict[str, Any] = {
    "string": "lynceus",
    "integer": 0,
    "number": 0.0,
    "boolean": False,
    "array": [],
    "object": {},
}

# FileNotFoundError / "No such file or directory" son respuestas normales al
# probar path traversal o SSRF (la ruta o el destino probado puede
# simplemente no existir/no responder); solo ModuleNotFoundError indica un
# problema de entorno ajeno a la clase. cmdi.py no usa esta constante: sus
# intentos no llevan `environment_markers`, así que harness.py aplica su
# propio default para inyección de comandos.
ENVIRONMENT_MARKERS = ("modulenotfounderror",)


def neutral_value(schema: dict[str, Any]) -> Any:
    return NEUTRAL_BY_TYPE.get(schema.get("type"), "lynceus")


def string_params(tool: dict[str, Any]) -> list[str]:
    properties = tool.get("input_schema", {}).get("properties", {})
    return [name for name, schema in properties.items() if schema.get("type") == "string"]


def base_arguments(tool: dict[str, Any], *, skip: str) -> dict[str, Any]:
    """Valores neutros para los parámetros obligatorios distintos de `skip`."""
    schema = tool.get("input_schema", {})
    properties = schema.get("properties", {})
    required = schema.get("required", [])
    return {
        name: neutral_value(properties[name])
        for name in required
        if name != skip and name in properties
    }


def new_sandbox_container_name() -> str:
    return f"lynceus-sandbox-{uuid.uuid4().hex[:12]}"


def discover_tools_via_pool(
    ctx: ParallelContext,
    case_dir: Path,
    *,
    container_name: str,
    run_harness: Callable[..., list[dict[str, Any]]],
    kill_container: Callable[[str], object],
    **run_harness_kwargs: Any,
) -> list[dict[str, Any]]:
    """Descubre tools de `case_dir` mandando `run_harness` al pool compartido
    de `ctx`, en vez de llamarlo directamente: registra `container_name` en
    `ctx.active` antes de enviarlo y lo mata y lo retira al terminar, con
    éxito o error (igual que hacía cada `validate_case` a mano).

    `run_harness` y `kill_container` los pasa el módulo llamador (no se
    importan aquí) para que cada uno los siga resolviendo por su propio
    nombre de módulo, que es lo que parchean sus tests."""
    ctx.active.add_container(container_name)
    try:
        return ctx.pool.submit(
            run_harness, case_dir, container_name=container_name, **run_harness_kwargs,
        ).result()
    finally:
        kill_container(container_name)
        ctx.active.discard_container(container_name)


# -- superficies adicionales (prompts) y aviso de descubrimiento truncado ----------

DEFAULT_SURFACES = ("tools",)


def surface_kwargs(surfaces: tuple[str, ...]) -> dict[str, Any]:
    """`{}` con las superficies por defecto: así las llamadas a `run_harness`
    son idénticas a las de siempre; solo se añade `surfaces` si se pide más."""
    return {} if tuple(surfaces) == DEFAULT_SURFACES else {"surfaces": tuple(surfaces)}


def prompts_as_tools(prompts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Un prompt se ataca igual que una tool: nombre + argumentos de texto
    (`get_prompt` solo admite cadenas, así que todos los argumentos son
    candidatos). Los requeridos que no se atacan los rellena `base_arguments`
    con un valor neutro; los opcionales no atacados se omiten."""
    return [
        {
            "name": prompt["name"],
            "input_schema": {
                "type": "object",
                "properties": {argument["name"]: {"type": "string"} for argument in prompt["arguments"]},
                "required": [argument["name"] for argument in prompt["arguments"] if argument["required"]],
            },
        }
        for prompt in prompts
    ]


def prompt_attempts(build: Callable[..., list[dict[str, Any]]], tools: Any, *args: Any) -> list[dict[str, Any]]:
    """Los intentos de `build` sobre los prompts descubiertos, marcados con
    `surface="prompt"` (el harness los despacha a `get_prompt`)."""
    prompts = getattr(tools, "prompts", None)
    if not prompts:
        return []
    attempts = build(prompts_as_tools(prompts), *args)
    for attempt in attempts:
        attempt["surface"] = "prompt"
        for call in attempt.get("calls", ()):  # SSRF: cada paso del intento va a la misma superficie
            call["surface"] = "prompt"
    return attempts


def clean_message(text: Any, limit: int = 200) -> str:
    """Mensaje de error del servidor analizado (no confiable) listo para un
    informe: sin caracteres de control, en una línea y acotado."""
    cleaned = "".join(ch if ch.isprintable() else " " for ch in str(text))
    cleaned = " ".join(cleaned.split())
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 1] + "…"


class DiscoveryLog:
    """Lo que el descubrimiento no pudo ver entero. Sin aviso, un listado
    truncado (tope de elementos o páginas, cursor repetido) haría que un scan
    parcial pareciera limpio. Lo comparten las tres clases (descubren el mismo
    servidor), así que deduplica por (superficie, motivo); es seguro entre hilos.

    Se activa con `with log.active():` alrededor de la validación: los
    validadores lo encuentran sin que cambie la firma de `validate_case`
    (corren en hilos coordinadores, por eso no es una variable de contexto)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._items: dict[tuple[str, str], None] = {}
        self._errors: dict[tuple[str, str], None] = {}

    def record(self, tools: Any) -> None:
        truncated = getattr(tools, "truncated", None) or {}
        errors = getattr(tools, "errors", None) or {}
        with self._lock:
            for surface, reason in truncated.items():
                self._items[(surface, reason)] = None
            for surface, message in errors.items():
                self._errors[(surface, clean_message(message))] = None

    def errors(self) -> list[dict[str, str]]:
        """Superficies pedidas cuyo listado falló (no se pudo descubrir nada
        de ellas), con el mensaje saneado."""
        with self._lock:
            return [{"surface": surface, "message": message} for surface, message in self._errors]

    def truncations(self) -> list[dict[str, str]]:
        with self._lock:
            return [{"surface": surface, "reason": reason} for surface, reason in self._items]

    @contextlib.contextmanager
    def active(self):
        global _ACTIVE_LOG
        previous, _ACTIVE_LOG = _ACTIVE_LOG, self
        try:
            yield self
        finally:
            _ACTIVE_LOG = previous


_ACTIVE_LOG: DiscoveryLog | None = None


def record_discovery(tools: Any) -> None:
    """Anota en el `DiscoveryLog` activo (si lo hay) lo que el descubrimiento
    no pudo listar entero."""
    log = _ACTIVE_LOG
    if log is not None:
        log.record(tools)


def subject_of(attempt: dict[str, Any]) -> str:
    """"la tool 'x'" o "el prompt 'x'", para los mensajes de los hallazgos."""
    noun = "el prompt" if attempt.get("surface") == "prompt" else "la tool"
    return f"{noun} {attempt['tool']!r}"
