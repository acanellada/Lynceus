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


_MAX_SCHEMA_DEPTH = 8


def _resolve_ref(ref: Any, root: dict[str, Any]) -> dict[str, Any] | None:
    """Resuelve una referencia local (`#/$defs/X`, `#/definitions/X`) dentro del
    esquema de la tool. Las referencias externas no se siguen (el servidor
    analizado no es de fiar: nada de red ni ficheros)."""
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return None
    node: Any = root
    for part in ref[2:].split("/"):
        key = part.replace("~1", "/").replace("~0", "~")
        node = node.get(key) if isinstance(node, dict) else None
    return node if isinstance(node, dict) else None


def _is_text_variant(schema: Any, root: dict[str, Any], depth: int) -> bool:
    """Las formas en las que un esquema generado (FastMCP/pydantic) dice
    «cadena»: `type: "string"`, `type: ["string", "null"]`, `anyOf`/`oneOf`
    con una rama de texto (`Optional[str]`) y `$ref` que resuelve a texto.
    Un `enum` o `const` no cuenta (un valor inventado no entra por ahí) y un
    array de cadenas tampoco."""
    if not isinstance(schema, dict) or depth > _MAX_SCHEMA_DEPTH:
        return False
    if "enum" in schema or "const" in schema:
        return False
    if "$ref" in schema:
        return _is_text_variant(_resolve_ref(schema["$ref"], root), root, depth + 1)
    declared = schema.get("type")
    if declared == "string":
        return True
    if isinstance(declared, list) and "string" in declared:
        return True
    for key in ("anyOf", "oneOf"):
        branches = schema.get(key)
        if isinstance(branches, list) and any(_is_text_variant(branch, root, depth + 1) for branch in branches):
            return True
    branches = schema.get("allOf")  # pydantic envuelve un `$ref` con valor por defecto en un allOf de una sola rama
    return isinstance(branches, list) and len(branches) == 1 and _is_text_variant(branches[0], root, depth + 1)


def is_text_schema(schema: Any, root: dict[str, Any] | None = None) -> bool:
    """¿Es un parámetro de texto que se ataca? `type: "string"` siempre lo ha
    sido (también con `enum`, sin cambios); además, las formas opcionales o
    indirectas de `_is_text_variant`. `root` es el esquema de entrada de la tool
    (para resolver `$ref`)."""
    if isinstance(schema, dict) and schema.get("type") == "string":
        return True
    return _is_text_variant(schema, root or {}, 0)


def neutral_value(schema: dict[str, Any], root: dict[str, Any] | None = None) -> Any:
    """Un valor válido para el esquema: texto (`"lynceus"`) para todo lo que
    `is_text_schema` reconoce, aunque sea opcional o venga por `anyOf`/`$ref`."""
    if is_text_schema(schema, root):
        return "lynceus"
    declared = schema.get("type")
    if isinstance(declared, list):  # p. ej. ["integer", "null"]: la primera no nula
        declared = next((item for item in declared if item != "null"), None)
    return NEUTRAL_BY_TYPE.get(declared, "lynceus")


def string_params(tool: dict[str, Any]) -> list[str]:
    """Los parámetros de texto que se atacan (ver `is_text_schema`): los que
    `[run].fixed` fija con un valor concreto (`tool["fixed"]`, ver
    `apply_run_config`) no se atacan."""
    root = tool.get("input_schema", {})
    properties = root.get("properties", {})
    fixed = tool.get("fixed", {})
    return [name for name, schema in properties.items() if is_text_schema(schema, root) and name not in fixed]


def base_arguments(tool: dict[str, Any], *, skip: str) -> dict[str, Any]:
    """Valores neutros para los parámetros obligatorios distintos de `skip`."""
    schema = tool.get("input_schema", {})
    properties = schema.get("properties", {})
    required = schema.get("required", [])
    arguments = {
        name: neutral_value(properties[name], schema)
        for name in required
        if name != skip and name in properties
    }
    # Parámetros fijados por `[run].fixed`: su valor, en vez del neutro (y
    # también si son opcionales: p. ej. un `access_token` que el servidor exige).
    arguments.update({name: value for name, value in tool.get("fixed", {}).items() if name != skip})
    return arguments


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
            **({"fixed": prompt["fixed"]} if prompt.get("fixed") else {}),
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
        self._fixed: dict[tuple[str, str, str | None], dict[str, Any]] = {}
        self._coverage: dict[str, dict[Any, list[Any]]] = {}

    def record(self, tools: Any) -> None:
        truncated = getattr(tools, "truncated", None) or {}
        errors = getattr(tools, "errors", None) or {}
        with self._lock:
            for surface, reason in truncated.items():
                self._items[(surface, reason)] = None
            for surface, message in errors.items():
                self._errors[(surface, clean_message(message))] = None

    def record_fixed(self, matches: list[dict[str, Any]]) -> None:
        """Dónde coincidió cada parámetro fijado de `[run].fixed`. Las tres
        clases descubren el mismo servidor: se unen las coincidencias."""
        with self._lock:
            for match in matches:
                key = (match["tool"], match["parameter"], match.get("surface"))
                entry = self._fixed.setdefault(key, {**match, "matched": []})
                for name in match["matched"]:
                    if name not in entry["matched"]:
                        entry["matched"].append(name)

    def record_coverage(self, server: str, attempts: list[dict[str, Any]], results: list[dict[str, Any]]) -> None:
        """Las respuestas de los intentos de un servidor (ver `validator/coverage.py`)."""
        from lynceus_sec.validator import coverage

        seen = coverage.observations(attempts, results)
        with self._lock:
            units = self._coverage.setdefault(server, {})
            for unit, items in seen.items():
                units.setdefault(unit, []).extend(items)

    def not_exercised_by_server(self) -> dict[str, list[dict[str, Any]]]:
        """Por servidor, los parámetros que no se ejercitaron (P2 o P3)."""
        from lynceus_sec.validator import coverage

        with self._lock:
            snapshot = {server: dict(units) for server, units in self._coverage.items()}
        return {server: coverage.not_exercised(units) for server, units in snapshot.items()}

    def not_exercised(self) -> list[dict[str, Any]]:
        """Lo anterior para un `scan` (un solo servidor); con varios, todos seguidos."""
        return [item for items in self.not_exercised_by_server().values() for item in items]

    def fixed(self) -> list[dict[str, Any]]:
        """Parámetros fijados (no se atacan) y las tools/prompts donde se aplicaron."""
        with self._lock:
            return [{**entry, "matched": list(entry["matched"])} for entry in self._fixed.values()]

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


def _parameter_names(entry: dict[str, Any], *, prompt: bool) -> list[str]:
    if prompt:
        return [argument["name"] for argument in entry.get("arguments", [])]
    return list(entry.get("input_schema", {}).get("properties", {}))


def _coerce_fixed(entry: dict[str, Any], name: str, value: Any, *, prompt: bool) -> Any:
    """`get_prompt` solo admite cadenas; en una tool, un valor no textual para
    un parámetro de texto se pasa como texto."""
    if prompt:
        return str(value)
    declared = entry.get("input_schema", {}).get("properties", {}).get(name, {}).get("type")
    return str(value) if declared == "string" and not isinstance(value, str) else value


def apply_run_config(tools: Any, run_config: Any) -> list[dict[str, Any]]:
    """Marca en las tools y prompts descubiertos los parámetros que `[run].fixed`
    fija (`entry["fixed"]`: `string_params` los deja de atacar y `base_arguments`
    les pone su valor). Una entrada con el nombre de la tool gana a un `*`.
    Devuelve, por cada entrada declarada, dónde coincidió: una entrada sin
    coincidencias no afecta a nada y el informe la señala."""
    sections = ((tools, None, False), (getattr(tools, "prompts", None) or [], "prompt", True))
    for entries, surface, is_prompt in sections:
        for entry in entries:
            names = set(_parameter_names(entry, prompt=is_prompt))
            fixed = {
                name: _coerce_fixed(entry, name, value, prompt=is_prompt)
                for name, value in run_config.fixed_for(entry["name"], surface).items()
                if name in names
            }
            if fixed:
                entry["fixed"] = fixed
            else:
                entry.pop("fixed", None)

    matches: list[dict[str, Any]] = []
    for item in run_config.fixed:
        is_prompt = item.surface == "prompt"
        entries = (getattr(tools, "prompts", None) or []) if is_prompt else tools
        matched = []
        for entry in entries:
            if not (item.wildcard or entry["name"] == item.tool):
                continue
            if item.parameter not in _parameter_names(entry, prompt=is_prompt):
                continue
            overridden = item.wildcard and any(
                other.tool == entry["name"] and other.parameter == item.parameter and other.surface == item.surface
                for other in run_config.fixed
            )
            if not overridden:
                matched.append(entry["name"])
        matches.append(
            {
                "tool": item.tool, "parameter": item.parameter, "value": item.value,
                "surface": item.surface, "wildcard": item.wildcard, "matched": matched,
            }
        )
    return matches


def record_coverage(case_dir: Any, attempts: list[dict[str, Any]], results: list[dict[str, Any]]) -> None:
    """Anota en el `DiscoveryLog` activo (si lo hay) las respuestas de los intentos
    de `case_dir`, para detectar parámetros que no se ejercitaron."""
    log = _ACTIVE_LOG
    if log is not None:
        log.record_coverage(str(case_dir), attempts, results)


def record_discovery(tools: Any, run_config: Any = None) -> None:
    """Anota en el `DiscoveryLog` activo (si lo hay) lo que el descubrimiento
    no pudo listar entero. Con `run_config`, además aplica sus parámetros
    fijados a lo descubierto (ver `apply_run_config`) y anota dónde coincidieron."""
    matches = apply_run_config(tools, run_config) if run_config is not None else []
    log = _ACTIVE_LOG
    if log is not None:
        log.record(tools)
        if matches:
            log.record_fixed(matches)


def subject_of(attempt: dict[str, Any]) -> str:
    """"la tool 'x'" o "el prompt 'x'", para los mensajes de los hallazgos."""
    noun = "el prompt" if attempt.get("surface") == "prompt" else "la tool"
    return f"{noun} {attempt['tool']!r}"
