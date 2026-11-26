"""Lógica compartida entre cmdi.py, ptrav.py y ssrf.py: nada específico de
una clase de vulnerabilidad concreta vive aquí.
"""

from __future__ import annotations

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
