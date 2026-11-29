"""Superficies MCP que Lynceus puede atacar y la opción `--surfaces`.

`tools` es la de siempre. Hay dos valores por defecto con significados distintos:

- `DEFAULT_SURFACES` (solo `tools`) es el de la API: lo que hace `validate_case`
  sin `surfaces` y el centinela de «no pasar `surfaces`». Con él la salida es la
  de siempre.
- `CLI_DEFAULT_SURFACES` (`tools,prompts`) es el de `--surfaces` en `scan` y
  `bench`; `--surfaces tools` reproduce la salida anterior.

`resources` aún no está implementada.
"""

from __future__ import annotations

ALL_SURFACES = ("tools", "prompts", "resources")
DEFAULT_SURFACES = ("tools",)
CLI_DEFAULT_SURFACES = ("tools", "prompts")

# Superficies con ataque implementado. Pedir otra es un error claro, no un
# no-op silencioso. Crece fase a fase.
IMPLEMENTED_SURFACES = ("tools", "prompts")


# `--surfaces` (tools/prompts/resources) -> el valor de `surface` de los hallazgos (None = tool).
SURFACE_OF_OPTION = {"tools": None, "prompts": "prompt", "resources": "resource"}


def enabled_finding_surfaces(surfaces: tuple[str, ...]) -> frozenset[str | None]:
    return frozenset(SURFACE_OF_OPTION[surface] for surface in surfaces)


class SurfacesError(ValueError):
    pass


def parse_surfaces(value: str) -> tuple[str, ...]:
    """`"tools,prompts"` -> `("tools", "prompts")`, sin duplicados y en el
    orden canónico. Lanza `SurfacesError` si hay valores desconocidos, está
    vacío o pide una superficie aún no implementada."""
    parts = [part.strip().lower() for part in value.split(",") if part.strip()]
    if not parts:
        raise SurfacesError("--surfaces no puede estar vacío")
    unknown = [part for part in parts if part not in ALL_SURFACES]
    if unknown:
        raise SurfacesError(
            f"Superficie desconocida: {', '.join(unknown)}. Opciones válidas: {', '.join(ALL_SURFACES)}."
        )
    not_yet = [part for part in parts if part not in IMPLEMENTED_SURFACES]
    if not_yet:
        raise SurfacesError(f"Superficie aún no implementada: {', '.join(not_yet)}.")
    return tuple(surface for surface in ALL_SURFACES if surface in parts)
