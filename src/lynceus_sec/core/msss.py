"""Mapeo único de hallazgos de Lynceus a controles del MCP Server Security
Standard (MSSS). Todo lo que dependa de qué control incumple cada técnica
vive aquí: si el estándar renumera controles, solo cambia este fichero.

Se calcula al serializar, no se guarda en `Finding`: el modelo y los
fingerprints no dependen de la versión del estándar.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from lynceus_sec.core.model import VulnClass

MSSS_VERSION = "0.1.0"
MSSS_REPOSITORY_URL = "https://github.com/mcp-security-standard/mcp-server-security-standard"


@dataclass(frozen=True)
class Control:
    id: str
    level: str

    @property
    def sarif_tag(self) -> str:
        return f"external/msss/{self.id}"

    def as_dict(self) -> dict[str, str]:
        return {"id": self.id, "level": self.level}

    def label(self) -> str:
        return f"{self.id} ({self.level})"


EXEC_01 = Control("MCP-EXEC-01", "L1")
EXEC_02 = Control("MCP-EXEC-02", "L2")
EXEC_03 = Control("MCP-EXEC-03", "L2")
FS_01 = Control("MCP-FS-01", "L1")
FS_02 = Control("MCP-FS-02", "L1")
NET_01 = Control("MCP-NET-01", "L1")

# Orden estable de salida: el del catálogo, no el de aparición.
_ORDER = (EXEC_01, EXEC_02, EXEC_03, FS_01, FS_02, NET_01)

# Técnicas de cmdi por nombre base (sin el sufijo "_bare"/"_prefixed" de
# `payloads.build_payloads`). La inyección de argumentos incumple EXEC-03;
# el resto encadena comandos a través de un shell (EXEC-01).
_CMDI_BASE: dict[str, Control] = {
    "shell_semicolon": EXEC_01,
    "shell_and": EXEC_01,
    "shell_pipe": EXEC_01,
    "shell_newline": EXEC_01,
    "command_substitution": EXEC_01,
    "backticks": EXEC_01,
    "argument_injection_output": EXEC_03,
}

# Técnicas de path traversal, lectura y escritura. Todas incumplen FS-01
# (también el prefijo hermano: es un fallo de contención con `startswith`
# sin separador, no de symlinks). FS-02 solo se añade a las `symlink*`, y
# solo si no funcionó también una salida directa en la misma dirección.
_PTRAV_TECHNIQUES = frozenset(
    {
        "absolute_outside", "dotdot_outside", "dotslash_outside",
        "absolute_sibling", "dotdot_sibling", "symlink",
        "absolute_outside_write", "dotdot_outside_write", "dotslash_outside_write",
        "absolute_sibling_write", "dotdot_sibling_write", "symlink_write",
    }
)
_PTRAV_SYMLINK = frozenset({"symlink", "symlink_write"})
_PTRAV_DIRECT_OUTSIDE = {
    False: frozenset({"absolute_outside", "dotdot_outside", "dotslash_outside"}),
    True: frozenset({"absolute_outside_write", "dotdot_outside_write", "dotslash_outside_write"}),
}

_SSRF_TECHNIQUES = frozenset({"host_url", "ip_url", "file_canary"})

# Controles que una clase puede llegar a emitir: son los de la regla SARIF.
_RULE_CONTROLS: dict[VulnClass, tuple[Control, ...]] = {
    VulnClass.COMMAND_INJECTION: (EXEC_01, EXEC_03),
    VulnClass.PATH_TRAVERSAL: (FS_01, FS_02),
    VulnClass.SSRF: (NET_01,),
}

_CLASS_DEFAULT: dict[VulnClass, Control] = {
    VulnClass.COMMAND_INJECTION: EXEC_01,
    VulnClass.PATH_TRAVERSAL: FS_01,
    VulnClass.SSRF: NET_01,
}


def _cmdi_base(technique: str) -> str:
    return technique.removesuffix("_bare").removesuffix("_prefixed")


def is_mapped(vuln_class: VulnClass, technique: str) -> bool:
    """¿Tiene esta técnica una entrada explícita? Una técnica nueva sin ella
    cae al control por defecto de su clase; los tests exigen que no ocurra."""
    if vuln_class == VulnClass.COMMAND_INJECTION:
        return _cmdi_base(technique) in _CMDI_BASE
    if vuln_class == VulnClass.PATH_TRAVERSAL:
        return technique in _PTRAV_TECHNIQUES
    return technique in _SSRF_TECHNIQUES


def _ordered(controls: Iterable[Control]) -> tuple[Control, ...]:
    found = set(controls)
    return tuple(control for control in _ORDER if control in found)


def _controls_for(vuln_class: VulnClass, technique: str, confirmed: frozenset[str]) -> tuple[Control, ...]:
    if vuln_class == VulnClass.COMMAND_INJECTION:
        return (_CMDI_BASE.get(_cmdi_base(technique), _CLASS_DEFAULT[vuln_class]),)
    if vuln_class == VulnClass.PATH_TRAVERSAL:
        is_write = technique.endswith("_write")
        if technique in _PTRAV_SYMLINK and not (confirmed & _PTRAV_DIRECT_OUTSIDE[is_write]):
            return (FS_01, FS_02)
        return (FS_01,)
    return (_CLASS_DEFAULT[vuln_class],)


def controls_by_technique(vuln_class: VulnClass, techniques: Iterable[str]) -> dict[str, tuple[Control, ...]]:
    """Controles de cada técnica confirmada en un mismo (tool, parámetro).
    Recibe todas las del grupo porque FS-02 depende de que NO se haya
    confirmado una salida directa en la misma dirección."""
    unique = list(dict.fromkeys(techniques))
    confirmed = frozenset(unique)
    return {technique: _ordered(_controls_for(vuln_class, technique, confirmed)) for technique in unique}


def group_controls(vuln_class: VulnClass, techniques: Iterable[str]) -> tuple[Control, ...]:
    """Unión de los controles de todas las técnicas del grupo."""
    by_technique = controls_by_technique(vuln_class, techniques)
    return _ordered(control for controls in by_technique.values() for control in controls)


def capability_controls(bypassable_filter: bool) -> tuple[Control, ...]:
    """Una capacidad de ejecución incumple EXEC-01; si además usa una lista
    negra eludible, EXEC-02 (exige allowlist). Nunca EXEC-03: en una
    capacidad todo funciona porque el parámetro ya ejecuta su valor."""
    return (EXEC_01, EXEC_02) if bypassable_filter else (EXEC_01,)


def rule_controls(vuln_class: VulnClass) -> tuple[Control, ...]:
    return _RULE_CONTROLS[vuln_class]


def serialize_controls(controls: Iterable[Control]) -> list[dict[str, str]]:
    return [control.as_dict() for control in controls]


def format_controls(controls: Iterable[Control]) -> str:
    return ", ".join(control.label() for control in controls)
