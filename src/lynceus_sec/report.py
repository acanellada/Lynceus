"""Agregación de resultados compartida por los tres formatos de informe
(terminal, HTML, JSON): agrupa `Finding` en vulnerabilidades y expone los
nombres legibles de clase/gravedad. No depende de `rich` ni `typer`: cada
formato decide cómo escapar o sanear el texto que viene del servidor
analizado (`tool`, `parameter`, argumentos de reproducción, evidencia).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from lynceus_sec.core.model import Finding, ReproductionCall, VulnClass

CLASS_LABELS: dict[str, str] = {
    "command_injection": "Inyección de comandos",
    "path_traversal": "Path traversal",
    "ssrf": "SSRF",
}

SEVERITY_LABELS: dict[str, str] = {
    "critical": "Crítica",
    "high": "Alta",
}

SEVERITY_NOTE = "La gravedad se asigna por clase de vulnerabilidad; no es una puntuación CVSS."

SSRF_RECEIVER_NOTE = (
    "El receptor y su red son temporales: se crean para esta ejecución y se "
    "borran al terminar. Para reproducirlo, sustituye la URL del receptor "
    "por un receptor propio."
)

def summarize_positive_controls(
    positive_controls_by_class: dict[str, list[dict]],
) -> tuple[int, int, list[tuple[str, dict]]]:
    """(confirmados, total, [(clase, item) solo los confirmados]), en orden
    de aparición. Compartido por terminal y HTML: ambos muestran solo el
    resumen y los confirmados; el JSON sigue exponiendo el detalle completo
    (`positive_controls_by_class` tal cual)."""
    all_items = [(class_name, item) for class_name, items in positive_controls_by_class.items() for item in items]
    confirmed = [(class_name, item) for class_name, item in all_items if item.get("status") == "confirmed"]
    return len(confirmed), len(all_items), confirmed


def positive_control_summary_phrase(confirmed: int, total: int) -> str:
    """P.ej. "1 de 16 parámetros devuelve contenido dentro del límite": el
    plural de "parámetro(s)" depende del total, el verbo
    "devuelve"/"devuelven" del número de confirmados (no del total)."""
    total_word = "parámetro" if total == 1 else "parámetros"
    verb = "devuelve" if confirmed == 1 else "devuelven"
    return f"{confirmed} de {total} {total_word} {verb} contenido dentro del límite"


CAPABILITY_EXPLANATION = (
    "No es un fallo de implementación: la herramienta ejecuta comandos por "
    "diseño. Un agente manipulado podría usar esta capacidad para ejecutar "
    "comandos arbitrarios."
)

BYPASSABLE_FILTER_EXPLANATION = (
    "La herramienta intenta restringir los comandos, pero la restricción se "
    "puede saltar. Sigue sin contar como vulnerabilidad."
)


@dataclass
class FindingGroup:
    """Una vulnerabilidad: un (caso, herramienta, parámetro, clase), confirmada
    por una o más técnicas."""

    case: str
    tool: str
    parameter: str | None
    vuln_class: VulnClass
    severity: str
    findings: list[Finding] = field(default_factory=list)
    surface: str | None = None  # None = tool

    @property
    def techniques(self) -> list[str]:
        seen: list[str] = []
        for finding in self.findings:
            if finding.technique and finding.technique not in seen:
                seen.append(finding.technique)
        return seen


def group_findings(findings: list[Finding]) -> list[FindingGroup]:
    """Agrupa por (case, surface, tool, parameter, vuln_class), en orden de aparición.

    La clave usa `tool`/`parameter` tal cual (nunca interpretados): dos
    hallazgos solo caen en el mismo grupo si esos valores coinciden
    exactamente. `surface` es None para las tools: un prompt y una tool con
    el mismo nombre y parámetro son vulnerabilidades distintas.
    """
    groups: dict[tuple[str, str | None, str, str | None, VulnClass], FindingGroup] = {}
    order: list[tuple[str, str | None, str, str | None, VulnClass]] = []

    for finding in findings:
        key = (finding.case, finding.surface, finding.tool, finding.parameter, finding.vuln_class)
        if key not in groups:
            groups[key] = FindingGroup(
                case=finding.case, tool=finding.tool, parameter=finding.parameter,
                vuln_class=finding.vuln_class, severity=finding.severity, surface=finding.surface,
            )
            order.append(key)
        groups[key].findings.append(finding)

    return [groups[key] for key in order]


def surface_label(surface: str | None, name: Any) -> Any:
    """`name` tal cual para una tool; `prompt:name` para las demás superficies:
    así un prompt y una tool con el mismo nombre se distinguen a simple vista."""
    return f"{surface}:{name}" if surface else name


def format_call(call: ReproductionCall) -> str:
    args = ", ".join(f"{name}={value!r}" for name, value in call.arguments.items())
    return f"{surface_label(call.surface, call.tool)}({args})"


_TRUNCATION_REASONS = {
    "item_cap": "se alcanzó el tope de elementos",
    "page_cap": "se alcanzó el tope de páginas",
    "repeated_cursor": "el servidor repitió un cursor de paginación",
}


def discovery_error_text(item: dict[str, str]) -> str:
    """Aviso de una superficie pedida cuyo listado falló: no se pudo descubrir
    nada de ella, así que nada de ella se probó. Sin él parecería limpia."""
    return (
        f"No se pudo descubrir {item['surface']} ({item['message']}): "
        "esa superficie no se probó, el resultado es parcial."
    )


def discovery_warning_text(item: dict[str, str]) -> str:
    """Aviso de una superficie cuyo listado se cortó. Sin él, un scan parcial
    parecería limpio: lo que quedó fuera del listado no se probó."""
    reason = _TRUNCATION_REASONS.get(item["reason"], item["reason"])
    return (
        f"Descubrimiento truncado en {item['surface']} ({reason}): hay elementos sin probar, "
        "el resultado puede ser parcial."
    )


def build_run_info(run_config: Any, fixed_matches: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Lo que el informe dice de `--run-config` / `[run]`: qué se le pasó al
    servidor y, sobre todo, qué parámetros se fijaron (y por tanto NO se
    atacaron) y en qué tools/prompts. `fixed_matches` sale de
    `DiscoveryLog.fixed()`. Los valores son ficticios por construcción.
    `None` si no hay configuración: así el informe no cambia."""
    if run_config is None or run_config.is_empty:
        return None
    found = {(m["tool"], m["parameter"], m.get("surface")): m["matched"] for m in fixed_matches}
    fixed = []
    for item in run_config.fixed:
        matched = list(found.get(item.key, []))
        fixed.append(
            {
                "tool": item.tool, "parameter": item.parameter, "value": item.value,
                **({"surface": item.surface} if item.surface else {}),
                "wildcard": item.wildcard, "matched": matched, "applied": bool(matched),
            }
        )
    return {
        "server_args": list(run_config.args),
        "server_env": dict(run_config.env),
        "fixtures": [{"kind": f.kind, "path": f.path} for f in run_config.fixtures],
        "fixed_parameters": fixed,
    }


def run_info_lines(info: dict[str, Any]) -> list[str]:
    """Líneas legibles de `build_run_info` (terminal y HTML)."""
    lines: list[str] = []
    if info["server_args"]:
        lines.append("argumentos del servidor: " + " ".join(info["server_args"]))
    if info["server_env"]:
        lines.append("variables del servidor: " + ", ".join(f"{k}={v}" for k, v in info["server_env"].items()))
    for fixture in info["fixtures"]:
        lines.append(f"fixture: {fixture['kind']} en {fixture['path']}")
    for item in info["fixed_parameters"]:
        noun = "prompt" if item.get("surface") == "prompt" else "tool"
        where = f"TODAS las {noun}s (\"*\")" if item["wildcard"] else f"{noun} {item['tool']}"
        lines.append(f"parámetro fijado (no se ataca): {item['parameter']} = {item['value']!r} en {where}")
    return lines


_MAX_NAMES_SHOWN = 10


def run_info_warnings(info: dict[str, Any]) -> list[str]:
    """Avisos de `build_run_info`: un `*` (muchos parámetros sin probar) y
    entradas que no coincidieron con nada. Los nombres vienen del servidor
    analizado (no confiables): quien los muestre los sanea."""
    warnings: list[str] = []
    for item in info["fixed_parameters"]:
        noun = "prompt" if item.get("surface") == "prompt" else "tool"
        if not item["applied"]:
            warnings.append(
                f"El parámetro fijado {item['tool']}.{item['parameter']} no coincide con ninguna {noun} "
                "descubierta: no se aplicó (¿error de escritura?)."
            )
        elif item["wildcard"]:
            names = item["matched"]
            shown = ", ".join(names[:_MAX_NAMES_SHOWN]) + (f" y {len(names) - _MAX_NAMES_SHOWN} más" if len(names) > _MAX_NAMES_SHOWN else "")
            warnings.append(
                f'Parámetro fijado en TODAS las tools (tool = "*"): «{item["parameter"]}» no se ataca en '
                f"{len(names)} {noun}(s) ({shown}); ningún hallazgo sobre ese parámetro es posible."
            )
    if info["fixed_parameters"]:
        warnings.append("Los parámetros fijados no se prueban: «sin hallazgos» no los cubre.")
    return warnings


_COVERAGE_REASONS = {
    "shared_response": "la misma respuesta la dan varios parámetros de varias tools",
    "auth_vocabulary": "la respuesta habla de autenticación",
}


def coverage_text(item: dict[str, Any]) -> str:
    """Aviso de una tool o prompt con parámetros que no se ejercitaron (ver
    `validator/coverage.py`). No es un hallazgo: dice que «sin hallazgos» no cubre
    esos parámetros. Todo viene del servidor analizado: quien lo muestre lo sanea."""
    noun = "prompt" if item.get("surface") == "prompt" else "tool"
    reasons = "; ".join(_COVERAGE_REASONS.get(reason, reason) for reason in item.get("reasons", []))
    return (
        f"{noun} {item['tool']}: {', '.join(item['parameters'])}: sin evidencia de que el valor se procesara "
        f"({item['attempts']} intentos con la misma respuesta; {reasons}): «{item['response']}»"
    )


COVERAGE_NOTE = (
    "Un parámetro marcado recibió la misma respuesta en todos los intentos y nada indica que su valor se "
    "procesara (una puerta de autenticación, una dependencia que no está...): «sin hallazgos» no lo cubre. "
    "No es un hallazgo ni cambia el resultado del scan."
)


def format_calls(calls: list[ReproductionCall] | None) -> list[str]:
    """Una cadena por llamada: para reproducciones de varios pasos (p. ej. SSRF),
    cada llamada va en su propia línea en vez de todas unidas en una sola."""
    if not calls:
        return ["(no disponible)"]
    return [format_call(call) for call in calls]


def format_reproduction(calls: list[ReproductionCall] | None) -> str:
    return "; ".join(format_calls(calls))


def count_phrase(count: int, singular: str, plural: str) -> str:
    """Concordancia de número: "1 vulnerabilidad confirmada" frente a
    "2 vulnerabilidades confirmadas"."""
    return f"{count} {singular if count == 1 else plural}"
