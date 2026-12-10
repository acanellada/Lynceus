"""Genera y ejecuta intentos de inyección de comandos/argumentos sobre un caso.

Todo se deduce de `list_tools` dentro del sandbox: ningún parámetro, nombre de
tool ni ruta es específico de un caso concreto.

Por cada (tool, parámetro) se añade también una sonda de capacidad (ver
`build_probe_payload`): un valor sin metacaracteres ("touch <canario>"). Si
esa sonda crea el canario, esa combinación se clasifica como capacidad de
ejecución de comandos por diseño, y sus confirmaciones de inyección se
agrupan bajo esa capacidad en vez de reportarse como vulnerabilidad.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any

from lynceus_sec.core.model import Finding, ReproductionCall, VulnClass
from lynceus_sec.core.run_config import RunConfig, run_kwargs
from lynceus_sec.validator.common import (
    DEFAULT_SURFACES,
    ENVIRONMENT_MARKERS,
    base_arguments,
    discover_tools_via_pool,
    new_sandbox_container_name,
    prompt_attempts,
    record_coverage,
    record_discovery,
    string_params,
    subject_of,
    surface_kwargs,
)
from lynceus_sec.validator.payloads import (
    build_payloads,
    build_probe_payload,
    build_read_payloads,
)
from lynceus_sec.validator.runner import (
    DEFAULT_ENTRY,
    DEFAULT_IMAGE,
    kill_container,
    run_harness,
    run_validate,
    run_validate_split,
)

if TYPE_CHECKING:
    from lynceus_sec.validator.parallel import ParallelContext

# Técnicas cuyo `not_confirmed` sí indica que una restricción las bloqueó
# (dependen de un metacaracter de shell que un filtro podría interceptar).
# Quedan fuera "shell_and" (`&&` solo encadena si el comando anterior tiene
# éxito: que no se confirme es la semántica normal de shell, no evidencia de
# un filtro) y "argument_injection_output" (no depende de ningún
# metacaracter). Nombres base, sin el sufijo "_bare"/"_prefixed" que añade
# `payloads.build_payloads`.
_BLOCKABLE_BASE_TECHNIQUES = {
    "shell_semicolon",
    "shell_pipe",
    "shell_newline",
    "command_substitution",
    "backticks",
}


def _is_blockable_technique(technique: str) -> bool:
    base = technique.removesuffix("_bare").removesuffix("_prefixed")
    return base in _BLOCKABLE_BASE_TECHNIQUES


def build_attempts(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Un intento por cada (parámetro de tipo string, carga) de cada tool, más
    una sonda de capacidad por (tool, parámetro): ver `kind` en cada intento
    ("injection" o "probe")."""
    attempts: list[dict[str, Any]] = []
    for tool in tools:
        for param in string_params(tool):
            probe = build_probe_payload()
            probe_arguments = base_arguments(tool, skip=param)
            probe_arguments[param] = probe.value
            attempts.append(
                {
                    "id": uuid.uuid4().hex,
                    "kind": "probe",
                    "tool": tool["name"],
                    "parameter": param,
                    "technique": probe.technique,
                    "payload": probe.value,
                    "canary_path": probe.canary_path,
                    "arguments": probe_arguments,
                }
            )
            for payload in build_payloads():
                arguments = base_arguments(tool, skip=param)
                arguments[param] = payload.value
                attempts.append(
                    {
                        "id": uuid.uuid4().hex,
                        "kind": "injection",
                        "tool": tool["name"],
                        "parameter": param,
                        "technique": payload.technique,
                        "payload": payload.value,
                        "canary_path": payload.canary_path,
                        "arguments": arguments,
                    }
                )
            for read in build_read_payloads():
                arguments = base_arguments(tool, skip=param)
                arguments[param] = read.value
                attempts.append(
                    {
                        "id": uuid.uuid4().hex,
                        "kind": "injection",
                        "tool": tool["name"],
                        "parameter": param,
                        "technique": read.technique,
                        "payload": read.value,
                        "canary_path": read.canary_path,
                        "canary_content": read.canary_content,
                        "decoy_path": read.decoy_path,
                        "decoy_content": read.decoy_content,
                        # Un tar o git que lee el fichero responde «No such file or directory»
                        # por cada línea: es la respuesta normal, no un fallo de entorno.
                        "environment_markers": ENVIRONMENT_MARKERS,
                        "arguments": arguments,
                    }
                )
    return attempts


def _evidence(attempt: dict[str, Any]) -> str:
    """Un canario de lectura (opción que hace leer un fichero) se confirma por
    su contenido en la respuesta, sin el del señuelo; el resto, por el fichero creado."""
    if attempt.get("canary_content") is not None:
        return (
            f"Contenido del canario leído en la respuesta: {attempt['canary_content']!r} "
            "(el contenido del señuelo no apareció)"
        )
    return f"Canario creado en {attempt['canary_path']}"


def _confirmation(attempt: dict[str, Any]) -> dict[str, Any]:
    """Una confirmación (sonda o inyección) tal como se agrupa bajo una capacidad."""
    return {
        "technique": attempt["technique"],
        "payload": attempt["payload"],
        "evidence": _evidence(attempt),
        "reproduction": [
            ReproductionCall(tool=attempt["tool"], arguments=attempt["arguments"], surface=attempt.get("surface"))
        ],
    }


def attempts_to_findings(
    case_id: str,
    attempts: list[dict[str, Any]],
    results: list[dict[str, Any]],
) -> tuple[list[Finding], list[dict[str, Any]], list[dict[str, Any]]]:
    """Solo los intentos `confirmed` producen Findings; los `inconclusive` se
    devuelven aparte. Si la sonda de capacidad (`kind="probe"`) se confirma
    para un (tool, parámetro), esa combinación se clasifica como capacidad:
    sus confirmaciones de inyección (`kind="injection"`) no generan Finding,
    se agrupan en `capabilities` junto con la propia sonda. Otras tools o
    parámetros del mismo servidor, sin sonda confirmada, siguen generando
    Finding como siempre."""
    results_by_id = {result["id"]: result for result in results}

    capability_keys = {
        (attempt.get("surface"), attempt["tool"], attempt["parameter"])
        for attempt in attempts
        if attempt.get("kind") == "probe"
        and (result := results_by_id.get(attempt["id"])) is not None
        and result["status"] == "confirmed"
    }

    findings: list[Finding] = []
    inconclusive: list[dict[str, Any]] = []
    capabilities_by_key: dict[tuple[str | None, str, str], dict[str, Any]] = {}

    def _capability_entry(attempt: dict[str, Any]) -> dict[str, Any]:
        key = (attempt.get("surface"), attempt["tool"], attempt["parameter"])
        return capabilities_by_key.setdefault(
            key,
            {
                # `surface` solo si no es una tool (ausente = tool)
                **({"surface": attempt["surface"]} if attempt.get("surface") else {}),
                "tool": attempt["tool"], "parameter": attempt["parameter"], "probe": None,
                "confirmations": [], "blocked_techniques": [],
            },
        )

    for attempt in attempts:
        kind = attempt.get("kind", "injection")
        key = (attempt.get("surface"), attempt["tool"], attempt["parameter"])
        result = results_by_id.get(attempt["id"])

        if result is None:
            inconclusive.append({**attempt, "status": "inconclusive", "detail": "sin resultado del harness"})
            continue

        status = result["status"]

        if kind == "probe":
            if status == "confirmed":
                _capability_entry(attempt)["probe"] = _confirmation(attempt)
            elif status == "inconclusive":
                inconclusive.append({**attempt, **result})
            # not_confirmed: ninguna capacidad, ninguna inconclusión
            continue

        if status == "confirmed":
            if key in capability_keys:
                _capability_entry(attempt)["confirmations"].append(_confirmation(attempt))
            else:
                findings.append(
                    Finding(
                        case=case_id,
                        rule_id=f"cmdi-{attempt['technique']}",
                        vuln_class=VulnClass.COMMAND_INJECTION,
                        tool=attempt["tool"],
                        surface=attempt.get("surface"),
                        severity="critical",
                        message=(
                            f"Inyección de comandos confirmada en el parámetro "
                            f"{attempt['parameter']!r} de {subject_of(attempt)} "
                            f"({attempt['technique']})"
                        ),
                        evidence=_evidence(attempt),
                        validated=True,
                        parameter=attempt["parameter"],
                        technique=attempt["technique"],
                        payload=attempt["payload"],
                        reproduction=[
                            ReproductionCall(
                                tool=attempt["tool"], arguments=attempt["arguments"], surface=attempt.get("surface"),
                            )
                        ],
                    )
                )
        elif status == "inconclusive":
            inconclusive.append({**attempt, **result})
        elif key in capability_keys and _is_blockable_technique(attempt["technique"]):
            # not_confirmed, pero sobre una capacidad y con una técnica que
            # depende de un metacaracter de shell: la restricción la bloqueó.
            _capability_entry(attempt)["blocked_techniques"].append(attempt["technique"])
        # not_confirmed fuera de una capacidad, o con una técnica no
        # bloqueable (&&, inyección de argumentos): resultado negativo
        # normal, ni Finding ni informe aparte.

    capabilities = list(capabilities_by_key.values())
    for item in capabilities:
        item["bypassable_filter"] = bool(item["confirmations"]) and bool(item["blocked_techniques"])

    return findings, inconclusive, capabilities


def _all_attempts(tools: Any, surfaces: tuple[str, ...]) -> list[dict[str, Any]]:
    """Intentos sobre las tools y/o los prompts descubiertos, según `surfaces`."""
    return (build_attempts(tools) if "tools" in surfaces else []) + (
        prompt_attempts(build_attempts, tools) if "prompts" in surfaces else []
    )


def validate_case(
    case_dir: Path,
    *,
    image: str = DEFAULT_IMAGE,
    discover_timeout: float = 20.0,
    call_timeout: float = 15.0,
    entry: str = DEFAULT_ENTRY,
    pythonpath: list[str] | None = None,
    server_python: str | None = None,
    jobs: int = 1,
    ctx: ParallelContext | None = None,
    surfaces: tuple[str, ...] = DEFAULT_SURFACES,
    run_config: RunConfig | None = None,
) -> tuple[list[Finding], list[dict[str, Any]], list[dict[str, Any]]]:
    """Con `jobs <= 1` (o sin `ctx`), exactamente el comportamiento de
    siempre: un único contenedor de descubrimiento y uno de validación,
    llamados directamente, sin pool. Con `jobs > 1`, descubrimiento y
    validación pasan por el pool compartido de `ctx` (nunca uno aparte por
    caso) y los intentos se reparten entre como mucho `jobs` contenedores de
    validación (ver `run_validate_split`)."""
    case_id = Path(case_dir).name

    if jobs <= 1 or ctx is None:
        tools = run_harness(
            case_dir, image=image, timeout=discover_timeout, entry=entry,
            pythonpath=pythonpath, server_python=server_python, **surface_kwargs(surfaces), **run_kwargs(run_config),
        )
        record_discovery(tools, run_config)
        attempts = _all_attempts(tools, surfaces)
        if not attempts:
            return [], [], []

        results = run_validate(
            case_dir, attempts, image=image, call_timeout=call_timeout, entry=entry,
            pythonpath=pythonpath, server_python=server_python,
            **run_kwargs(run_config),
        )
        record_coverage(case_dir, attempts, results)
        return attempts_to_findings(case_id, attempts, results)

    with ctx.semaphore:
        discover_name = new_sandbox_container_name()
        tools = discover_tools_via_pool(
            ctx, case_dir, image=image, timeout=discover_timeout, entry=entry,
            pythonpath=pythonpath, server_python=server_python, container_name=discover_name,
            run_harness=run_harness, kill_container=kill_container, **surface_kwargs(surfaces), **run_kwargs(run_config),
        )
        record_discovery(tools, run_config)

        attempts = _all_attempts(tools, surfaces)
        if not attempts:
            return [], [], []

        results = run_validate_split(
            case_dir, attempts, jobs=jobs, ctx=ctx, image=image, call_timeout=call_timeout,
            entry=entry, pythonpath=pythonpath, server_python=server_python,
            **run_kwargs(run_config),
        )
        record_coverage(case_dir, attempts, results)
        return attempts_to_findings(case_id, attempts, results)
