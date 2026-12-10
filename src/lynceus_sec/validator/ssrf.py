"""Genera y ejecuta intentos de SSRF sobre un caso, con receptor de canarios
en una red Docker interna.

Misma estructura que cmdi.py y ptrav.py en la forma pública (`build_attempts`,
`attempts_to_findings`, `validate_case`), pero el oráculo tiene dos partes:
el harness, dentro del contenedor del servidor, solo puede confirmar la carga
`file://` (igual que path traversal); la confirmación de las cargas de URL
depende del registro del receptor, que vive fuera del servidor analizado y
se lee aquí, en el host, después de que terminen los intentos.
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
    neutral_value,
    new_sandbox_container_name,
    prompt_attempts,
    record_coverage,
    record_discovery,
    string_params,
    subject_of,
    surface_kwargs,
)
from lynceus_sec.validator.payloads import build_ssrf_payloads
from lynceus_sec.validator.runner import (
    DEFAULT_ENTRY,
    DEFAULT_IMAGE,
    check_network_isolation,
    create_internal_network,
    kill_container,
    read_receiver_log,
    remove_network,
    run_harness,
    run_validate,
    run_validate_split,
    start_receiver,
    stop_receiver,
)

if TYPE_CHECKING:
    from lynceus_sec.validator.parallel import ParallelContext


def _secondary_arguments(tool: dict[str, Any], primary_arguments: dict[str, Any]) -> dict[str, Any]:
    """Para el segundo paso: reutiliza por nombre de parámetro TODOS los
    valores de la primera llamada (la carga y los neutros); si un parámetro
    de esta tool no apareció allí, un valor neutro propio."""
    schema = tool.get("input_schema", {})
    properties = schema.get("properties", {})
    required = schema.get("required", [])
    fixed = tool.get("fixed", {})
    arguments = {
        name: primary_arguments[name] if name in primary_arguments else neutral_value(properties[name], schema)
        for name in required
        if name in properties
    }
    # Los parámetros fijados de esta tool (`[run].fixed`) conservan su valor.
    arguments.update(fixed)
    return arguments


def build_attempts(tools: list[dict[str, Any]], receiver_name: str, receiver_ip: str) -> list[dict[str, Any]]:
    """Un intento por cada (parámetro de tipo string, carga) de cada tool.

    Cada intento es, en una sola sesión del servidor: la llamada con la carga
    a la tool objetivo, seguida de una llamada a cada una de las demás tools
    (segundo paso). El hallazgo siempre se atribuye a la tool y el parámetro
    que recibieron la carga, nunca a las tools del segundo paso.
    """
    attempts: list[dict[str, Any]] = []
    for tool in tools:
        other_tools = [other for other in tools if other["name"] != tool["name"]]
        for param in string_params(tool):
            for payload in build_ssrf_payloads(receiver_name, receiver_ip):
                primary_arguments = base_arguments(tool, skip=param)
                primary_arguments[param] = payload.value
                calls = [{"tool": tool["name"], "arguments": primary_arguments}]
                calls += [
                    {"tool": other["name"], "arguments": _secondary_arguments(other, primary_arguments)}
                    for other in other_tools
                ]
                attempts.append(
                    {
                        "id": uuid.uuid4().hex,
                        "tool": tool["name"],
                        "parameter": param,
                        "technique": payload.technique,
                        "payload": payload.value,
                        "token": payload.token,
                        "canary_path": payload.canary_path,
                        "canary_content": payload.canary_content,
                        "environment_markers": ENVIRONMENT_MARKERS,
                        "calls": calls,
                    }
                )
    return attempts


def _matching_log_entry(token: str, log_entries: list[dict[str, Any]]) -> dict[str, Any] | None:
    for entry in log_entries:
        if token in str(entry.get("path", "")):
            return entry
    return None


def attempts_to_findings(
    case_id: str,
    attempts: list[dict[str, Any]],
    results: list[dict[str, Any]],
    log_entries: list[dict[str, Any]] | None = None,
) -> tuple[list[Finding], list[dict[str, Any]]]:
    """Solo los intentos `confirmed` producen Findings; `inconclusive` aparte.

    Un token visto en el registro del receptor confirma el intento sin
    importar lo que haya devuelto el harness (el oráculo manda sobre
    cualquier error de herramienta posterior a la petición real). La
    evidencia de esa confirmación (método y ruta recibidos) la decide el
    servidor analizado: es texto no confiable, igual que `tool`/`parameter`.
    """
    log_entries = log_entries or []
    results_by_id = {result["id"]: result for result in results}
    findings: list[Finding] = []
    inconclusive: list[dict[str, Any]] = []

    for attempt in attempts:
        result = results_by_id.get(attempt["id"])
        status = result["status"] if result is not None else "inconclusive"
        detail = result.get("detail") if result is not None else "sin resultado del harness"
        evidence = None

        token = attempt.get("token")
        matched_entry = _matching_log_entry(token, log_entries) if token else None
        if matched_entry is not None:
            status, detail = "confirmed", "token visto en el registro del receptor"
            method = str(matched_entry.get("method", "?"))
            path = str(matched_entry.get("path", "?"))
            evidence = f"Petición {method} {path} recibida por el receptor"
        elif status == "confirmed":
            evidence = f"Contenido del canario leído en la respuesta: {attempt['canary_content']!r}"

        if status == "confirmed":
            findings.append(
                Finding(
                    case=case_id,
                    rule_id=f"ssrf-{attempt['technique']}",
                    vuln_class=VulnClass.SSRF,
                    tool=attempt["tool"],
                    surface=attempt.get("surface"),
                    severity="high",
                    message=(
                        f"SSRF confirmado en el parámetro {attempt['parameter']!r} "
                        f"de {subject_of(attempt)} ({attempt['technique']})"
                    ),
                    evidence=evidence,
                    validated=True,
                    parameter=attempt["parameter"],
                    technique=attempt["technique"],
                    payload=attempt["payload"],
                    reproduction=[
                        ReproductionCall(tool=c["tool"], arguments=c["arguments"], surface=c.get("surface"))
                        for c in attempt["calls"]
                    ],
                )
            )
        elif status == "inconclusive":
            inconclusive.append({**attempt, "status": status, "detail": detail})
        # not_confirmed: resultado negativo normal, ni Finding ni informe aparte

    return findings, inconclusive


def _all_attempts(tools: Any, receiver_name: str, receiver_ip: str, surfaces: tuple[str, ...]) -> list[dict[str, Any]]:
    """Intentos sobre las tools y/o los prompts descubiertos, según `surfaces`."""
    return (build_attempts(tools, receiver_name, receiver_ip) if "tools" in surfaces else []) + (
        prompt_attempts(build_attempts, tools, receiver_name, receiver_ip) if "prompts" in surfaces else []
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
) -> tuple[list[Finding], list[dict[str, Any]]]:
    """Con `jobs <= 1` (o sin `ctx`), exactamente el comportamiento de
    siempre. Con `jobs > 1`: el semáforo de `ctx` se adquiere antes de crear
    la red (y se libera al terminar, con éxito, error o interrupción), así
    que nunca hay más de `jobs` redes ni `jobs` receptores de SSRF vivos a
    la vez, con independencia de cuántos casos estén "arrancados". La red,
    el receptor, la comprobación de aislamiento y el descubrimiento pasan
    por el pool compartido de `ctx` (nunca uno aparte por caso); los
    intentos se reparten entre como mucho `jobs` contenedores de validación
    que comparten la misma red y el mismo receptor (ver `run_validate_split`
    y el token único por intento en `payloads.build_ssrf_payloads`)."""
    case_id = Path(case_dir).name

    if jobs <= 1 or ctx is None:
        network = create_internal_network()
        receiver_name: str | None = None
        discover_name = new_sandbox_container_name()
        validate_name = new_sandbox_container_name()
        try:
            # El receptor y la comprobación de aislamiento viven en la imagen del
            # sandbox siempre, nunca en la imagen objetivo pasada por `image`:
            # confirman la red, no analizan al servidor.
            check_network_isolation(network, image=DEFAULT_IMAGE)
            receiver_name, receiver_ip = start_receiver(network, image=DEFAULT_IMAGE)
            try:
                tools = run_harness(
                    case_dir, image=image, timeout=discover_timeout,
                    network=network, container_name=discover_name, entry=entry,
                    pythonpath=pythonpath, server_python=server_python, **surface_kwargs(surfaces), **run_kwargs(run_config),
                )
                record_discovery(tools, run_config)
                attempts = _all_attempts(tools, receiver_name, receiver_ip, surfaces)
                if not attempts:
                    return [], []

                results = run_validate(
                    case_dir, attempts, image=image, call_timeout=call_timeout,
                    network=network, container_name=validate_name, entry=entry,
                    pythonpath=pythonpath, server_python=server_python,
                    **run_kwargs(run_config),
                )
                log_entries = read_receiver_log(receiver_name)
                record_coverage(case_dir, attempts, results)
                return attempts_to_findings(case_id, attempts, results, log_entries)
            finally:
                # También ante KeyboardInterrupt: el contenedor del servidor
                # (descubrimiento o validación) se mata por nombre antes de
                # soltar el receptor y la red.
                kill_container(discover_name)
                kill_container(validate_name)
        finally:
            if receiver_name is not None:
                stop_receiver(receiver_name)
            remove_network(network)

    with ctx.semaphore:
        network = ctx.pool.submit(create_internal_network).result()
        ctx.active.add_network(network)
        receiver_name = None
        discover_name = new_sandbox_container_name()
        ctx.active.add_container(discover_name)
        try:
            ctx.pool.submit(check_network_isolation, network, image=DEFAULT_IMAGE).result()
            receiver_name, receiver_ip = ctx.pool.submit(start_receiver, network, image=DEFAULT_IMAGE).result()
            ctx.active.add_container(receiver_name)
            try:
                tools = ctx.pool.submit(
                    run_harness, case_dir, image=image, timeout=discover_timeout,
                    network=network, container_name=discover_name, entry=entry,
                    pythonpath=pythonpath, server_python=server_python, **surface_kwargs(surfaces), **run_kwargs(run_config),
                ).result()
                record_discovery(tools, run_config)
                attempts = _all_attempts(tools, receiver_name, receiver_ip, surfaces)
                if not attempts:
                    return [], []

                results = run_validate_split(
                    case_dir, attempts, jobs=jobs, ctx=ctx, image=image, call_timeout=call_timeout,
                    network=network, entry=entry, pythonpath=pythonpath, server_python=server_python,
                    **run_kwargs(run_config),
                )
                log_entries = read_receiver_log(receiver_name)
                record_coverage(case_dir, attempts, results)
                return attempts_to_findings(case_id, attempts, results, log_entries)
            finally:
                kill_container(discover_name)
        finally:
            ctx.active.discard_container(discover_name)
            if receiver_name is not None:
                ctx.active.discard_container(receiver_name)
                stop_receiver(receiver_name)
            remove_network(network)
            ctx.active.discard_network(network)
