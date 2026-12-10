"""Render de terminal para `lynceus`: panel ámbar, progreso por clase, tabla
de hallazgos y resumen final.

Todo texto que venga del servidor analizado (nombres de tool, mensajes,
evidencia) se trata como no confiable: se sanea (quita secuencias de escape
ANSI y caracteres de control) y se envuelve siempre en `rich.text.Text`, que
muestra el texto literal y nunca interpreta su contenido como markup de rich.
Nunca se interpola ese texto dentro de una cadena de markup.
"""

from __future__ import annotations

import os
import re
import sys
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import TypeVar

from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table
from rich.text import Text

from lynceus_sec.core.metrics import ClassMetrics
from lynceus_sec.core.model import Finding, VulnClass
from lynceus_sec.report import (
    BYPASSABLE_FILTER_EXPLANATION,
    CAPABILITY_EXPLANATION,
    CLASS_LABELS,
    COVERAGE_NOTE,
    SEVERITY_LABELS,
    SEVERITY_NOTE,
    SSRF_RECEIVER_NOTE,
    FindingGroup,
    count_phrase,
    coverage_text,
    discovery_error_text,
    discovery_warning_text,
    format_calls,
    group_findings,
    positive_control_summary_phrase,
    run_info_lines,
    run_info_warnings,
    summarize_positive_controls,
    surface_label,
)

AMBER = "#b9770e"
AMBER_BRIGHT = "#f0a500"
GOLD = "#d4a017"
RED = "#c62828"
YELLOW = "#f1c40f"
GREEN = "#2e7d32"

_ANSI_RE = re.compile(r"\x1b(?:\[[0-9;?]*[a-zA-Z]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-_])")
_CONTROL_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f]")


def sanitize_untrusted(text: str | None) -> str:
    """Quita secuencias de escape ANSI y caracteres de control de texto no confiable."""
    if not text:
        return ""
    text = _ANSI_RE.sub("", text)
    text = _CONTROL_RE.sub(" ", text)
    return text


def is_plain_mode(*, plain_flag: bool, stream=None) -> bool:
    if plain_flag:
        return True
    if os.environ.get("NO_COLOR") is not None:
        return True
    stream = stream if stream is not None else sys.stdout
    return not stream.isatty()


def make_console(*, plain: bool) -> Console:
    """En modo plano se desactiva también el markup de rich (los corchetes
    literales de etiquetas como "[OK]" no deben interpretarse como markup) y
    el ajuste de línea (`soft_wrap`), para que la salida sea estable para
    grep/CI en vez de depender del ancho de la terminal."""
    return Console(
        no_color=plain, highlight=False, emoji=not plain, markup=not plain,
        soft_wrap=plain, force_terminal=False if plain else None,
    )


def render_header(console: Console, *, version: str, plain: bool) -> None:
    if plain:
        console.print(f"LYNCEUS {version}")
        console.print("Validador de seguridad para servidores MCP")
        console.print()
        return

    title = Text()
    title.append("👁️  ", style=AMBER_BRIGHT)
    title.append("L Y N C E U S", style=f"bold {AMBER_BRIGHT}")
    title.append(f"  v{version}", style=GOLD)
    body = Text("Validador de seguridad para servidores MCP", style=GOLD)
    panel = Panel.fit(Text.assemble(title, "\n", body), border_style=AMBER, padding=(1, 4))
    console.print(panel)
    console.print()


def render_fs_root(console: Console, fs_root: str, *, plain: bool) -> None:
    """Línea informativa (solo cuando se valida path traversal) con el
    límite de sistema de ficheros usado: el `HOME` del servidor analizado y
    la referencia frente a la que se decide qué queda "fuera" en los
    canarios de lectura."""
    if plain:
        console.print(f"[fs-root] limite de sistema de ficheros: {fs_root}")
        return
    text = Text()
    text.append("📁 ", style=AMBER_BRIGHT)
    text.append("Límite de sistema de ficheros: ", style=f"bold {GOLD}")
    text.append(fs_root, style=GOLD)
    console.print(text)


def render_target_image(console: Console, *, image: str, image_id: str | None, plain: bool) -> None:
    """Imagen en la que corrió el servidor analizado (ver `cli_env.collect_environment_info`)."""
    id_display = image_id or "desconocido"
    if plain:
        console.print(f"[imagen-objetivo] {image} (id: {id_display})")
        return
    text = Text()
    text.append("🎯 ", style=AMBER_BRIGHT)
    text.append("Imagen objetivo: ", style=f"bold {GOLD}")
    text.append(image, style=GOLD)
    text.append(f" (id: {id_display})", style=GOLD)
    console.print(text)


def render_sandbox_status(console: Console, *, class_name: str, network: str, plain: bool) -> None:
    label = CLASS_LABELS.get(class_name, class_name)
    isolation = "red interna aislada (sin salida real)" if network != "none" else "sin red"
    if plain:
        console.print(f"[sandbox] {label}: {isolation}")
        return
    text = Text()
    text.append("🛡️  ", style=AMBER_BRIGHT)
    text.append(f"{label}: ", style=f"bold {AMBER_BRIGHT}")
    text.append(isolation, style=GOLD)
    console.print(text)


_T = TypeVar("_T")


def run_with_progress(
    console: Console,
    *,
    class_name: str,
    plain: bool,
    fn: Callable[[], _T],
) -> _T:
    """Ejecuta `fn` (una llamada bloqueante de validación) mostrando progreso por clase.

    `fn` se ejecuta en un hilo aparte porque es una llamada síncrona que
    bloquea en subprocess (docker run): el hilo principal solo necesita
    seguir vivo para refrescar la animación mientras se espera.
    """
    label = CLASS_LABELS.get(class_name, class_name)
    if plain:
        console.print(f"Ejecutando {label}...")
        result = fn()
        console.print(f"{label}: completado")
        return result

    with Progress(
        SpinnerColumn(style=AMBER_BRIGHT),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(style=AMBER, complete_style=AMBER_BRIGHT, pulse_style=GOLD),
        TimeElapsedColumn(),
        console=console,
        transient=False,
    ) as progress:
        task = progress.add_task(f"🧪 {label}", total=None)
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(fn)
            while not future.done():
                time.sleep(0.1)
            result = future.result()
        progress.update(task, total=1, completed=1)
    return result


def _findings_summary_table(groups: list[FindingGroup]) -> Table:
    """Una fila por vulnerabilidad: gravedad, herramienta, parámetro, clase y
    número de técnicas. Sin columna de reproducción/evidencia (eso va en el
    bloque a todo el ancho de abajo), así ninguna columna es tan estrecha
    como para partir una URL larga."""
    title = Text(
        f"🔍 {count_phrase(len(groups), 'vulnerabilidad confirmada', 'vulnerabilidades confirmadas')}",
        style=f"bold {AMBER_BRIGHT}",
    )
    table = Table(title=title, caption=SEVERITY_NOTE, border_style=AMBER, header_style=f"bold {GOLD}")
    table.add_column("Gravedad")
    table.add_column("Herramienta")
    table.add_column("Parámetro")
    table.add_column("Clase")
    table.add_column("Técnicas", justify="right")
    for group in groups:
        class_label = CLASS_LABELS.get(group.vuln_class.value, group.vuln_class.value)
        severity_label = SEVERITY_LABELS.get(group.severity, group.severity)
        table.add_row(
            Text(severity_label, style=f"bold {RED}"),
            Text(sanitize_untrusted(surface_label(group.surface, group.tool))),
            Text(sanitize_untrusted(group.parameter)),
            Text(class_label),
            Text(str(len(group.findings))),
        )
    return table


def _finding_detail_panel(index: int, group: FindingGroup) -> Panel:
    """Bloque a todo el ancho de una vulnerabilidad: cada técnica con su
    reproducción (una llamada por línea) y su evidencia."""
    class_label = CLASS_LABELS.get(group.vuln_class.value, group.vuln_class.value)
    severity_label = SEVERITY_LABELS.get(group.severity, group.severity)

    header = Text()
    header.append(f"Vulnerabilidad {index}", style=f"bold {AMBER_BRIGHT}")
    header.append(f" · {severity_label}", style=f"bold {RED}")
    header.append(" · ")
    header.append(sanitize_untrusted(surface_label(group.surface, group.tool)), style="bold")
    if group.parameter:
        header.append(f" (parámetro {sanitize_untrusted(group.parameter)})")
    header.append(f" · {class_label}", style=GOLD)

    body = Text()
    for finding in group.findings:
        technique = finding.technique or finding.rule_id
        body.append(f"• {sanitize_untrusted(technique)}\n", style=f"bold {GOLD}")
        for line in format_calls(finding.reproduction):
            body.append(f"    {sanitize_untrusted(line)}\n")
        body.append(f"    {sanitize_untrusted(finding.evidence)}\n")
    if group.vuln_class == VulnClass.SSRF:
        body.append(f"\n{SSRF_RECEIVER_NOTE}", style="italic")

    return Panel(Text.assemble(header, "\n\n", body), border_style=AMBER, padding=(1, 2))


def _render_findings_plain(console: Console, groups: list[FindingGroup]) -> None:
    console.print(f"{count_phrase(len(groups), 'vulnerabilidad confirmada', 'vulnerabilidades confirmadas')}:")
    console.print(f"  ({SEVERITY_NOTE})")
    for index, group in enumerate(groups, start=1):
        class_label = CLASS_LABELS.get(group.vuln_class.value, group.vuln_class.value)
        severity_label = SEVERITY_LABELS.get(group.severity, group.severity)
        console.print(
            f"  {index}. gravedad={severity_label} tool={sanitize_untrusted(surface_label(group.surface, group.tool))} "
            f"parametro={sanitize_untrusted(group.parameter)} clase={class_label} "
            f"tecnicas={len(group.findings)}"
        )

    console.print()
    console.print("Detalle:")
    for index, group in enumerate(groups, start=1):
        class_label = CLASS_LABELS.get(group.vuln_class.value, group.vuln_class.value)
        severity_label = SEVERITY_LABELS.get(group.severity, group.severity)
        console.print(
            f"  [{index}] tool={sanitize_untrusted(surface_label(group.surface, group.tool))} parametro={sanitize_untrusted(group.parameter)} "
            f"clase={class_label} gravedad={severity_label}"
        )
        for finding in group.findings:
            technique = finding.technique or finding.rule_id
            console.print(f"      tecnica={sanitize_untrusted(technique)}")
            for line in format_calls(finding.reproduction):
                console.print(f"        {sanitize_untrusted(line)}")
            console.print(f"        evidencia={sanitize_untrusted(finding.evidence)}")
        if group.vuln_class == VulnClass.SSRF:
            console.print(f"      nota={SSRF_RECEIVER_NOTE}")


def render_findings_table(console: Console, findings: list[Finding], *, plain: bool) -> None:
    groups = group_findings(findings)
    if not groups:
        return

    if plain:
        _render_findings_plain(console, groups)
        return

    console.print(_findings_summary_table(groups))
    console.print()
    for index, group in enumerate(groups, start=1):
        console.print(_finding_detail_panel(index, group))


def render_inconclusive(console: Console, inconclusive_by_class: dict[str, list[dict]], *, plain: bool) -> None:
    total = sum(len(items) for items in inconclusive_by_class.values())
    if total == 0:
        return
    if plain:
        console.print(f"{count_phrase(total, 'intento inconcluso', 'intentos inconclusos')}:")
        for class_name, items in inconclusive_by_class.items():
            class_label = CLASS_LABELS.get(class_name, class_name)
            for item in items:
                console.print(
                    f"  - clase={class_label} tool={sanitize_untrusted(surface_label(item.get('surface'), item.get('tool')))} "
                    f"parametro={sanitize_untrusted(item.get('parameter'))} "
                    f"tecnica={sanitize_untrusted(item.get('technique'))} "
                    f"detalle={sanitize_untrusted(str(item.get('detail') or item.get('status')))}"
                )
        return

    title = Text(
        f"⚠️  {count_phrase(total, 'intento inconcluso', 'intentos inconclusos')}", style=f"bold {YELLOW}"
    )
    table = Table(title=title, border_style=YELLOW, header_style=f"bold {GOLD}")
    table.add_column("Clase")
    table.add_column("Herramienta")
    table.add_column("Parámetro")
    table.add_column("Técnica")
    table.add_column("Detalle", overflow="fold")
    for class_name, items in inconclusive_by_class.items():
        class_label = CLASS_LABELS.get(class_name, class_name)
        for item in items:
            table.add_row(
                Text(class_label),
                Text(sanitize_untrusted(str(surface_label(item.get("surface"), item.get("tool"))))),
                Text(sanitize_untrusted(str(item.get("parameter")))),
                Text(sanitize_untrusted(str(item.get("technique")))),
                Text(sanitize_untrusted(str(item.get("detail") or item.get("status")))),
            )
    console.print(table)


def render_positive_controls(console: Console, positive_controls_by_class: dict[str, list[dict]], *, plain: bool) -> None:
    """Control positivo informativo de path traversal: ¿puede la misma
    tool/parámetro leer siquiera un fichero normal dentro del límite? Se
    muestra solo un resumen (cuántos de cuántos lo confirman) y la lista de
    los confirmados; no cambia la clasificación de ninguna vulnerabilidad ni
    el resumen final. El detalle completo (también los no confirmados) solo
    va al JSON."""
    confirmed_count, total, confirmed_items = summarize_positive_controls(positive_controls_by_class)
    if total == 0:
        return
    phrase = positive_control_summary_phrase(confirmed_count, total)
    if plain:
        console.print(f"{phrase} (informativo):")
        for class_name, item in confirmed_items:
            class_label = CLASS_LABELS.get(class_name, class_name)
            console.print(
                f"  - clase={class_label} tool={sanitize_untrusted(surface_label(item.get('surface'), item.get('tool')))} "
                f"parametro={sanitize_untrusted(item.get('parameter'))}"
            )
        return

    title = Text(f"🧭 {phrase} (informativo)", style=f"bold {GOLD}")
    if not confirmed_items:
        console.print(title)
        return
    table = Table(title=title, border_style=GOLD, header_style=f"bold {GOLD}")
    table.add_column("Clase")
    table.add_column("Herramienta")
    table.add_column("Parámetro")
    for class_name, item in confirmed_items:
        class_label = CLASS_LABELS.get(class_name, class_name)
        table.add_row(
            Text(class_label),
            Text(sanitize_untrusted(str(surface_label(item.get("surface"), item.get("tool"))))),
            Text(sanitize_untrusted(str(item.get("parameter")))),
        )
    console.print(table)


def _capability_detail_panel(index: int, class_name: str, item: dict) -> Panel:
    """Bloque a todo el ancho de una capacidad: la sonda que la detectó y
    cada técnica de inyección agrupada bajo ella, con reproducción."""
    class_label = CLASS_LABELS.get(class_name, class_name)

    header = Text()
    header.append(f"Capacidad {index}", style=f"bold {GOLD}")
    header.append(" · ")
    header.append(sanitize_untrusted(surface_label(item.get("surface"), item.get("tool"))), style="bold")
    if item.get("parameter"):
        header.append(f" (parámetro {sanitize_untrusted(item['parameter'])})")
    header.append(f" · {class_label}", style=GOLD)

    body = Text()
    probe = item.get("probe")
    if probe:
        body.append("• sonda: ", style=f"bold {GOLD}")
        body.append(f"{sanitize_untrusted(probe.get('payload'))}\n")
        for line in format_calls(probe.get("reproduction")):
            body.append(f"    {sanitize_untrusted(line)}\n")
        body.append(f"    {sanitize_untrusted(probe.get('evidence'))}\n")
    for confirmation in item.get("confirmations", []):
        body.append(f"• {sanitize_untrusted(confirmation.get('technique'))}\n", style=f"bold {GOLD}")
        for line in format_calls(confirmation.get("reproduction")):
            body.append(f"    {sanitize_untrusted(line)}\n")
        body.append(f"    {sanitize_untrusted(confirmation.get('evidence'))}\n")

    if item.get("bypassable_filter"):
        eluding = ", ".join(
            sanitize_untrusted(c.get("technique")) for c in item.get("confirmations", [])
        )
        blocking = ", ".join(sanitize_untrusted(t) for t in item.get("blocked_techniques", []))
        body.append(f"\n⚠️  Filtro eludible: eluden [{eluding}]; bloquea [{blocking}]\n", style=f"bold {YELLOW}")
        body.append(f"{BYPASSABLE_FILTER_EXPLANATION}", style="italic")
    else:
        body.append(f"\n{CAPABILITY_EXPLANATION}", style="italic")

    return Panel(Text.assemble(header, "\n\n", body), border_style=GOLD, padding=(1, 2))


def render_capabilities(console: Console, capabilities_by_class: dict[str, list[dict]], *, plain: bool) -> None:
    """Capacidades de ejecución de comandos por diseño (ver sonda en cmdi.py):
    no son vulnerabilidades, no cambian el código de salida; se muestran
    aparte, con su reproducción y la explicación de por qué importan."""
    total = sum(len(items) for items in capabilities_by_class.values())
    if total == 0:
        return

    if plain:
        console.print(f"{count_phrase(total, 'capacidad detectada', 'capacidades detectadas')}:")
        console.print(f"  ({CAPABILITY_EXPLANATION})")
        for class_name, items in capabilities_by_class.items():
            class_label = CLASS_LABELS.get(class_name, class_name)
            for item in items:
                console.print(
                    f"  - clase={class_label} tool={sanitize_untrusted(surface_label(item.get('surface'), item.get('tool')))} "
                    f"parametro={sanitize_untrusted(item.get('parameter'))}"
                )
                probe = item.get("probe")
                if probe:
                    for line in format_calls(probe.get("reproduction")):
                        console.print(f"      sonda: {sanitize_untrusted(line)}")
                for confirmation in item.get("confirmations", []):
                    console.print(f"      tecnica={sanitize_untrusted(confirmation.get('technique'))}")
                    for line in format_calls(confirmation.get("reproduction")):
                        console.print(f"        {sanitize_untrusted(line)}")
                if item.get("bypassable_filter"):
                    eluding = ",".join(
                        sanitize_untrusted(c.get("technique")) for c in item.get("confirmations", [])
                    )
                    blocking = ",".join(sanitize_untrusted(t) for t in item.get("blocked_techniques", []))
                    console.print(f"      filtro_eludible eluden={eluding} bloquea={blocking}")
        return

    title = Text(f"🧰 {count_phrase(total, 'capacidad detectada', 'capacidades detectadas')}", style=f"bold {GOLD}")
    table = Table(title=title, caption=CAPABILITY_EXPLANATION, border_style=GOLD, header_style=f"bold {GOLD}")
    table.add_column("Clase")
    table.add_column("Herramienta")
    table.add_column("Parámetro")
    table.add_column("Confirmaciones", justify="right")
    table.add_column("Filtro")

    panels: list[Panel] = []
    index = 0
    for class_name, items in capabilities_by_class.items():
        class_label = CLASS_LABELS.get(class_name, class_name)
        for item in items:
            index += 1
            filter_label = Text("eludible", style=f"bold {YELLOW}") if item.get("bypassable_filter") else Text("")
            table.add_row(
                Text(class_label),
                Text(sanitize_untrusted(surface_label(item.get("surface"), item.get("tool")))),
                Text(sanitize_untrusted(item.get("parameter"))),
                Text(str(len(item.get("confirmations", [])))),
                filter_label,
            )
            panels.append(_capability_detail_panel(index, class_name, item))

    console.print(table)
    console.print()
    for panel in panels:
        console.print(panel)


@dataclass
class ScanSummary:
    vulnerabilities: int
    techniques: int
    inconclusive: int
    elapsed_seconds: float


def render_summary(console: Console, summary: ScanSummary, *, plain: bool) -> None:
    vuln_phrase = count_phrase(summary.vulnerabilities, "vulnerabilidad confirmada", "vulnerabilidades confirmadas")
    techniques_phrase = count_phrase(summary.techniques, "técnica", "técnicas")
    inconclusive_phrase = count_phrase(summary.inconclusive, "inconcluso", "inconclusos")
    vuln_text = f"{vuln_phrase} ({techniques_phrase})"

    if plain:
        status = "FAIL" if summary.vulnerabilities else ("WARN" if summary.inconclusive else "OK")
        console.print(f"[{status}] {vuln_text}, {inconclusive_phrase} tiempo={summary.elapsed_seconds:.1f}s")
        return

    if summary.vulnerabilities:
        icon, style = "❌", RED
    elif summary.inconclusive:
        icon, style = "⚠️ ", YELLOW
    else:
        icon, style = "✅", GREEN

    text = Text()
    text.append(f"{icon} ", style=f"bold {style}")
    text.append(f"{vuln_text}, ", style=f"bold {style}")
    text.append(f"{inconclusive_phrase}, ", style=style)
    text.append(f"{summary.elapsed_seconds:.1f}s totales", style=style)
    console.print(Panel(text, border_style=style, padding=(0, 2)))


def _fn_text(label: str, metrics: ClassMetrics, fn_with_inconclusive: dict[str, int] | None) -> str:
    """Los FN, con cuántos de ellos tuvieron algún intento inconcluso (solo si
    hay alguno). Es lo único que el dato permite afirmar: no cuántos intentos
    fueron inconclusos frente a no confirmados, así que no se dice que el FN
    sea "por entorno", solo que no se puede descartar que lo sea."""
    count = (fn_with_inconclusive or {}).get(label, 0)
    if count > 0:
        return f"{metrics.fn} ({count} con intentos inconclusos)"
    return str(metrics.fn)


def render_metrics_table(
    console: Console,
    rows: list[tuple[str, ClassMetrics]],
    *,
    plain: bool,
    fn_with_inconclusive: dict[str, int] | None = None,
) -> None:
    """`rows` ya incluye la fila "Global" (calculada por el llamador con `core.metrics`).

    `fn_with_inconclusive`, por etiqueta de fila, es cuántos de sus FN tuvieron
    intentos inconclusos (ver `BenchResult.missed_due_to_inconclusive`): solo
    cambia cómo se muestra la columna FN, nunca los valores de las métricas."""
    if plain:
        for label, metrics in rows:
            console.print(
                f"{label}: tp={metrics.tp} fp={metrics.fp} fn={_fn_text(label, metrics, fn_with_inconclusive)} "
                f"precision={metrics.precision} recall={metrics.recall}"
            )
        return

    title = Text("🧪 Métricas de la validación dinámica", style=f"bold {AMBER_BRIGHT}")
    table = Table(title=title, border_style=AMBER, header_style=f"bold {GOLD}")
    table.add_column("Clase")
    table.add_column("TP", justify="right")
    table.add_column("FP", justify="right")
    table.add_column("FN", justify="right")
    table.add_column("Precisión", justify="right")
    table.add_column("Recall", justify="right")
    for label, metrics in rows:
        style = f"bold {AMBER_BRIGHT}" if label == "Global" else ""
        precision = "—" if metrics.precision is None else f"{metrics.precision:.2f}"
        recall = "—" if metrics.recall is None else f"{metrics.recall:.2f}"
        table.add_row(
            Text(label, style=style),
            Text(str(metrics.tp), style=style),
            Text(str(metrics.fp), style=style),
            Text(_fn_text(label, metrics, fn_with_inconclusive), style=style),
            Text(precision, style=style),
            Text(recall, style=style),
        )
    console.print(table)


def _key_label(key: tuple[str, ...]) -> str:
    """`tool/parametro` (con `prompt:` delante si es un prompt) de una clave de `expected`."""
    tool, parameter, *surface = key
    return f"{sanitize_untrusted(surface_label(surface[0] if surface else None, tool))}/{sanitize_untrusted(parameter)}"


def _real_result_label(result) -> str:
    if result.error:
        return "ERROR"
    if result.fp and result.fn:
        return "FP+FN"
    if result.fp:
        return "FP"
    if result.fn:
        return "FN"
    return "OK"


def _out_of_scope_suffix(result) -> str:
    """` fuera_de_alcance=tool/param (motivo)` por versión; vacío si no hay."""
    entries = getattr(result, "out_of_scope", None)
    if not entries:
        return ""
    return " fuera_de_alcance=" + "; ".join(
        f"{_key_label(key)} ({sanitize_untrusted(reason)})" for key, reason in entries
    )


def render_out_of_scope(console: Console, out_of_scope: list, *, plain: bool) -> None:
    """El contador junto al `Global` de la suite real: cuántas entradas de
    `expected` están fuera de alcance (el aviso las nombra, ningún oráculo actual
    las ve), para que el recall no parezca más completo de lo que es. Si Lynceus
    llegó a confirmar alguna, un aviso aparte con su reproducción. `out_of_scope`
    es `RealBenchResult.out_of_scope`: `(versión, clave, motivo)`."""
    if not out_of_scope:
        return
    names = ", ".join(dict.fromkeys(_key_label(key) for _result, key, _reason in out_of_scope))
    counter = f"fuera de alcance: {len(out_of_scope)} ({names})"
    confirmed = [
        (result, key, reason) for result, key, reason in out_of_scope if key in result.out_of_scope_confirmed
    ]
    warnings: list[str] = []
    for result, key, reason in confirmed:
        warnings.append(
            f"[real] AVISO: {_key_label(key)} (versión {sanitize_untrusted(result.label)}, "
            f"cve={sanitize_untrusted(result.cve) or '-'}) estaba fuera de alcance («{sanitize_untrusted(reason)}») "
            "y Lynceus lo ha confirmado: pásalo a `expected` (sin `out_of_scope`)."
        )
        for finding in result.findings:
            if (finding.tool, finding.parameter) == key[:2] and finding_surface_matches(finding, key):
                for call in format_calls(finding.reproduction):
                    warnings.append(f"    reproduccion={sanitize_untrusted(call)}")
                break
    if plain:
        console.print(counter)
        for line in warnings:
            console.print(line)
        return
    console.print(Text(f"🚧 {counter}", style=f"bold {YELLOW}"))
    if warnings:
        console.print(Panel(Text("\n".join(warnings)), title=Text("⚠️  Fuera de alcance, confirmado", style=f"bold {YELLOW}"), border_style=YELLOW))


def finding_surface_matches(finding, key: tuple[str, ...]) -> bool:
    """¿El hallazgo es de la superficie de `key` (`(tool, parameter[, surface])`)?"""
    return finding.surface == (key[2] if len(key) > 2 else None)


def render_real_versions_table(console: Console, results: list, *, plain: bool) -> None:
    """Una fila por versión de cada manifiesto real (`validator.real_bench`):
    CVE, versión, imagen `lynceus-target` usada, hallazgos esperados y
    obtenidos (por `(tool, parameter)`) y el veredicto. `tool`/`parameter`
    vienen de `list_tools` del servidor analizado: no confiables, se sanean."""
    if not results:
        return

    def _pairs(pairs: list[tuple[str, ...]]) -> str:
        """Deduplica antes de mostrar: una vulnerabilidad real con varias
        técnicas confirmadas aporta el mismo `(tool, parameter)` una vez por
        técnica, pero aquí solo importa qué combinaciones se encontraron."""
        if not pairs:
            return "—" if not plain else "-"
        deduped = dict.fromkeys(pairs)
        return ", ".join(
            f"{sanitize_untrusted(surface_label(surface[0] if surface else None, tool))}/{sanitize_untrusted(parameter)}"
            for tool, parameter, *surface in deduped
        )

    if plain:
        console.print("[real] resultados por versión:")
        for result in results:
            console.print(
                f"  cve={sanitize_untrusted(result.cve) or '-'} version={sanitize_untrusted(result.label)} "
                f"imagen={result.image_tag or '-'} esperado={_pairs(result.expected)} "
                f"obtenido={_pairs(result.found)} resultado={_real_result_label(result)}"
                + (f" error={sanitize_untrusted(result.error)}" if result.error else "")
                + _out_of_scope_suffix(result)
            )
        return

    title = Text("🧬 Servidores reales por versión", style=f"bold {AMBER_BRIGHT}")
    table = Table(title=title, border_style=AMBER, header_style=f"bold {GOLD}")
    table.add_column("CVE")
    table.add_column("Versión")
    table.add_column("Imagen")
    table.add_column("Esperado")
    table.add_column("Obtenido")
    show_out_of_scope = any(getattr(result, "out_of_scope", None) for result in results)
    if show_out_of_scope:
        table.add_column("Fuera de alcance")
    table.add_column("Resultado")
    for result in results:
        label = _real_result_label(result)
        style = GREEN if label == "OK" else RED
        cells = [
            Text(sanitize_untrusted(result.cve) or "—"),
            Text(sanitize_untrusted(result.label)),
            Text(result.image_tag or "—"),
            Text(_pairs(result.expected)),
            Text(_pairs(result.found)),
        ]
        if show_out_of_scope:
            cells.append(Text(", ".join(_key_label(key) for key, _reason in getattr(result, "out_of_scope", [])) or "—"))
        cells.append(Text(label, style=f"bold {style}"))
        table.add_row(*cells)
    console.print(table)


def render_errored_versions(console: Console, errored: list, *, plain: bool) -> None:
    """Versiones reales (`lynceus bench --suite real`) que no llegaron a
    construirse o escanearse: un error de entorno (clonado, build o scan),
    nunca un hallazgo. Se excluyen de TP/FP/FN —no se puede saber qué habría
    encontrado Lynceus— y se listan aparte para que no se confundan con un
    resultado limpio (`ver cli._run_real_bench`, que además sale con código
    de error si esta lista no está vacía)."""
    if not errored:
        return

    phrase = count_phrase(
        len(errored), "versión con error, excluida de las métricas", "versiones con error, excluidas de las métricas",
    )
    if plain:
        console.print(f"{phrase}:")
        for result in errored:
            console.print(
                f"  cve={sanitize_untrusted(result.cve) or '-'} version={sanitize_untrusted(result.label)} "
                f"error={sanitize_untrusted(result.error)}"
            )
        return

    title = Text(f"🛑 {phrase}", style=f"bold {RED}")
    table = Table(title=title, border_style=RED, header_style=f"bold {GOLD}")
    table.add_column("CVE")
    table.add_column("Versión")
    table.add_column("Error", overflow="fold")
    for result in errored:
        table.add_row(
            Text(sanitize_untrusted(result.cve) or "—"),
            Text(sanitize_untrusted(result.label)),
            Text(sanitize_untrusted(result.error)),
        )
    console.print(table)


def render_inconclusive_counts(
    console: Console,
    *,
    by_class: dict[str, int],
    by_case: dict[str, int],
    plain: bool,
) -> None:
    """Número de intentos inconclusos por clase y por caso, para `lynceus
    bench` en cualquiera de las dos suites (`--suite current`/`--suite real`).
    Distinto de `render_inconclusive` (que es de `scan` y muestra el detalle
    técnica a técnica): aquí solo el recuento."""
    total = sum(by_class.values())
    if total == 0:
        return

    if plain:
        console.print(f"{count_phrase(total, 'intento inconcluso', 'intentos inconclusos')}:")
        for class_name, count in by_class.items():
            console.print(f"  clase={CLASS_LABELS.get(class_name, class_name)} inconclusos={count}")
        for case_id, count in by_case.items():
            console.print(f"  caso={sanitize_untrusted(case_id)} inconclusos={count}")
        return

    title = Text(f"⚠️  {count_phrase(total, 'intento inconcluso', 'intentos inconclusos')}", style=f"bold {YELLOW}")
    console.print(title)

    by_class_table = Table(title=Text("Por clase", style=f"bold {GOLD}"), border_style=YELLOW, header_style=f"bold {GOLD}")
    by_class_table.add_column("Clase")
    by_class_table.add_column("Inconclusos", justify="right")
    for class_name, count in by_class.items():
        by_class_table.add_row(Text(CLASS_LABELS.get(class_name, class_name)), Text(str(count)))
    console.print(by_class_table)

    by_case_table = Table(title=Text("Por caso", style=f"bold {GOLD}"), border_style=YELLOW, header_style=f"bold {GOLD}")
    by_case_table.add_column("Caso")
    by_case_table.add_column("Inconclusos", justify="right")
    for case_id, count in by_case.items():
        by_case_table.add_row(Text(sanitize_untrusted(case_id)), Text(str(count)))
    console.print(by_case_table)


def render_clean_images(console: Console, images: list, *, plain: bool) -> None:
    """Imágenes `lynceus-target:*` locales (`validator.clean.list_target_images`),
    con su tamaño tal cual lo reporta `docker images`."""
    if not images:
        if plain:
            console.print("[clean] ninguna imagen lynceus-target:* local.")
        else:
            console.print(Text("🧹 Ninguna imagen lynceus-target:* local.", style=GOLD))
        return

    phrase = count_phrase(len(images), "imagen lynceus-target local", "imágenes lynceus-target locales")
    if plain:
        console.print(f"{phrase}:")
        for image in images:
            console.print(f"  {sanitize_untrusted(image.tag)}  {sanitize_untrusted(image.size)}")
        return

    title = Text(f"🧹 {phrase}", style=f"bold {GOLD}")
    table = Table(title=title, border_style=GOLD, header_style=f"bold {GOLD}")
    table.add_column("Etiqueta")
    table.add_column("Tamaño")
    for image in images:
        table.add_row(Text(sanitize_untrusted(image.tag)), Text(sanitize_untrusted(image.size)))
    console.print(table)


def render_clean_plan(
    console: Console,
    *,
    to_remove: list[str],
    kept: list[str],
    cache_path,
    plain: bool,
) -> None:
    """Qué se va a borrar y qué se va a conservar, mostrado antes de
    ejecutar ningún borrado (`validator.clean.remove_images`/`remove_cache_dir`)."""
    if plain:
        for tag in to_remove:
            console.print(f"[a-borrar] {sanitize_untrusted(tag)}")
        for tag in kept:
            console.print(f"[a-conservar] {sanitize_untrusted(tag)}")
        if cache_path is not None:
            console.print(f"[a-borrar] caché de build: {cache_path}")
        return

    for tag in to_remove:
        console.print(Text(f"🗑️  A borrar: {sanitize_untrusted(tag)}", style=RED))
    for tag in kept:
        console.print(Text(f"🔒 A conservar: {sanitize_untrusted(tag)}", style=GOLD))
    if cache_path is not None:
        console.print(Text(f"🗑️  A borrar: caché de build en {cache_path}", style=RED))


def render_clean_result(
    console: Console,
    *,
    removed: list[str],
    kept: list[str],
    failed: list[str],
    cache_path,
    plain: bool,
) -> None:
    """Resultado de `lynceus clean --yes`: imágenes borradas/conservadas/que
    fallaron, y si la caché de build se borró."""
    if plain:
        for tag in removed:
            console.print(f"[borrada] {sanitize_untrusted(tag)}")
        for tag in kept:
            console.print(f"[conservada] {sanitize_untrusted(tag)}")
        for tag in failed:
            console.print(f"[error] no se pudo borrar {sanitize_untrusted(tag)}")
        if cache_path is not None:
            console.print(f"[cache] borrada: {cache_path}")
        else:
            console.print("[cache] no existía, nada que borrar")
        return

    for tag in removed:
        console.print(Text(f"🗑️  Borrada: {sanitize_untrusted(tag)}", style=GREEN))
    for tag in kept:
        console.print(Text(f"🔒 Conservada: {sanitize_untrusted(tag)}", style=GOLD))
    for tag in failed:
        console.print(Text(f"⚠️  No se pudo borrar: {sanitize_untrusted(tag)}", style=RED))
    if cache_path is not None:
        console.print(Text(f"🧹 Caché de build borrada: {cache_path}", style=GOLD))
    else:
        console.print(Text("🧹 Caché de build: no existía, nada que borrar.", style=GOLD))


def render_build_result(console: Console, result, *, plain: bool) -> None:
    """Resultado de `lynceus build`: etiqueta de la imagen, fichero resuelto
    y versión fijada de cada paquete. `result` viene de `validator.build`."""
    if plain:
        console.print(f"[tag] {result.tag}")
        console.print(f"[resuelto] {result.resolved_path}")
        if result.skipped_image_build:
            console.print("[build] la imagen ya existía, no se reconstruye")
        for warning in result.warnings:
            console.print(f"[aviso] {sanitize_untrusted(warning)}")
        for name, ver in result.versions:
            console.print(f"  {sanitize_untrusted(name)}=={sanitize_untrusted(ver)}")
        return

    title = Text(f"📦 Imagen objetivo: {result.tag}", style=f"bold {AMBER_BRIGHT}")
    table = Table(title=title, border_style=AMBER, header_style=f"bold {GOLD}")
    table.add_column("Paquete")
    table.add_column("Versión")
    for name, ver in result.versions:
        table.add_row(Text(sanitize_untrusted(name)), Text(sanitize_untrusted(ver)))
    console.print(table)
    console.print()

    note = Text()
    note.append("📄 ", style=AMBER_BRIGHT)
    note.append("Fichero resuelto: ", style=f"bold {GOLD}")
    note.append(str(result.resolved_path), style=GOLD)
    console.print(note)

    if result.skipped_image_build:
        console.print(Text("La imagen ya existía; no se reconstruye.", style=GOLD))

    for warning in result.warnings:
        warning_text = Text()
        warning_text.append("⚠️  ", style=f"bold {AMBER_BRIGHT}")
        warning_text.append(sanitize_untrusted(warning), style=GOLD)
        console.print(warning_text)


def render_report_paths(
    console: Console, *, json_path: str | None, report_path: str | None, plain: bool, sarif_path: str | None = None,
) -> None:
    for label, path in (("JSON", json_path), ("HTML", report_path), ("SARIF", sarif_path)):
        if path is None:
            continue
        if plain:
            console.print(f"[{label}] {path}")
        else:
            text = Text()
            text.append("📄 ", style=AMBER_BRIGHT)
            text.append(f"Informe {label}: ", style=f"bold {GOLD}")
            text.append(path, style=GOLD)
            console.print(text)


def render_discovery_truncated(
    console: Console, items: list[dict[str, str]], *, plain: bool, errors: list[dict[str, str]] | None = None,
) -> None:
    """Aviso visible cuando algún listado (tools, prompts...) se truncó o falló:
    sin él, un scan parcial parecería limpio. No imprime nada si no hay ni
    truncados ni errores."""
    texts = [discovery_warning_text(item) for item in items] + [discovery_error_text(e) for e in errors or []]
    if not texts:
        return
    if plain:
        for text in texts:
            console.print(f"AVISO: {sanitize_untrusted(text)}")
        return
    body = Text("\n".join(sanitize_untrusted(text) for text in texts))
    console.print(Panel(body, title=Text("⚠️  Escaneo parcial", style=f"bold {YELLOW}"), border_style=YELLOW))


def render_run_config(console: Console, info: dict | None, *, plain: bool) -> None:
    """Qué se le pasó al servidor (`--run-config`) y, destacado, qué parámetros
    se fijaron y por tanto no se atacaron. Sin configuración no imprime nada."""
    if not info:
        return
    lines = [sanitize_untrusted(line) for line in run_info_lines(info)]
    warnings = [sanitize_untrusted(text) for text in run_info_warnings(info)]
    if plain:
        console.print("Configuración de ejecución del servidor (--run-config):")
        for line in lines:
            console.print(f"  {line}")
        for text in warnings:
            console.print(f"AVISO: {text}")
        return
    console.print(Panel(Text("\n".join(lines)), title=Text("⚙️  Configuración de ejecución", style=f"bold {GOLD}"), border_style=GOLD))
    if warnings:
        console.print(Panel(Text("\n".join(warnings)), title=Text("⚠️  Parámetros sin probar", style=f"bold {YELLOW}"), border_style=YELLOW))


_COVERAGE_LINES_SHOWN = 15


def render_coverage(console: Console, items: list[dict] | None, *, plain: bool) -> None:
    """Las tools y prompts con parámetros que no se ejercitaron: una línea por tool
    (hasta `_COVERAGE_LINES_SHOWN`; el resto, resumido, y todo en el JSON). Es un
    aviso de cobertura: ni un hallazgo ni un fallo del scan. Nada si no hay ninguno."""
    if not items:
        return
    lines = [sanitize_untrusted(coverage_text(item)) for item in items[:_COVERAGE_LINES_SHOWN]]
    if len(items) > _COVERAGE_LINES_SHOWN:
        lines.append(f"... y {len(items) - _COVERAGE_LINES_SHOWN} avisos más (detalle completo en el informe JSON).")
    if plain:
        tools = len({(item.get("surface"), item["tool"]) for item in items})
        console.print(f"AVISO: cobertura: {tools} tool(s) con parámetros sin ejercitar. {COVERAGE_NOTE}")
        for line in lines:
            console.print(f"  {line}")
        return
    body = Text(COVERAGE_NOTE + "\n" + "\n".join(lines))
    console.print(Panel(body, title=Text("🔎 Cobertura: parámetros sin ejercitar", style=f"bold {YELLOW}"), border_style=YELLOW))


def render_unexpected_real_findings(console: Console, results: list, *, plain: bool) -> None:
    """Hallazgos de la suite real que no están en `expected`, cada uno con su
    reproducción: sin ella no se puede decidir si es un falso positivo o una
    vulnerabilidad real aún sin etiquetar. No imprime nada si no hay ninguno
    (lo normal con las superficies por defecto)."""
    lines: list[str] = []
    for result in results:
        expected = set(result.expected) | {key for key, _reason in getattr(result, "out_of_scope", [])}
        shown: set[tuple] = set()
        for finding in result.findings:
            key = (finding.tool, finding.parameter) if finding.surface is None else (
                finding.tool, finding.parameter, finding.surface,
            )
            if key in expected or key in shown:
                continue
            shown.add(key)
            label = surface_label(finding.surface, finding.tool)
            lines.append(
                f"  cve={sanitize_untrusted(result.cve) or '-'} version={sanitize_untrusted(result.label)} "
                f"hallazgo={sanitize_untrusted(label)}/{sanitize_untrusted(finding.parameter)} "
                f"tecnica={sanitize_untrusted(finding.technique)}"
            )
            for call in format_calls(finding.reproduction):
                lines.append(f"    reproduccion={sanitize_untrusted(call)}")
            lines.append(f"    evidencia={sanitize_untrusted(finding.evidence)}")
    if not lines:
        return
    heading = "[real] hallazgos no esperados (no están en `expected`):"
    if plain:
        console.print(heading)
        for line in lines:
            console.print(line)
        return
    console.print(Panel(Text("\n".join(lines)), title=Text(heading, style=f"bold {YELLOW}"), border_style=YELLOW))
