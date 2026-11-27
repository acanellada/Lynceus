"""Aviso de descubrimiento truncado: sin él, un scan parcial parece limpio.

Un listado que se corta (tope de elementos o de páginas, cursor repetido) deja
elementos sin probar; el aviso tiene que verse en terminal, HTML, JSON y SARIF."""

import json
import threading
from contextlib import ExitStack
from unittest.mock import patch

import pytest
from rich.console import Console
from typer.testing import CliRunner

from lynceus_sec.cli import _build_json_payload, app
from lynceus_sec.cli_env import EnvironmentInfo
from lynceus_sec.cli_html import build_html_report
from lynceus_sec.cli_render import render_discovery_truncated
from lynceus_sec.cli_sarif import (
    DISCOVERY_TRUNCATED_NOTIFICATION_ID,
    build_sarif_report,
)
from lynceus_sec.core.metrics import compute_metrics
from lynceus_sec.report import discovery_warning_text
from lynceus_sec.validator.bench import CLASS_CONFIG, BenchResult, CaseResult
from lynceus_sec.validator.common import DiscoveryLog, record_discovery
from lynceus_sec.validator.runner import DiscoveredTools, parse_harness_output

runner = CliRunner()

ENV = EnvironmentInfo(
    lynceus_version="0.0.1", sandbox_image="lynceus-sandbox:0.1", sandbox_image_id="sha256:deadbeef",
    base_image_ref="python:3.12-slim@sha256:aa94", declared_python_version="3.12", declared_mcp_version="1.30.0",
)
TRUNCATED = [{"surface": "tools", "reason": "item_cap"}]


def _tools(truncated):
    return DiscoveredTools([], {"truncated": truncated})


# -- el descubrimiento lo anota ----------------------------------------------------

def test_parse_harness_output_keeps_the_tool_list_and_exposes_truncation():
    payload = {"tools": [{"name": "t", "input_schema": {}}], "truncated": {"prompts": "page_cap"}}

    tools = parse_harness_output(payload)

    assert tools == payload["tools"]
    assert tools.truncated == {"prompts": "page_cap"}
    assert parse_harness_output({"tools": []}).truncated == {}


def test_discovery_log_records_only_while_active_and_deduplicates():
    log = DiscoveryLog()
    record_discovery(_tools({"tools": "item_cap"}))  # sin log activo: no pasa nada
    with log.active():
        record_discovery(_tools({"tools": "item_cap"}))
        record_discovery(_tools({"tools": "item_cap", "prompts": "repeated_cursor"}))
        record_discovery(["una lista cualquiera sin atributos"])
    record_discovery(_tools({"resources": "page_cap"}))  # ya no está activo

    assert log.truncations() == [
        {"surface": "tools", "reason": "item_cap"},
        {"surface": "prompts", "reason": "repeated_cursor"},
    ]


def test_discovery_log_is_shared_with_worker_threads():
    log = DiscoveryLog()
    with log.active():
        thread = threading.Thread(target=record_discovery, args=(_tools({"tools": "page_cap"}),))
        thread.start()
        thread.join()

    assert log.truncations() == [{"surface": "tools", "reason": "page_cap"}]


@pytest.mark.parametrize("reason", ["item_cap", "page_cap", "repeated_cursor"])
def test_every_reason_has_a_readable_warning(reason):
    text = discovery_warning_text({"surface": "prompts", "reason": reason})

    assert "Descubrimiento truncado en prompts" in text
    assert "resultado puede ser parcial" in text
    assert reason not in text


# -- terminal -------------------------------------------------------------------

def _render(items, plain):
    console = Console(no_color=True, force_terminal=False, soft_wrap=True, width=200, record=True)
    render_discovery_truncated(console, items, plain=plain)
    return console.export_text()


def test_terminal_plain_warns_visibly():
    out = _render(TRUNCATED, plain=True)

    assert out.startswith("AVISO: Descubrimiento truncado en tools")


def test_terminal_rich_warns_visibly():
    assert "Escaneo parcial" in _render(TRUNCATED, plain=False)


@pytest.mark.parametrize("plain", [True, False])
def test_terminal_prints_nothing_without_truncation(plain):
    assert _render([], plain=plain) == ""


# -- JSON, HTML, SARIF --------------------------------------------------------------

def _json(**extra):
    return _build_json_payload(
        target="/tmp/case", classes=["command_injection"], fs_root="/tmp/lynceus-root", findings=[],
        inconclusive_by_class={}, positive_controls_by_class={}, capabilities_by_class={},
        elapsed_seconds=1.0, environment=ENV, **extra,
    )


def test_json_declares_the_truncated_surfaces_and_is_empty_otherwise():
    assert _json(discovery_truncated=TRUNCATED)["discovery_truncated"] == TRUNCATED
    assert _json()["discovery_truncated"] == []


def _html(**extra):
    return build_html_report(
        target="/tmp/case", classes=["command_injection"], fs_root="/tmp/lynceus-root", findings=[],
        inconclusive_by_class={}, positive_controls_by_class={}, capabilities_by_class={},
        elapsed_seconds=1.0, environment=ENV, **extra,
    )


def test_html_shows_a_warning_block_only_when_truncated():
    assert "Escaneo parcial" in _html(discovery_truncated=TRUNCATED)
    assert "Descubrimiento truncado en tools" in _html(discovery_truncated=TRUNCATED)
    assert "Escaneo parcial" not in _html()
    assert 'class="warning"' not in _html()


def _sarif(**extra):
    return build_sarif_report(
        target="/tmp/case", classes=["command_injection"], fs_root="/tmp/lynceus-root", findings=[],
        inconclusive_by_class={}, positive_controls_by_class={}, capabilities_by_class={},
        elapsed_seconds=1.0, environment=ENV, **extra,
    )


def test_sarif_has_a_warning_notification_only_when_truncated():
    run = _sarif(discovery_truncated=[*TRUNCATED, {"surface": "prompts", "reason": "page_cap"}])["runs"][0]

    [invocation] = run["invocations"]
    assert invocation["executionSuccessful"] is True
    notifications = invocation["toolExecutionNotifications"]
    assert [n["level"] for n in notifications] == ["warning", "warning"]
    assert notifications[0]["descriptor"] == {"id": DISCOVERY_TRUNCATED_NOTIFICATION_ID}
    assert notifications[0]["properties"] == {"surface": "tools", "reason": "item_cap"}
    assert "Descubrimiento truncado en tools" in notifications[0]["message"]["text"]
    assert "invocations" not in _sarif()["runs"][0]


def test_sarif_with_the_notification_validates_against_the_official_schema():
    from pathlib import Path

    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((Path(__file__).parent / "fixtures" / "sarif-schema-2.1.0.json").read_text())

    assert list(jsonschema.Draft7Validator(schema).iter_errors(_sarif(discovery_truncated=TRUNCATED))) == []


# -- de punta a punta: scan y bench ---------------------------------------------------

@pytest.fixture
def case_dir(tmp_path):
    target = tmp_path / "case"
    target.mkdir()
    (target / "server.py").write_text("# dummy\n")
    return target


def _validator_that_records(truncated):
    def validate_case(*args, **kwargs):
        record_discovery(_tools(truncated))
        return [], []

    return validate_case


def _patched(cmdi_truncated):
    stack = ExitStack()
    stack.enter_context(patch("lynceus_sec.validator.cmdi.validate_case", _validator_that_records(cmdi_truncated)))
    stack.enter_context(patch("lynceus_sec.validator.ptrav.validate_case", return_value=([], [])))
    stack.enter_context(patch("lynceus_sec.validator.ssrf.validate_case", return_value=([], [])))
    return stack


def test_scan_warns_in_terminal_json_html_and_sarif_when_a_listing_was_truncated(case_dir, tmp_path):
    json_path, html_path, sarif_path = tmp_path / "o.json", tmp_path / "o.html", tmp_path / "o.sarif"
    with _patched({"tools": "item_cap"}):
        result = runner.invoke(app, [
            "scan", str(case_dir), "--plain", "--json", str(json_path), "--report", str(html_path),
            "--sarif", str(sarif_path),
        ])

    assert result.exit_code == 0  # sin hallazgos, pero NO limpio: el aviso lo dice
    assert "AVISO: Descubrimiento truncado en tools" in result.stdout
    assert json.loads(json_path.read_text())["discovery_truncated"] == TRUNCATED
    assert "Escaneo parcial" in html_path.read_text()
    notification = json.loads(sarif_path.read_text())["runs"][0]["invocations"][0]["toolExecutionNotifications"][0]
    assert notification["level"] == "warning"


def test_scan_without_truncation_has_no_warning_anywhere(case_dir, tmp_path):
    json_path, html_path, sarif_path = tmp_path / "o.json", tmp_path / "o.html", tmp_path / "o.sarif"
    with _patched({}):
        result = runner.invoke(app, [
            "scan", str(case_dir), "--plain", "--json", str(json_path), "--report", str(html_path),
            "--sarif", str(sarif_path),
        ])

    assert "AVISO" not in result.stdout
    assert json.loads(json_path.read_text())["discovery_truncated"] == []
    assert "Escaneo parcial" not in html_path.read_text()
    assert "invocations" not in json.loads(sarif_path.read_text())["runs"][0]


def test_scan_parallel_path_also_warns(case_dir):
    with _patched({"prompts": "repeated_cursor"}):
        result = runner.invoke(app, ["scan", str(case_dir), "--plain", "--jobs", "2"])

    assert "AVISO: Descubrimiento truncado en prompts" in result.stdout


def _bench_result(class_name):
    return BenchResult(
        class_name=class_name, vuln_class=CLASS_CONFIG[class_name]["vuln_class"],
        case_results=[CaseResult(case_id="x")], all_findings=[], labels={}, inconclusive_by_case={},
        metrics=compute_metrics([], {}),
        missed_due_to_inconclusive=0,
    )


def test_bench_warns_when_a_listing_was_truncated_and_stays_silent_otherwise():
    def fake(truncated):
        def run(class_name, **kwargs):
            if class_name == "ssrf":
                record_discovery(_tools(truncated))
            return _bench_result(class_name)

        return run

    with patch("lynceus_sec.cli.run_class_benchmark", side_effect=fake({"tools": "page_cap"})):
        warned = runner.invoke(app, ["bench", "--plain"])
    with patch("lynceus_sec.cli.run_class_benchmark", side_effect=fake({})):
        quiet = runner.invoke(app, ["bench", "--plain"])

    assert "AVISO: Descubrimiento truncado en tools" in warned.stdout
    assert "AVISO" not in quiet.stdout


# -- listados que fallan (`errors`): mismo aviso que el truncado ------------------------------

ERRORS = [{"surface": "prompts", "message": "McpError: prompts/list rechazado"}]


def _failed(errors):
    return DiscoveredTools([], {"errors": errors})


def test_discovery_log_records_errors_cleaned_and_deduplicated():
    from lynceus_sec.validator.common import clean_message

    log = DiscoveryLog()
    with log.active():
        record_discovery(_failed({"prompts": "boom\x1b[31m\n\tmal\x00"}))
        record_discovery(_failed({"prompts": "boom\x1b[31m\n\tmal\x00"}))
        record_discovery(_failed({"resources": "x" * 500}))

    errors = log.errors()
    assert errors[0] == {"surface": "prompts", "message": "boom [31m mal"}
    assert len(errors) == 2 and len(errors[1]["message"]) == 200 and errors[1]["message"].endswith("…")
    assert clean_message("a\r\nb") == "a b"


def test_terminal_warns_about_failed_surfaces_alone_or_with_truncation():
    console = Console(no_color=True, force_terminal=False, soft_wrap=True, width=200, record=True)
    render_discovery_truncated(console, TRUNCATED, plain=True, errors=ERRORS)
    out = console.export_text()

    assert "AVISO: Descubrimiento truncado en tools" in out
    assert "AVISO: No se pudo descubrir prompts (McpError: prompts/list rechazado)" in out
    assert "esa superficie no se probó" in out
    rich = Console(no_color=True, force_terminal=False, soft_wrap=True, width=200, record=True)
    render_discovery_truncated(rich, [], plain=False, errors=ERRORS)
    assert "Escaneo parcial" in rich.export_text()


def test_json_declares_discovery_errors_and_is_empty_otherwise():
    assert _json(discovery_errors=ERRORS)["discovery_errors"] == ERRORS
    assert _json()["discovery_errors"] == []


def test_html_shows_a_warning_for_failed_surfaces_only_when_there_are_some():
    page = _html(discovery_errors=ERRORS)

    assert "No se pudo descubrir prompts" in page and 'class="warning"' in page
    assert "No se pudo descubrir" not in _html()


def test_sarif_has_a_warning_notification_for_failed_surfaces():
    from lynceus_sec.cli_sarif import DISCOVERY_ERROR_NOTIFICATION_ID

    run = _sarif(discovery_truncated=TRUNCATED, discovery_errors=ERRORS)["runs"][0]

    notifications = run["invocations"][0]["toolExecutionNotifications"]
    assert [n["descriptor"]["id"] for n in notifications] == [
        DISCOVERY_TRUNCATED_NOTIFICATION_ID, DISCOVERY_ERROR_NOTIFICATION_ID,
    ]
    assert notifications[1]["level"] == "warning"
    assert notifications[1]["properties"] == {"surface": "prompts", "message": "McpError: prompts/list rechazado"}
    assert "invocations" not in _sarif()["runs"][0]


def test_sarif_with_error_notification_validates_against_the_official_schema():
    from pathlib import Path

    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((Path(__file__).parent / "fixtures" / "sarif-schema-2.1.0.json").read_text())

    assert list(jsonschema.Draft7Validator(schema).iter_errors(_sarif(discovery_errors=ERRORS))) == []


def _validator_that_fails_listing(errors):
    def validate_case(*args, **kwargs):
        record_discovery(_failed(errors))
        return [], []

    return validate_case


def test_scan_warns_everywhere_when_a_requested_surface_failed_to_list(case_dir, tmp_path):
    json_path, html_path, sarif_path = tmp_path / "o.json", tmp_path / "o.html", tmp_path / "o.sarif"
    stack = ExitStack()
    stack.enter_context(patch(
        "lynceus_sec.validator.cmdi.validate_case", _validator_that_fails_listing({"prompts": "boom"}),
    ))
    stack.enter_context(patch("lynceus_sec.validator.ptrav.validate_case", return_value=([], [])))
    stack.enter_context(patch("lynceus_sec.validator.ssrf.validate_case", return_value=([], [])))
    with stack:
        result = runner.invoke(app, [
            "scan", str(case_dir), "--plain", "--surfaces", "tools,prompts", "--json", str(json_path),
            "--report", str(html_path), "--sarif", str(sarif_path),
        ])

    assert result.exit_code == 0
    assert "AVISO: No se pudo descubrir prompts (boom)" in result.stdout
    assert json.loads(json_path.read_text())["discovery_errors"] == [{"surface": "prompts", "message": "boom"}]
    assert "No se pudo descubrir prompts" in html_path.read_text()
    notification = json.loads(sarif_path.read_text())["runs"][0]["invocations"][0]["toolExecutionNotifications"][0]
    assert notification["level"] == "warning"


def test_bench_warns_when_a_requested_surface_failed_to_list():
    def run(class_name, **kwargs):
        if class_name == "ssrf":
            record_discovery(_failed({"prompts": "boom"}))
        return _bench_result(class_name)

    with patch("lynceus_sec.cli.run_class_benchmark", side_effect=run):
        result = runner.invoke(app, ["bench", "--plain"])

    assert "AVISO: No se pudo descubrir prompts (boom)" in result.stdout


def test_discovery_payload_with_errors_survives_parse_harness_output():
    tools = parse_harness_output({"tools": [], "errors": {"prompts": "McpError: x"}})

    assert tools.errors == {"prompts": "McpError: x"}
