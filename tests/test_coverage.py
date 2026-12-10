"""Parámetros que no se ejercitaron (`validator/coverage.py`): el criterio P2 o P3, el
resumen de respuesta del harness, y cómo se muestra en terminal, HTML, JSON y SARIF."""

import asyncio
import json
import re
import shutil
import sys
import tempfile
import textwrap
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import pytest
from rich.console import Console
from typer.testing import CliRunner

from lynceus_sec.cli import _build_json_payload, app
from lynceus_sec.cli_env import EnvironmentInfo
from lynceus_sec.cli_html import build_html_report
from lynceus_sec.cli_render import render_coverage
from lynceus_sec.cli_sarif import NOT_EXERCISED_NOTIFICATION_ID, build_sarif_report
from lynceus_sec.report import coverage_text
from lynceus_sec.validator import coverage, harness
from lynceus_sec.validator.common import DiscoveryLog, record_coverage
from lynceus_sec.validator.coverage import Observation

runner = CliRunner()
SCHEMA_PATH = Path(__file__).parent / "fixtures" / "sarif-schema-2.1.0.json"
ENV = EnvironmentInfo(
    lynceus_version="0.0.1", sandbox_image="lynceus-sandbox:0.1", sandbox_image_id="sha256:deadbeef",
    base_image_ref="python:3.12-slim@sha256:aa94", declared_python_version="3.12", declared_mcp_version="1.30.0",
)


def obs(sample, n=3, digest=None, confirmed=False):
    digest = digest or sample
    return [Observation(digest=digest, sample=sample, error=False, confirmed=confirmed) for _ in range(n)]


# -- el criterio ------------------------------------------------------------------------------------

def test_a_parameter_with_the_same_response_everywhere_is_not_flagged_on_its_own():
    # P1 sola: una guarda que rechaza todo da lo mismo que una puerta, y no se distinguen.
    assert coverage.not_exercised({(None, "t", "p"): obs("referencia no válida")}) == []


def test_p2_a_response_shared_by_three_parameters_of_two_tools_flags_them_all():
    units = {
        (None, "a", "x"): obs("Servicio no disponible"),
        (None, "a", "y"): obs("Servicio no disponible"),
        (None, "b", "x"): obs("Servicio no disponible"),
    }
    [first, second] = coverage.not_exercised(units)
    assert (first["tool"], first["parameters"], first["reasons"]) == ("a", ["x", "y"], ["shared_response"])
    assert (second["tool"], second["parameters"]) == ("b", ["x"])
    assert first["attempts"] == 6 and first["response"] == "Servicio no disponible"


@pytest.mark.parametrize(
    "units",
    [
        {(None, "a", "x"): obs("s"), (None, "b", "x"): obs("s")},  # solo 2 parámetros
        {(None, "a", "x"): obs("s"), (None, "a", "y"): obs("s"), (None, "a", "z"): obs("s")},  # una sola tool
    ],
)
def test_p2_needs_three_parameters_and_two_tools(units):
    assert coverage.not_exercised(units) == []


def test_p2_does_not_mix_different_responses():
    units = {(None, t, "x"): obs(f"respuesta {t}") for t in "abc"}
    assert coverage.not_exercised(units) == []


@pytest.mark.parametrize(
    "response",
    [
        '{"error": {"message": "Authentication Required"}}',
        "Unauthorized",
        "Error 401: login required",
        "invalid api key",
        "missing token",
        "no autorizado",
        "Se requiere autenticación para usar esta herramienta",
        "No autorizada: credenciales ausentes",
        "Debes iniciar sesión",
        "token no válido",
        "Falta la clave de API (se requiere clave)",
    ],
)
def test_p3_flags_a_single_tool_whose_response_talks_about_authentication(response):
    [item] = coverage.not_exercised({(None, "fetch_page", "url"): obs(response)})
    assert item["reasons"] == ["auth_vocabulary"] and item["parameters"] == ["url"]


@pytest.mark.parametrize(
    "response",
    ["Error: Access denied", "Path does not exist: <P>", "destino no permitido", "referencia no válida",
     "Refused to fetch <ip>: not a public address", "la ruta está fuera del directorio permitido", "length 4010 bytes"],
)
def test_the_vocabulary_does_not_match_what_a_working_guard_says(response):
    assert coverage.not_exercised({(None, "t", "p"): obs(response)}) == []


def test_the_vocabulary_is_limited_to_english_and_spanish():
    # Documentado: otro idioma solo lo detecta P2 (si varias tools comparten la respuesta).
    assert coverage.not_exercised({(None, "t", "p"): obs("Authentifizierung erforderlich")}) == []


def test_a_parameter_needs_three_attempts_with_a_response():
    assert coverage.not_exercised({(None, "t", "p"): obs("Authentication Required", n=2)}) == []


def test_a_parameter_with_a_confirmed_attempt_is_never_flagged():
    items = obs("Authentication Required", n=3)
    items[1] = Observation(digest=items[1].digest, sample=items[1].sample, error=False, confirmed=True)
    assert coverage.not_exercised({(None, "t", "p"): items}) == []


def test_a_parameter_whose_responses_differ_was_exercised():
    items = obs("Authentication Required", n=2) + obs("Failed to reach the API", n=1, digest="otra")
    assert coverage.not_exercised({(None, "t", "p"): items}) == []


def test_flagged_parameters_are_grouped_by_tool_and_prompts_keep_their_surface():
    units = {
        (None, "upload", "name"): obs("Authentication Required"),
        (None, "upload", "image_url"): obs("Authentication Required"),
        ("prompt", "upload", "url"): obs("Authentication Required"),
    }
    items = coverage.not_exercised(units)
    assert [(i.get("surface"), i["tool"], i["parameters"]) for i in items] == [
        (None, "upload", ["image_url", "name"]), ("prompt", "upload", ["url"]),
    ]


def test_parameters_of_one_tool_with_different_responses_get_separate_warnings():
    units = {
        (None, "get_ad_accounts", "access_token"): obs("[Errno -3] Temporary failure in name resolution", n=3),
        (None, "a", "x"): obs("[Errno -3] Temporary failure in name resolution", n=3),
        (None, "b", "x"): obs("[Errno -3] Temporary failure in name resolution", n=3),
        (None, "get_ad_accounts", "user_id"): obs("Authentication Required", n=3),
    }
    items = coverage.not_exercised(units)
    mine = sorted((i for i in items if i["tool"] == "get_ad_accounts"), key=lambda i: i["parameters"])
    assert [(i["parameters"], i["reasons"], i["response"]) for i in mine] == [
        (["access_token"], ["shared_response"], "[Errno -3] Temporary failure in name resolution"),
        (["user_id"], ["auth_vocabulary"], "Authentication Required"),
    ]


def test_the_response_shown_is_shortened():
    [item] = coverage.not_exercised({(None, "t", "p"): obs("Authentication Required " + "x" * 400)})
    assert len(item["response"]) <= coverage.SHOWN_CHARS and item["response"].endswith("…")


def test_observations_come_from_attempts_and_results_with_a_response():
    attempts = [{"id": "a", "tool": "t", "parameter": "p"}, {"id": "b", "tool": "t", "parameter": "p", "surface": "prompt"},
                {"id": "c", "tool": "t", "parameter": "p"}]
    results = [
        {"id": "a", "status": "not_confirmed", "response": {"digest": "d", "sample": "s", "error": True}},
        {"id": "b", "status": "confirmed", "response": {"digest": "d", "sample": "s", "error": False}},
        {"id": "c", "status": "inconclusive"},  # sin respuesta (timeout)
    ]
    units = coverage.observations(attempts, results)
    assert set(units) == {(None, "t", "p"), ("prompt", "t", "p")}
    assert units[("prompt", "t", "p")][0].confirmed is True and units[(None, "t", "p")][0].error is True


# -- el registro: un servidor no se mezcla con otro --------------------------------------------------

def _attempts_and_results(parameter, response, tool="fetch_page", n=3):
    attempts = [{"id": f"{tool}{parameter}{i}", "tool": tool, "parameter": parameter} for i in range(n)]
    results = [
        {"id": a["id"], "status": "not_confirmed", "response": {"digest": response, "sample": response, "error": False}}
        for a in attempts
    ]
    return attempts, results


def test_the_log_keeps_each_server_apart_and_merges_the_classes_of_one_server():
    log = DiscoveryLog()
    with log.active():
        record_coverage("/srv/one", *_attempts_and_results("url", "Authentication Required"))
        record_coverage("/srv/one", *_attempts_and_results("url", "Authentication Required"))  # otra clase, mismo servidor
        record_coverage("/srv/two", *_attempts_and_results("url", "Falló la descarga"))
    by_server = log.not_exercised_by_server()
    assert [i["parameters"] for i in by_server["/srv/one"]] == [["url"]] and by_server["/srv/one"][0]["attempts"] == 6
    assert by_server["/srv/two"] == []
    assert len(log.not_exercised()) == 1


def test_recording_without_an_active_log_does_nothing():
    record_coverage("/srv/x", *_attempts_and_results("url", "Authentication Required"))


# -- el resumen que devuelve el harness --------------------------------------------------------------

def test_the_harness_normalization_removes_the_payload_the_tokens_and_the_addresses():
    attempt = {"payload": "http://lynceus-receiver-ab12:8080/lynceus-ssrf-" + "a" * 32}
    first = harness._normalize_response(f'{{"image_url": "{attempt["payload"]}", "ip": "172.18.0.2"}}', attempt)
    second = harness._normalize_response(
        '{"image_url": "http://other/x", "ip": "10.1.2.3"}', {"payload": "http://other/x"}
    )
    assert first == second == '{"image_url": "<P>", "ip": "<ip>"}'
    assert harness._normalize_response("ruta /tmp/lynceus-canary-" + "b" * 32 + " lynceus-secret-" + "c" * 32, {}) == "ruta <tmp> <tok>"


def test_the_response_summary_is_bounded_and_has_no_control_characters():
    attempt = {"payload": "x", "_primary": (True, "Error\x1b[31m " + "y" * 1000)}
    summary = harness._response_summary(attempt)
    assert summary["error"] is True and len(summary["sample"]) <= 240 and "\x1b" not in summary["sample"]
    assert len(summary["digest"]) == 16
    assert harness._response_summary({"payload": "x"}) is None


SERVER = """
    from mcp.server.fastmcp import FastMCP

    app = FastMCP("cov")

    @app.tool()
    def gated(value: str) -> str:
        return "Authentication Required"

    @app.tool()
    def echo(value: str) -> str:
        return "visto: " + value

    @app.tool()
    def second(value: str) -> str:
        return "segunda llamada"

    if __name__ == "__main__":
        app.run()
"""


@pytest.fixture
def tmp_under_tmp():
    base = Path(tempfile.mkdtemp(prefix="lynceus-cov-test-", dir="/tmp"))
    try:
        yield base
    finally:
        shutil.rmtree(base, ignore_errors=True)


def _validate(tmp, attempts):
    server = tmp / "server.py"
    server.write_text(textwrap.dedent(SERVER))
    return asyncio.run(harness._validate(str(server), attempts, 20.0, 120.0, sys.executable))["results"]


def test_validate_returns_a_response_summary_that_does_not_depend_on_the_payload(tmp_under_tmp):
    attempts = [{"id": str(i), "tool": "echo", "arguments": {"value": f"valor-{i}"}, "payload": f"valor-{i}"} for i in range(3)]
    results = _validate(tmp_under_tmp, attempts)
    assert {r["response"]["digest"] for r in results} == {results[0]["response"]["digest"]}
    assert results[0]["response"]["sample"] == "visto: <P>"


def test_the_summary_is_the_response_of_the_first_call_of_a_multi_step_attempt(tmp_under_tmp):
    attempt = {
        "id": "m", "payload": "p", "calls": [
            {"tool": "gated", "arguments": {"value": "p"}}, {"tool": "second", "arguments": {"value": "p"}},
        ],
    }
    [result] = _validate(tmp_under_tmp, [attempt])
    assert result["response"]["sample"] == "Authentication Required"


# -- cómo se muestra -------------------------------------------------------------------------------------

ITEMS = [
    {"tool": "upload_ad_image", "parameters": ["account_id", "image_url"], "attempts": 12,
     "response": '{"error": {"message": "Authentication Required"}}', "reasons": ["shared_response", "auth_vocabulary"]},
    {"surface": "prompt", "tool": "summarize", "parameters": ["url"], "attempts": 3, "response": "Unauthorized",
     "reasons": ["auth_vocabulary"]},
]


def test_the_warning_text_names_the_tool_the_parameters_and_the_response():
    text = coverage_text(ITEMS[0])
    assert text.startswith("tool upload_ad_image: account_id, image_url: sin evidencia de que el valor se procesara")
    assert "12 intentos" in text and "Authentication Required" in text
    assert coverage_text(ITEMS[1]).startswith("prompt summarize: url:")


def _terminal(items, plain):
    out = StringIO()
    render_coverage(Console(file=out, width=200, force_terminal=False), items, plain=plain)
    return out.getvalue()


def test_terminal_prints_nothing_without_unexercised_parameters():
    assert _terminal([], plain=True) == "" and _terminal(None, plain=False) == ""


@pytest.mark.parametrize("plain", [True, False])
def test_terminal_shows_one_line_per_tool_and_it_is_not_an_error(plain):
    text = _terminal(ITEMS, plain)
    assert "upload_ad_image" in text and "image_url" in text and "summarize" in text
    assert "No es un hallazgo" in text.replace("\n", " ")


def test_terminal_summarizes_a_long_list_and_sanitizes_server_text():
    many = [{"tool": f"t{i}", "parameters": ["p"], "attempts": 3, "response": "Unauthorized", "reasons": ["auth_vocabulary"]}
            for i in range(20)]
    text = _terminal(many, plain=True)
    assert "t14" in text and "t15" not in text and "... y 5 avisos más" in text
    evil = [{**ITEMS[0], "response": "\x1b[31mrojo\x1b[0m"}]
    assert "\x1b" not in _terminal(evil, plain=True)


def _json(**extra):
    return _build_json_payload(
        target="/tmp/case", classes=["ssrf"], fs_root="/tmp/lynceus-root", findings=[], inconclusive_by_class={},
        positive_controls_by_class={}, capabilities_by_class={}, elapsed_seconds=1.0, environment=ENV, **extra,
    )


def test_json_always_has_an_additive_coverage_field():
    assert _json()["coverage"] == {"not_exercised": []}
    payload = _json(not_exercised=ITEMS)
    assert payload["schema_version"] == 2 and payload["coverage"]["not_exercised"][0]["parameters"] == ["account_id", "image_url"]
    assert payload["vulnerabilities"] == [] and payload["summary"]["vulnerabilities_confirmed"] == 0
    json.dumps(payload)


def _html(**extra):
    return build_html_report(
        target="/tmp/case", classes=["ssrf"], fs_root="/tmp/lynceus-root", findings=[], inconclusive_by_class={},
        positive_controls_by_class={}, capabilities_by_class={}, elapsed_seconds=1.0, environment=ENV, **extra,
    )


def test_html_has_a_coverage_section_only_when_there_is_something_to_say_and_escapes_it():
    assert "Cobertura" not in _html()
    page = _html(not_exercised=[{**ITEMS[0], "response": "<script>x()</script>"}])
    assert "Cobertura: parámetros sin ejercitar" in page and 'class="warning"' in page
    assert "<script>x()</script>" not in page and "&lt;script&gt;" in page


def _sarif(**extra):
    return build_sarif_report(
        target="/tmp/case", classes=["ssrf"], fs_root="/tmp/lynceus-root", findings=[], inconclusive_by_class={},
        positive_controls_by_class={}, capabilities_by_class={}, elapsed_seconds=1.0, environment=ENV, **extra,
    )


def test_sarif_gets_one_warning_notification_per_tool_and_never_a_result():
    assert "invocations" not in _sarif()["runs"][0]
    run = _sarif(not_exercised=ITEMS)["runs"][0]
    notifications = run["invocations"][0]["toolExecutionNotifications"]
    assert [(n["level"], n["descriptor"]["id"]) for n in notifications] == [("warning", NOT_EXERCISED_NOTIFICATION_ID)] * 2
    assert notifications[0]["properties"]["parameters"] == ["account_id", "image_url"]
    assert notifications[1]["properties"]["surface"] == "prompt"
    assert run["results"] == []


def test_sarif_with_coverage_validates_against_the_official_schema():
    jsonschema = pytest.importorskip("jsonschema")
    payload = _sarif(not_exercised=ITEMS)
    errors = list(jsonschema.Draft7Validator(json.loads(SCHEMA_PATH.read_text())).iter_errors(payload))
    assert errors == []


def test_scan_shows_the_warning_without_changing_the_exit_code_or_the_result(tmp_path):
    case = tmp_path / "case"
    case.mkdir()
    (case / "server.py").write_text("# dummy\n")

    def fake_ssrf(case_dir, **kwargs):
        record_coverage(case_dir, *_attempts_and_results("url", "Authentication Required"))
        return [], []

    out = tmp_path / "out.json"
    with patch("lynceus_sec.validator.cmdi.validate_case", return_value=([], [], [])), \
         patch("lynceus_sec.validator.ptrav.validate_case", return_value=([], [], [])), \
         patch("lynceus_sec.validator.ssrf.validate_case", side_effect=fake_ssrf):
        result = runner.invoke(app, ["scan", str(case), "--plain", "--json", str(out)])
    assert result.exit_code == 0, result.stdout  # sin hallazgos: sale 0, aunque haya aviso
    assert "AVISO: cobertura: 1 tool(s)" in result.stdout and "tool fetch_page: url" in result.stdout
    report = json.loads(out.read_text())
    assert report["coverage"]["not_exercised"][0]["tool"] == "fetch_page"
    assert report["summary"]["vulnerabilities_confirmed"] == 0 and report["vulnerabilities"] == []


# -- el benchmark ----------------------------------------------------------------------------------------

def test_the_authgate_control_cases_are_in_the_benchmark():
    from lynceus_sec.core.labels import load_case_run_configs, load_labels

    bench = Path(__file__).resolve().parents[1] / "benchmark" / "cases"
    labels = load_labels(bench)
    assert labels["ssrf-07-authgate"] == [] and labels["ssrf-08-authgate-fixed"] == []
    assert [(label.tool, label.parameter) for label in labels["ssrf-08-authgate-vulnerable"]] == [("fetch_page", "url")]
    runs = load_case_run_configs(bench)
    assert "ssrf-07-authgate" not in runs  # sin run: la puerta se queda cerrada
    assert runs["ssrf-08-authgate-vulnerable"].fixed[0].parameter == "access_token"
    assert runs["ssrf-08-authgate-vulnerable"].fixed[0].value.startswith("DUMMY")


def test_the_authgate_cases_answer_the_way_the_control_needs():
    bench = Path(__file__).resolve().parents[1] / "benchmark" / "cases"
    source = (bench / "ssrf-07-authgate" / "server.py").read_text()
    assert "Authentication Required" in source and "return json.dumps(GATE)" in source
    assert re.search(r"if not access_token:\n\s+return json.dumps\(GATE\)", (bench / "ssrf-08-authgate-vulnerable" / "server.py").read_text())
