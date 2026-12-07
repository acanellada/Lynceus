"""Los parámetros fijados (y lo que se le pasó al servidor) aparecen en la
terminal, el HTML, el JSON y el SARIF, con campos solo aditivos; un `*` va
destacado; sin `--run-config` los informes no cambian."""

import json
import re
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import pytest
from rich.console import Console
from typer.testing import CliRunner

from lynceus_sec.cli import _build_json_payload, app
from lynceus_sec.cli_env import EnvironmentInfo
from lynceus_sec.cli_html import build_html_report
from lynceus_sec.cli_render import render_run_config
from lynceus_sec.cli_sarif import (
    RUN_CONFIG_NOTIFICATION_ID,
    RUN_CONFIG_WARNING_NOTIFICATION_ID,
    build_sarif_report,
)
from lynceus_sec.core.run_config import parse_run_config
from lynceus_sec.report import build_run_info, run_info_lines, run_info_warnings

ENV = EnvironmentInfo(
    lynceus_version="0.0.1", sandbox_image="lynceus-sandbox:0.1", sandbox_image_id="sha256:deadbeef",
    base_image_ref="python:3.12-slim@sha256:aa94", declared_python_version="3.12", declared_mcp_version="1.30.0",
)
SCHEMA_PATH = Path(__file__).parent / "fixtures" / "sarif-schema-2.1.0.json"
runner = CliRunner()

CONFIG = parse_run_config(
    {
        "args": ["--fb-token", "DUMMY-fb-token"],
        "env": {"REGION": "eu"},
        "fixed": [
            {"tool": "*", "parameter": "repo_path", "value": "/tmp/lynceus-fixture/repo"},
            {"tool": "upload", "parameter": "access_token", "value": "DUMMY-token"},
            {"tool": "ghost", "parameter": "x", "value": "v"},
        ],
        "fixtures": [{"kind": "git_repo", "path": "/tmp/lynceus-fixture/repo", "files": {"a": "b"}}],
    }
)
MATCHES = [
    {"tool": "*", "parameter": "repo_path", "value": "/tmp/lynceus-fixture/repo", "surface": None, "wildcard": True,
     "matched": ["git_diff", "git_status"]},
    {"tool": "upload", "parameter": "access_token", "value": "DUMMY-token", "surface": None, "wildcard": False,
     "matched": ["upload"]},
]


@pytest.fixture
def info():
    return build_run_info(CONFIG, MATCHES)


def test_no_info_without_a_run_config():
    assert build_run_info(None, []) is None
    assert build_run_info(parse_run_config({}), []) is None


def test_info_lists_what_was_passed_and_which_parameters_were_fixed(info):
    assert info["server_args"] == ["--fb-token", "DUMMY-fb-token"]
    assert info["server_env"] == {"REGION": "eu"}
    assert info["fixtures"] == [{"kind": "git_repo", "path": "/tmp/lynceus-fixture/repo"}]
    by_param = {item["parameter"]: item for item in info["fixed_parameters"]}
    assert by_param["repo_path"]["wildcard"] is True and by_param["repo_path"]["matched"] == ["git_diff", "git_status"]
    assert by_param["access_token"]["applied"] is True
    assert by_param["x"]["applied"] is False


def test_wildcard_and_unmatched_entries_produce_prominent_warnings(info):
    warnings = run_info_warnings(info)
    assert any('TODAS las tools (tool = "*")' in w and "repo_path" in w and "2 tool(s)" in w for w in warnings)
    assert any("ghost.x" in w and "no coincide" in w for w in warnings)
    assert any("«sin hallazgos» no los cubre" in w for w in warnings)
    assert any("no se ataca" in line and "access_token" in line for line in run_info_lines(info))


def test_a_named_fixed_parameter_alone_only_gets_the_general_notice():
    config = parse_run_config({"fixed": [{"tool": "t", "parameter": "p", "value": "v"}]})
    info = build_run_info(config, [{"tool": "t", "parameter": "p", "value": "v", "surface": None, "wildcard": False, "matched": ["t"]}])
    assert run_info_warnings(info) == ["Los parámetros fijados no se prueban: «sin hallazgos» no los cubre."]


# -- terminal ---------------------------------------------------------------------------------

def _render(info, plain):
    out = StringIO()
    render_run_config(Console(file=out, width=200, force_terminal=False), info, plain=plain)
    return out.getvalue()


def test_terminal_prints_nothing_without_config():
    assert _render(None, plain=True) == ""


@pytest.mark.parametrize("plain", [True, False])
def test_terminal_shows_the_config_the_fixed_parameters_and_the_warnings(info, plain):
    text = _render(info, plain)
    assert "--fb-token DUMMY-fb-token" in text and "repo_path" in text
    assert 'TODAS las tools' in text and "ghost.x" in text


def test_terminal_sanitizes_names_that_come_from_the_server():
    evil = {"server_args": [], "server_env": {}, "fixtures": [], "fixed_parameters": [
        {"tool": "*", "parameter": "p", "value": "v", "wildcard": True, "applied": True, "matched": ["\x1b[31mevil\x1b[0m"]}]}
    assert "\x1b" not in _render(evil, plain=True)


# -- JSON / HTML / SARIF -------------------------------------------------------------------------

def _json(**extra):
    return _build_json_payload(
        target="/tmp/case", classes=["ssrf"], fs_root="/tmp/lynceus-root", findings=[], inconclusive_by_class={},
        positive_controls_by_class={}, capabilities_by_class={}, elapsed_seconds=1.0, environment=ENV, **extra,
    )


def test_json_gets_an_additive_run_config_field_only_with_a_config(info):
    assert "run_config" not in _json()
    payload = _json(run_config=info)
    assert payload["schema_version"] == 2
    assert payload["run_config"]["fixed_parameters"][0]["parameter"] == "repo_path"
    json.dumps(payload)  # serializable


def _html(**extra):
    return build_html_report(
        target="/tmp/case", classes=["ssrf"], fs_root="/tmp/lynceus-root", findings=[], inconclusive_by_class={},
        positive_controls_by_class={}, capabilities_by_class={}, elapsed_seconds=1.0, environment=ENV, **extra,
    )


def test_html_shows_the_config_and_highlights_the_wildcard(info):
    assert "Configuración de ejecución" not in _html()
    page = _html(run_config=info)
    assert "Configuración de ejecución del servidor" in page and "Parámetros sin probar" in page
    assert 'class="warning"' in page and "TODAS las tools" in page


def test_html_escapes_server_names_in_the_run_section():
    evil = {"server_args": [], "server_env": {}, "fixtures": [], "fixed_parameters": [
        {"tool": "*", "parameter": "p", "value": "v", "wildcard": True, "applied": True, "matched": ["<script>x</script>"]}]}
    page = _html(run_config=evil)
    assert "<script>x</script>" not in page and "&lt;script&gt;" in page


def _sarif(**extra):
    return build_sarif_report(
        target="/tmp/case", classes=["ssrf"], fs_root="/tmp/lynceus-root", findings=[], inconclusive_by_class={},
        positive_controls_by_class={}, capabilities_by_class={}, elapsed_seconds=1.0, environment=ENV, **extra,
    )


def test_sarif_has_no_invocations_or_properties_without_a_config():
    run = _sarif()["runs"][0]
    assert "invocations" not in run and "properties" not in run


def test_sarif_records_fixed_parameters_as_notes_and_untested_warnings(info):
    run = _sarif(run_config=info)["runs"][0]
    notifications = run["invocations"][0]["toolExecutionNotifications"]
    levels = {(n["descriptor"]["id"], n["level"]) for n in notifications}
    assert (RUN_CONFIG_NOTIFICATION_ID, "note") in levels
    assert (RUN_CONFIG_WARNING_NOTIFICATION_ID, "warning") in levels
    assert run["properties"]["runConfig"]["server_args"] == ["--fb-token", "DUMMY-fb-token"]


def test_sarif_with_run_config_validates_against_the_official_schema(info):
    jsonschema = pytest.importorskip("jsonschema")
    payload = _sarif(run_config=info)
    errors = list(jsonschema.Draft7Validator(json.loads(SCHEMA_PATH.read_text())).iter_errors(payload))
    assert errors == []


# -- CLI --------------------------------------------------------------------------------------------

@pytest.fixture
def case_dir(tmp_path):
    target = tmp_path / "case"
    target.mkdir()
    (target / "server.py").write_text("# dummy\n")
    return target


def _scan(case_dir, *extra):
    with patch("lynceus_sec.validator.cmdi.validate_case", return_value=([], [], [])) as cmdi_mock, \
         patch("lynceus_sec.validator.ptrav.validate_case", return_value=([], [], [])), \
         patch("lynceus_sec.validator.ssrf.validate_case", return_value=([], [])):
        result = runner.invoke(app, ["scan", str(case_dir), "--plain", *extra])
    return result, cmdi_mock


def test_scan_without_run_config_does_not_pass_the_kwarg_and_prints_no_section(case_dir):
    result, cmdi_mock = _scan(case_dir)
    assert result.exit_code == 0
    assert "run_config" not in cmdi_mock.call_args.kwargs
    assert "Configuración de ejecución" not in result.stdout


def test_scan_passes_the_run_config_and_prints_it(case_dir, tmp_path):
    rc = tmp_path / "rc.toml"
    rc.write_text('[run]\nargs = ["--api-token", "DUMMY-x"]\n[[run.fixed]]\ntool = "*"\nparameter = "repo_path"\nvalue = "/tmp/r"\n')
    out_json = tmp_path / "out.json"
    result, cmdi_mock = _scan(case_dir, "--run-config", str(rc), "--json", str(out_json))
    assert result.exit_code == 0, result.stdout
    assert cmdi_mock.call_args.kwargs["run_config"].args == ["--api-token", "DUMMY-x"]
    assert "--api-token DUMMY-x" in result.stdout
    report = json.loads(out_json.read_text())
    assert report["run_config"]["server_args"] == ["--api-token", "DUMMY-x"]
    assert report["run_config"]["fixed_parameters"][0]["applied"] is False  # los validadores simulados no descubren nada


@pytest.mark.parametrize(
    "text, fragment",
    [
        ('[run]\nargs = ["--token", "real-token-value"]\n', "DUMMY"),
        ('[run]\n[[run.fixed]]\nparameter = "p"\nvalue = "v"\n', "tool"),
        ("[nope]\n", "[run]"),
        ("esto no es toml [", "TOML"),
    ],
)
def test_scan_rejects_an_invalid_run_config_with_exit_2_and_runs_nothing(case_dir, tmp_path, text, fragment):
    rc = tmp_path / "rc.toml"
    rc.write_text(text)
    result, cmdi_mock = _scan(case_dir, "--run-config", str(rc))
    assert result.exit_code == 2
    assert "--run-config" in result.stdout and fragment in result.stdout
    cmdi_mock.assert_not_called()


def test_scan_rejects_a_missing_run_config_file(case_dir, tmp_path):
    result, _ = _scan(case_dir, "--run-config", str(tmp_path / "nope.toml"))
    assert result.exit_code == 2 and "no se pudo leer" in result.stdout


def test_scan_help_documents_the_option():
    result = runner.invoke(app, ["scan", "--help"], env={"COLUMNS": "200", "NO_COLOR": "1"})
    assert "--run-config" in re.sub(r"\x1b\[[0-9;]*[a-zA-Z]", "", result.stdout)
