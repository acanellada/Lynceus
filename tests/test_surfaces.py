"""Contrato de `surface`: ausente = tool; "prompt" o "resource" en los demás.

Un hallazgo de tool no lleva la clave ni en el JSON ni en el SARIF ni en la
reproducción, y su huella SARIF es la de siempre; uno de prompt la lleva y su
huella difiere de la de una tool con el mismo nombre y parámetro."""

import json

import pytest
from typer.testing import CliRunner

from lynceus_sec.cli import _build_json_payload, app
from lynceus_sec.cli_env import EnvironmentInfo
from lynceus_sec.cli_sarif import build_sarif_report
from lynceus_sec.core.labels import load_labels
from lynceus_sec.core.metrics import compute_metrics
from lynceus_sec.core.model import Finding, Label, ReproductionCall, VulnClass
from lynceus_sec.core.surfaces import SurfacesError, parse_surfaces
from lynceus_sec.report import group_findings

runner = CliRunner()

ENV = EnvironmentInfo(
    lynceus_version="0.0.1", sandbox_image="lynceus-sandbox:0.1", sandbox_image_id="sha256:deadbeef",
    base_image_ref="python:3.12-slim@sha256:aa94", declared_python_version="3.12", declared_mcp_version="1.30.0",
)

# Huella de una tool ("x", "git_log", "ref", command_injection) calculada con la
# fórmula anterior a existir `surface`: no debe cambiar nunca (baselines ya subidos).
TOOL_FINGERPRINT = "4e733f8ed8a09c4bd5057a05ad36e82ccf4dff16c6bfc378630bc13649a798c4"


def _finding(surface=None, **overrides) -> Finding:
    reproduction = [ReproductionCall(tool="git_log", arguments={"ref": "; id"}, surface=surface)]
    defaults = {
        "case": "x", "rule_id": "cmdi-shell", "vuln_class": VulnClass.COMMAND_INJECTION,
        "tool": "git_log", "severity": "critical", "message": "m", "evidence": "Canario creado en /tmp/x",
        "validated": True, "parameter": "ref", "technique": "shell", "payload": "; id",
        "reproduction": reproduction, "surface": surface,
    }
    defaults.update(overrides)
    return Finding(**defaults)


def _json(findings) -> dict:
    return _build_json_payload(
        target="/tmp/case", classes=["command_injection"], fs_root="/tmp/lynceus-root", findings=findings,
        inconclusive_by_class={}, positive_controls_by_class={}, capabilities_by_class={},
        elapsed_seconds=1.0, environment=ENV,
    )


def _sarif(findings) -> dict:
    return build_sarif_report(
        target="/tmp/case", classes=["command_injection"], fs_root="/tmp/lynceus-root", findings=findings,
        inconclusive_by_class={}, positive_controls_by_class={}, capabilities_by_class={},
        elapsed_seconds=1.0, environment=ENV,
    )


def _sarif_result(findings) -> dict:
    return _sarif(findings)["runs"][0]["results"][0]


# -- JSON ---------------------------------------------------------------------

def test_json_tool_finding_has_no_surface_key_anywhere():
    vuln = _json([_finding()])["vulnerabilities"][0]

    assert "surface" not in vuln
    assert vuln["confirmations"][0]["reproduction"] == [{"tool": "git_log", "arguments": {"ref": "; id"}}]


def test_json_prompt_finding_declares_the_surface():
    vuln = _json([_finding(surface="prompt")])["vulnerabilities"][0]

    assert vuln["surface"] == "prompt"
    assert vuln["confirmations"][0]["reproduction"][0]["surface"] == "prompt"


def test_json_prompt_and_tool_with_the_same_name_and_parameter_are_two_vulnerabilities():
    payload = _json([_finding(), _finding(surface="prompt")])

    assert payload["summary"]["vulnerabilities_confirmed"] == 2
    assert [vuln.get("surface") for vuln in payload["vulnerabilities"]] == [None, "prompt"]


# -- SARIF --------------------------------------------------------------------

def test_sarif_tool_finding_has_no_surface_key_and_keeps_its_fingerprint():
    result = _sarif_result([_finding()])

    assert "surface" not in result["properties"]
    assert result["properties"]["confirmations"][0]["reproduction"] == [
        {"tool": "git_log", "arguments": {"ref": "; id"}}
    ]
    assert result["partialFingerprints"] == {"lynceus/case-tool-parameter-class/v1": TOOL_FINGERPRINT}
    assert result["message"]["text"].endswith("confirmada en la herramienta 'git_log', parámetro 'ref'")
    assert result["locations"][0]["logicalLocations"][0] == {"name": "git_log", "kind": "function"}


def test_sarif_prompt_finding_declares_the_surface_and_has_its_own_fingerprint():
    result = _sarif_result([_finding(surface="prompt")])

    assert result["properties"]["surface"] == "prompt"
    assert result["properties"]["confirmations"][0]["reproduction"][0]["surface"] == "prompt"
    assert "confirmada en el prompt 'git_log'" in result["message"]["text"]
    assert result["partialFingerprints"] != {"lynceus/case-tool-parameter-class/v1": TOOL_FINGERPRINT}
    assert result["partialFingerprints"] == _sarif_result([_finding(surface="prompt")])["partialFingerprints"]


def test_sarif_with_a_prompt_finding_still_validates_against_the_official_schema():
    from pathlib import Path

    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((Path(__file__).parent / "fixtures" / "sarif-schema-2.1.0.json").read_text())
    payload = _sarif([_finding(), _finding(surface="prompt"), _finding(surface="resource", parameter="uri")])

    assert list(jsonschema.Draft7Validator(schema).iter_errors(payload)) == []


# -- modelo, métricas, etiquetas, agrupado ---------------------------------------

def test_reproduction_call_dump_omits_surface_only_for_tools():
    assert ReproductionCall(tool="t", arguments={}).model_dump() == {"tool": "t", "arguments": {}}
    assert ReproductionCall(tool="t", arguments={}, surface="prompt").model_dump() == {
        "tool": "t", "arguments": {}, "surface": "prompt",
    }


def test_reproduction_call_rejects_an_unknown_surface():
    with pytest.raises(ValueError):
        ReproductionCall(tool="t", arguments={}, surface="tool")


def test_group_findings_separates_surfaces():
    groups = group_findings([_finding(), _finding(surface="prompt"), _finding()])

    assert [(group.surface, len(group.findings)) for group in groups] == [(None, 2), ("prompt", 1)]


def _label(surface=None) -> Label:
    return Label(case="x", vuln_class=VulnClass.COMMAND_INJECTION, tool="git_log", file="server.py",
                 parameter="ref", surface=surface)


def test_metrics_do_not_mix_a_prompt_with_a_tool_of_the_same_name():
    metrics = compute_metrics([_finding(surface="prompt")], {"x": [_label()]})

    assert (metrics.tp, metrics.fp, metrics.fn) == (0, 1, 1)


def test_metrics_match_a_prompt_finding_with_a_prompt_label():
    metrics = compute_metrics([_finding(surface="prompt"), _finding()], {"x": [_label("prompt"), _label()]})

    assert (metrics.tp, metrics.fp, metrics.fn) == (2, 0, 0)


def test_labels_yaml_accepts_surface_and_allows_the_same_tool_on_two_surfaces(tmp_path):
    case = tmp_path / "x"
    case.mkdir()
    (case / "labels.yaml").write_text(
        "case: x\nvulnerabilities:\n"
        "  - {class: ssrf, tool: fetch, file: server.py, parameter: url}\n"
        "  - {class: ssrf, tool: fetch, file: server.py, parameter: url, surface: prompt}\n"
    )

    labels = load_labels(tmp_path)["x"]

    assert [label.surface for label in labels] == [None, "prompt"]


def test_labels_yaml_still_rejects_a_true_duplicate(tmp_path):
    case = tmp_path / "x"
    case.mkdir()
    (case / "labels.yaml").write_text(
        "case: x\nvulnerabilities:\n"
        "  - {class: ssrf, tool: fetch, file: server.py, parameter: url, surface: prompt}\n"
        "  - {class: ssrf, tool: fetch, file: server.py, parameter: url, surface: prompt}\n"
    )

    with pytest.raises(ValueError, match="duplicada"):
        load_labels(tmp_path)


# -- --surfaces ---------------------------------------------------------------

def test_parse_surfaces_default_and_canonical_order():
    assert parse_surfaces("tools") == ("tools",)
    assert parse_surfaces(" TOOLS , tools ") == ("tools",)


@pytest.mark.parametrize("value", ["", ",", "tools,sockets"])
def test_parse_surfaces_rejects_empty_and_unknown_values(value):
    with pytest.raises(SurfacesError):
        parse_surfaces(value)


def test_parse_surfaces_rejects_surfaces_not_implemented_yet():
    with pytest.raises(SurfacesError, match="aún no implementada: resources"):
        parse_surfaces("tools,resources")


def test_parse_surfaces_accepts_prompts_in_canonical_order():
    assert parse_surfaces("prompts,tools") == ("tools", "prompts")
    assert parse_surfaces("prompts") == ("prompts",)


@pytest.mark.parametrize("command", [["scan", "."], ["bench"]])
def test_cli_rejects_an_invalid_surfaces_value_with_exit_2(command):
    result = runner.invoke(app, [*command, "--surfaces", "resources", "--plain"])

    assert result.exit_code == 2
    assert "Superficie aún no implementada: resources" in result.stdout
