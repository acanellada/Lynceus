import json
from pathlib import Path

import pytest

from lynceus_sec.cli_env import EnvironmentInfo
from lynceus_sec.cli_sarif import CAPABILITY_RULE_ID, build_sarif_report
from lynceus_sec.core.model import Finding, ReproductionCall, VulnClass

SCHEMA_PATH = Path(__file__).parent / "fixtures" / "sarif-schema-2.1.0.json"
MSSS_URL = "https://github.com/mcp-security-standard/mcp-server-security-standard"

ENV = EnvironmentInfo(
    lynceus_version="0.0.1",
    sandbox_image="lynceus-sandbox:0.1",
    sandbox_image_id="sha256:deadbeef",
    base_image_ref="python:3.12-slim@sha256:aa94",
    declared_python_version="3.12",
    declared_mcp_version="1.30.0",
)

_RULE_ID = {
    VulnClass.COMMAND_INJECTION: "lynceus/command-injection",
    VulnClass.PATH_TRAVERSAL: "lynceus/path-traversal",
    VulnClass.SSRF: "lynceus/ssrf",
}


def _finding(vuln_class, technique):
    return Finding(
        case="x", rule_id=f"r-{technique}", vuln_class=vuln_class, tool="t", severity="high", message="m",
        evidence="e", validated=True, parameter="p", technique=technique, payload="x",
        reproduction=[ReproductionCall(tool="t", arguments={"p": "x"})],
    )


def _capability(bypassable_filter):
    return {
        "command_injection": [
            {
                "tool": "run_shell", "parameter": "command", "probe": None, "confirmations": [],
                "bypassable_filter": bypassable_filter, "blocked_techniques": [],
            }
        ]
    }


def _build(**overrides) -> dict:
    defaults = {
        "target": "/tmp/case", "classes": ["command_injection"], "fs_root": "/tmp/lynceus-root",
        "findings": [], "inconclusive_by_class": {}, "positive_controls_by_class": {},
        "capabilities_by_class": {}, "elapsed_seconds": 1.0, "environment": ENV,
    }
    defaults.update(overrides)
    return build_sarif_report(**defaults)


def _rules(payload):
    return {rule["id"]: rule for rule in payload["runs"][0]["tool"]["driver"]["rules"]}


def _results(payload):
    return payload["runs"][0]["results"]


def test_rule_tags_are_the_controls_each_class_can_emit():
    rules = _rules(_build())
    assert rules["lynceus/command-injection"]["properties"]["tags"] == [
        "external/msss/MCP-EXEC-01", "external/msss/MCP-EXEC-03",
    ]
    assert rules["lynceus/path-traversal"]["properties"]["tags"] == [
        "external/msss/MCP-FS-01", "external/msss/MCP-FS-02",
    ]
    assert rules["lynceus/ssrf"]["properties"]["tags"] == ["external/msss/MCP-NET-01"]
    assert rules[CAPABILITY_RULE_ID]["properties"]["tags"] == [
        "external/msss/MCP-EXEC-01", "external/msss/MCP-EXEC-02",
    ]
    for rule in rules.values():
        assert rule["properties"]["msss_version"] == "0.1.0"


def test_rule_keeps_cwe_property_and_has_no_help_uri():
    rules = _rules(_build())
    assert rules["lynceus/path-traversal"]["properties"]["cwe"] == "CWE-22"
    for rule in rules.values():
        assert "helpUri" not in rule


def test_rule_help_links_to_msss_repository_in_text_and_markdown():
    for rule in _rules(_build()).values():
        assert MSSS_URL in rule["help"]["text"]
        assert f"]({MSSS_URL})" in rule["help"]["markdown"]
        assert "MSSS 0.1.0" in rule["help"]["text"]


def test_rule_help_keeps_the_cwe_link():
    rule = _rules(_build())["lynceus/ssrf"]
    assert "https://cwe.mitre.org/data/definitions/918.html" in rule["help"]["text"]
    assert "https://cwe.mitre.org/data/definitions/918.html" in rule["help"]["markdown"]


def test_result_tags_and_controls_for_cmdi_shell_and_argument_injection():
    findings = [
        _finding(VulnClass.COMMAND_INJECTION, "shell_semicolon_bare"),
        _finding(VulnClass.COMMAND_INJECTION, "argument_injection_output_bare"),
    ]
    (result,) = _results(_build(findings=findings))
    props = result["properties"]
    assert props["tags"] == ["external/msss/MCP-EXEC-01", "external/msss/MCP-EXEC-03"]
    assert props["msss_version"] == "0.1.0"
    assert props["controls"] == [{"id": "MCP-EXEC-01", "level": "L1"}, {"id": "MCP-EXEC-03", "level": "L2"}]
    assert [c["controls"][0]["id"] for c in props["confirmations"]] == ["MCP-EXEC-01", "MCP-EXEC-03"]


def test_result_symlink_adds_fs_02_only_without_direct_escape():
    alone = _results(_build(findings=[_finding(VulnClass.PATH_TRAVERSAL, "symlink")]))[0]["properties"]
    assert alone["tags"] == ["external/msss/MCP-FS-01", "external/msss/MCP-FS-02"]

    with_direct = _results(
        _build(findings=[_finding(VulnClass.PATH_TRAVERSAL, "symlink"), _finding(VulnClass.PATH_TRAVERSAL, "dotdot_outside")])
    )[0]["properties"]
    assert with_direct["tags"] == ["external/msss/MCP-FS-01"]


def test_result_sibling_is_fs_01_and_ssrf_is_net_01():
    sibling = _results(_build(findings=[_finding(VulnClass.PATH_TRAVERSAL, "absolute_sibling")]))[0]
    assert sibling["properties"]["tags"] == ["external/msss/MCP-FS-01"]
    ssrf = _results(_build(findings=[_finding(VulnClass.SSRF, "file_canary")]))[0]
    assert ssrf["properties"]["tags"] == ["external/msss/MCP-NET-01"]


def test_capability_result_tags_follow_bypassable_filter():
    plain = _results(_build(capabilities_by_class=_capability(False)))[0]
    assert plain["ruleId"] == CAPABILITY_RULE_ID
    assert plain["level"] == "note"
    assert plain["properties"]["tags"] == ["external/msss/MCP-EXEC-01"]

    bypassable = _results(_build(capabilities_by_class=_capability(True)))[0]
    assert bypassable["properties"]["tags"] == ["external/msss/MCP-EXEC-01", "external/msss/MCP-EXEC-02"]
    assert bypassable["properties"]["controls"] == [
        {"id": "MCP-EXEC-01", "level": "L1"}, {"id": "MCP-EXEC-02", "level": "L2"},
    ]


def test_fingerprints_do_not_depend_on_controls():
    a = _results(_build(findings=[_finding(VulnClass.PATH_TRAVERSAL, "symlink")]))[0]["partialFingerprints"]
    b = _results(_build(findings=[_finding(VulnClass.PATH_TRAVERSAL, "absolute_outside")]))[0]["partialFingerprints"]
    assert a == b


def test_sarif_with_msss_validates_against_official_schema():
    jsonschema = pytest.importorskip("jsonschema")
    validator = jsonschema.Draft7Validator(json.loads(SCHEMA_PATH.read_text()))
    payload = _build(
        findings=[
            _finding(VulnClass.COMMAND_INJECTION, "shell_pipe_bare"),
            _finding(VulnClass.PATH_TRAVERSAL, "symlink"),
            _finding(VulnClass.SSRF, "host_url"),
        ],
        capabilities_by_class=_capability(True),
    )
    assert list(validator.iter_errors(payload)) == []
