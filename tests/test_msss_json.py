import json
from contextlib import ExitStack
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from lynceus_sec.cli import app
from lynceus_sec.core.model import Finding, ReproductionCall, VulnClass

runner = CliRunner()


@pytest.fixture
def case_dir(tmp_path):
    target = tmp_path / "case"
    target.mkdir()
    (target / "server.py").write_text("# dummy server.py\n")
    return target


def _finding(vuln_class, rule_prefix, technique, tool="t", parameter="p"):
    return Finding(
        case="x", rule_id=f"{rule_prefix}-{technique}", vuln_class=vuln_class, tool=tool, severity="high",
        message="m", evidence="e", validated=True, parameter=parameter, technique=technique, payload="x",
        reproduction=[ReproductionCall(tool=tool, arguments={parameter: "x"})],
    )


def _capability(bypassable_filter):
    capability = {
        "tool": "run_shell", "parameter": "command", "probe": None, "confirmations": [],
        "blocked_techniques": [],
    }
    if bypassable_filter is not None:
        capability["bypassable_filter"] = bypassable_filter
    return capability


def _scan_json(case_dir, tmp_path, *, cmdi=([], [], []), ptrav=([], [], []), ssrf=([], [])):
    json_path = tmp_path / "out.json"
    with ExitStack() as stack:
        stack.enter_context(patch("lynceus_sec.validator.cmdi.validate_case", return_value=cmdi))
        stack.enter_context(patch("lynceus_sec.validator.ptrav.validate_case", return_value=ptrav))
        stack.enter_context(patch("lynceus_sec.validator.ssrf.validate_case", return_value=ssrf))
        runner.invoke(app, ["scan", str(case_dir), "--plain", "--json", str(json_path)])
    return json.loads(json_path.read_text())


def _ids(controls):
    return [control["id"] for control in controls]


def test_json_keeps_schema_version_and_adds_msss_version(case_dir, tmp_path):
    payload = _scan_json(case_dir, tmp_path)
    assert payload["schema_version"] == 2
    assert payload["msss_version"] == "0.1.0"


def test_json_cmdi_confirmations_and_group_controls(case_dir, tmp_path):
    findings = [
        _finding(VulnClass.COMMAND_INJECTION, "cmdi", "shell_semicolon_bare"),
        _finding(VulnClass.COMMAND_INJECTION, "cmdi", "argument_injection_output_bare"),
    ]
    payload = _scan_json(case_dir, tmp_path, cmdi=(findings, [], []))
    vuln = payload["vulnerabilities"][0]
    assert vuln["controls"] == [{"id": "MCP-EXEC-01", "level": "L1"}, {"id": "MCP-EXEC-03", "level": "L2"}]
    assert [_ids(c["controls"]) for c in vuln["confirmations"]] == [["MCP-EXEC-01"], ["MCP-EXEC-03"]]


def test_json_ptrav_symlink_without_direct_escape_adds_fs_02(case_dir, tmp_path):
    findings = [_finding(VulnClass.PATH_TRAVERSAL, "ptrav", "symlink")]
    payload = _scan_json(case_dir, tmp_path, ptrav=(findings, [], []))
    vuln = payload["vulnerabilities"][0]
    assert _ids(vuln["controls"]) == ["MCP-FS-01", "MCP-FS-02"]
    assert _ids(vuln["confirmations"][0]["controls"]) == ["MCP-FS-01", "MCP-FS-02"]


def test_json_ptrav_symlink_with_direct_escape_is_only_fs_01(case_dir, tmp_path):
    findings = [
        _finding(VulnClass.PATH_TRAVERSAL, "ptrav", "symlink"),
        _finding(VulnClass.PATH_TRAVERSAL, "ptrav", "absolute_outside"),
    ]
    payload = _scan_json(case_dir, tmp_path, ptrav=(findings, [], []))
    vuln = payload["vulnerabilities"][0]
    assert _ids(vuln["controls"]) == ["MCP-FS-01"]
    assert [_ids(c["controls"]) for c in vuln["confirmations"]] == [["MCP-FS-01"], ["MCP-FS-01"]]


def test_json_ptrav_sibling_is_fs_01(case_dir, tmp_path):
    findings = [_finding(VulnClass.PATH_TRAVERSAL, "ptrav", "absolute_sibling")]
    payload = _scan_json(case_dir, tmp_path, ptrav=(findings, [], []))
    assert _ids(payload["vulnerabilities"][0]["controls"]) == ["MCP-FS-01"]


def test_json_ssrf_file_canary_is_only_net_01(case_dir, tmp_path):
    findings = [_finding(VulnClass.SSRF, "ssrf", "file_canary")]
    payload = _scan_json(case_dir, tmp_path, ssrf=(findings, []))
    assert _ids(payload["vulnerabilities"][0]["controls"]) == ["MCP-NET-01"]


@pytest.mark.parametrize(
    ("bypassable_filter", "expected"),
    [(None, ["MCP-EXEC-01"]), (False, ["MCP-EXEC-01"]), (True, ["MCP-EXEC-01", "MCP-EXEC-02"])],
)
def test_json_capability_controls(case_dir, tmp_path, bypassable_filter, expected):
    payload = _scan_json(case_dir, tmp_path, cmdi=([], [], [_capability(bypassable_filter)]))
    capability = payload["capabilities"]["command_injection"][0]
    assert _ids(capability["controls"]) == expected
    assert payload["vulnerabilities"] == []
