from rich.console import Console

from lynceus_sec.cli_env import EnvironmentInfo
from lynceus_sec.cli_html import build_html_report
from lynceus_sec.cli_render import render_capabilities, render_findings_table
from lynceus_sec.core.model import Finding, ReproductionCall, VulnClass

ENV = EnvironmentInfo(
    lynceus_version="0.0.1",
    sandbox_image="lynceus-sandbox:0.1",
    sandbox_image_id="sha256:deadbeef",
    base_image_ref="python:3.12-slim@sha256:aa94",
    declared_python_version="3.12",
    declared_mcp_version="1.30.0",
)


def _ptrav(technique):
    return Finding(
        case="x", rule_id=f"ptrav-{technique}", vuln_class=VulnClass.PATH_TRAVERSAL, tool="read_file",
        severity="high", message="m", evidence="e", validated=True, parameter="path", technique=technique,
        payload="p", reproduction=[ReproductionCall(tool="read_file", arguments={"path": "p"})],
    )


def _capability(bypassable_filter):
    return {
        "command_injection": [
            {
                "tool": "run_shell", "parameter": "command", "probe": None,
                "confirmations": [{"technique": "shell_semicolon_bare", "reproduction": [], "evidence": "x"}],
                "blocked_techniques": ["shell_pipe_bare"] if bypassable_filter else [],
                "bypassable_filter": bypassable_filter,
            }
        ]
    }


def _console():
    return Console(no_color=True, force_terminal=False, soft_wrap=True, width=200)


def _html(findings=(), capabilities=None):
    return build_html_report(
        target="/tmp/case", classes=["path_traversal"], findings=list(findings), inconclusive_by_class={},
        fs_root="/tmp/lynceus-root", positive_controls_by_class={}, capabilities_by_class=capabilities or {},
        elapsed_seconds=1.0, environment=ENV,
    )


def test_plain_terminal_shows_controls_for_group_and_each_technique(capsys):
    render_findings_table(_console(), [_ptrav("symlink")], plain=True)
    out = capsys.readouterr().out
    assert "msss=MCP-FS-01 (L1), MCP-FS-02 (L1)" in out


def test_plain_terminal_symlink_with_direct_escape_has_only_fs_01(capsys):
    render_findings_table(_console(), [_ptrav("symlink"), _ptrav("absolute_outside")], plain=True)
    out = capsys.readouterr().out
    assert "MCP-FS-01 (L1)" in out
    assert "MCP-FS-02" not in out


def test_rich_terminal_shows_msss_version_and_controls(capsys):
    render_findings_table(_console(), [_ptrav("absolute_sibling")], plain=False)
    out = capsys.readouterr().out
    assert "MSSS 0.1.0: MCP-FS-01 (L1)" in out
    assert "MCP-FS-02" not in out


def test_plain_terminal_capability_controls(capsys):
    render_capabilities(_console(), _capability(False), plain=True)
    out = capsys.readouterr().out
    assert "msss=MCP-EXEC-01 (L1)" in out
    assert "MCP-EXEC-02" not in out


def test_plain_terminal_capability_with_bypassable_filter_adds_exec_02(capsys):
    render_capabilities(_console(), _capability(True), plain=True)
    assert "msss=MCP-EXEC-01 (L1), MCP-EXEC-02 (L2)" in capsys.readouterr().out


def test_rich_terminal_capability_controls(capsys):
    render_capabilities(_console(), _capability(True), plain=False)
    assert "MSSS 0.1.0: MCP-EXEC-01 (L1), MCP-EXEC-02 (L2)" in capsys.readouterr().out


def test_html_shows_controls_for_group_and_each_technique():
    html_out = _html(findings=[_ptrav("symlink")])
    assert "MSSS 0.1.0: MCP-FS-01 (L1), MCP-FS-02 (L1)" in html_out
    assert "MSSS: MCP-FS-01 (L1), MCP-FS-02 (L1)" in html_out


def test_html_symlink_with_direct_escape_has_only_fs_01():
    html_out = _html(findings=[_ptrav("symlink"), _ptrav("dotdot_outside")])
    assert "MCP-FS-01 (L1)" in html_out
    assert "MCP-FS-02" not in html_out


def test_html_capability_controls():
    assert "MSSS 0.1.0: MCP-EXEC-01 (L1)</p>" in _html(capabilities=_capability(False))
    html_out = _html(capabilities=_capability(True))
    assert "MSSS 0.1.0: MCP-EXEC-01 (L1), MCP-EXEC-02 (L2)</p>" in html_out
