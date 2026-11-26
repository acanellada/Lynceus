import pytest

from lynceus_sec.core import msss
from lynceus_sec.core.model import VulnClass
from lynceus_sec.validator.payloads import (
    build_path_traversal_payloads,
    build_path_traversal_write_payloads,
    build_payloads,
    build_ssrf_payloads,
)

CMDI = VulnClass.COMMAND_INJECTION
PTRAV = VulnClass.PATH_TRAVERSAL
SSRF = VulnClass.SSRF


def _ids(controls):
    return [control.id for control in controls]


def test_version_and_repository():
    assert msss.MSSS_VERSION == "0.1.0"
    assert msss.MSSS_REPOSITORY_URL == "https://github.com/mcp-security-standard/mcp-server-security-standard"


def test_levels():
    levels = {c.id: c.level for c in (msss.EXEC_01, msss.EXEC_02, msss.EXEC_03, msss.FS_01, msss.FS_02, msss.NET_01)}
    assert levels == {
        "MCP-EXEC-01": "L1", "MCP-EXEC-02": "L2", "MCP-EXEC-03": "L2",
        "MCP-FS-01": "L1", "MCP-FS-02": "L1", "MCP-NET-01": "L1",
    }


def test_sarif_tag_format_and_label():
    assert msss.EXEC_01.sarif_tag == "external/msss/MCP-EXEC-01"
    assert msss.EXEC_03.label() == "MCP-EXEC-03 (L2)"
    assert msss.FS_01.as_dict() == {"id": "MCP-FS-01", "level": "L1"}


def test_every_emitted_technique_is_explicitly_mapped():
    emitted = {
        CMDI: [p.technique for p in build_payloads()],
        PTRAV: [p.technique for p in build_path_traversal_payloads()]
        + [p.technique for p in build_path_traversal_write_payloads()],
        SSRF: [p.technique for p in build_ssrf_payloads("receiver", "10.0.0.2")],
    }
    for vuln_class, techniques in emitted.items():
        assert techniques
        for technique in techniques:
            assert msss.is_mapped(vuln_class, technique), (vuln_class, technique)
    assert not msss.is_mapped(PTRAV, "technique_that_does_not_exist")


@pytest.mark.parametrize("technique", [
    "shell_semicolon_bare", "shell_and_prefixed", "shell_pipe_bare", "shell_newline_prefixed",
    "command_substitution_bare", "backticks_prefixed",
])
def test_cmdi_shell_techniques_map_to_exec_01(technique):
    assert _ids(msss.controls_by_technique(CMDI, [technique])[technique]) == ["MCP-EXEC-01"]


@pytest.mark.parametrize("technique", ["argument_injection_output_bare", "argument_injection_output_prefixed"])
def test_cmdi_argument_injection_maps_to_exec_03_only(technique):
    assert _ids(msss.controls_by_technique(CMDI, [technique])[technique]) == ["MCP-EXEC-03"]


def test_cmdi_group_unions_shell_and_argument_controls():
    controls = msss.group_controls(CMDI, ["argument_injection_output_bare", "shell_semicolon_bare"])
    assert _ids(controls) == ["MCP-EXEC-01", "MCP-EXEC-03"]


@pytest.mark.parametrize("technique", [
    "absolute_outside", "dotdot_outside", "dotslash_outside", "absolute_sibling", "dotdot_sibling",
    "absolute_outside_write", "dotdot_outside_write", "dotslash_outside_write",
    "absolute_sibling_write", "dotdot_sibling_write",
])
def test_ptrav_non_symlink_techniques_map_to_fs_01_only(technique):
    assert _ids(msss.controls_by_technique(PTRAV, [technique])[technique]) == ["MCP-FS-01"]


@pytest.mark.parametrize("technique", ["symlink", "symlink_write"])
def test_ptrav_symlink_alone_adds_fs_02(technique):
    assert _ids(msss.controls_by_technique(PTRAV, [technique])[technique]) == ["MCP-FS-01", "MCP-FS-02"]


@pytest.mark.parametrize("direct", ["absolute_outside", "dotdot_outside", "dotslash_outside"])
def test_ptrav_symlink_with_direct_read_escape_is_only_fs_01(direct):
    by_technique = msss.controls_by_technique(PTRAV, ["symlink", direct])
    assert _ids(by_technique["symlink"]) == ["MCP-FS-01"]
    assert _ids(msss.group_controls(PTRAV, ["symlink", direct])) == ["MCP-FS-01"]


@pytest.mark.parametrize("direct", ["absolute_outside_write", "dotdot_outside_write", "dotslash_outside_write"])
def test_ptrav_symlink_write_with_direct_write_escape_is_only_fs_01(direct):
    by_technique = msss.controls_by_technique(PTRAV, ["symlink_write", direct])
    assert _ids(by_technique["symlink_write"]) == ["MCP-FS-01"]


def test_ptrav_direction_is_respected_for_fs_02():
    # Escape directo de escritura no anula FS-02 de un symlink de lectura, y viceversa.
    read_symlink = msss.controls_by_technique(PTRAV, ["symlink", "absolute_outside_write"])
    assert _ids(read_symlink["symlink"]) == ["MCP-FS-01", "MCP-FS-02"]
    write_symlink = msss.controls_by_technique(PTRAV, ["symlink_write", "absolute_outside"])
    assert _ids(write_symlink["symlink_write"]) == ["MCP-FS-01", "MCP-FS-02"]


def test_ptrav_sibling_does_not_cancel_fs_02():
    # Solo las salidas directas (*_outside) cuentan; el prefijo hermano es FS-01.
    by_technique = msss.controls_by_technique(PTRAV, ["symlink", "absolute_sibling"])
    assert _ids(by_technique["symlink"]) == ["MCP-FS-01", "MCP-FS-02"]
    assert _ids(by_technique["absolute_sibling"]) == ["MCP-FS-01"]


def test_ptrav_mixed_directions_group_union():
    controls = msss.group_controls(PTRAV, ["symlink", "dotdot_outside", "symlink_write"])
    assert _ids(controls) == ["MCP-FS-01", "MCP-FS-02"]  # FS-02 por la escritura


@pytest.mark.parametrize("technique", ["host_url", "ip_url", "file_canary"])
def test_ssrf_techniques_map_to_net_01_only(technique):
    assert _ids(msss.controls_by_technique(SSRF, [technique])[technique]) == ["MCP-NET-01"]


def test_unknown_technique_falls_back_to_class_default():
    assert _ids(msss.group_controls(CMDI, ["new_technique_bare"])) == ["MCP-EXEC-01"]
    assert _ids(msss.group_controls(PTRAV, ["new_technique"])) == ["MCP-FS-01"]
    assert _ids(msss.group_controls(SSRF, ["new_technique"])) == ["MCP-NET-01"]


def test_capability_controls():
    assert _ids(msss.capability_controls(False)) == ["MCP-EXEC-01"]
    assert _ids(msss.capability_controls(True)) == ["MCP-EXEC-01", "MCP-EXEC-02"]


def test_rule_controls_cover_everything_a_class_can_emit():
    techniques = {
        CMDI: [p.technique for p in build_payloads()],
        PTRAV: [p.technique for p in build_path_traversal_payloads()]
        + [p.technique for p in build_path_traversal_write_payloads()],
        SSRF: [p.technique for p in build_ssrf_payloads("receiver", "10.0.0.2")],
    }
    for vuln_class, names in techniques.items():
        emitted = set(msss.group_controls(vuln_class, names))
        assert emitted <= set(msss.rule_controls(vuln_class))
    assert _ids(msss.rule_controls(CMDI)) == ["MCP-EXEC-01", "MCP-EXEC-03"]
    assert _ids(msss.rule_controls(PTRAV)) == ["MCP-FS-01", "MCP-FS-02"]
    assert _ids(msss.rule_controls(SSRF)) == ["MCP-NET-01"]


def test_serialize_and_format():
    controls = (msss.FS_01, msss.FS_02)
    assert msss.serialize_controls(controls) == [
        {"id": "MCP-FS-01", "level": "L1"}, {"id": "MCP-FS-02", "level": "L1"},
    ]
    assert msss.format_controls(controls) == "MCP-FS-01 (L1), MCP-FS-02 (L1)"
