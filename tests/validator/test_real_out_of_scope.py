"""`out_of_scope` en `expected`: lo que el aviso nombra pero ningún oráculo actual
puede ver queda fuera de tp/fn/fp, se muestra por versión y en un contador junto al
`Global`, y avisa si Lynceus llega a confirmarlo. El motivo es obligatorio."""

from unittest.mock import patch

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from lynceus_sec.cli import app
from lynceus_sec.core.model import Finding, ReproductionCall, VulnClass
from lynceus_sec.validator import build as build_mod
from lynceus_sec.validator import real_bench
from lynceus_sec.validator.real_manifest import RealManifest, load_real_manifests

runner = CliRunner()
REASON = "El aviso lo nombra, pero ningún oráculo actual observa sus efectos"


def _manifest(expected=None, **overrides):
    data = {
        "id": "cve-test", "cve": "CVE-TEST", "advisory": "https://example.com/a", "class": "command_injection",
        "repo": "https://example.com/repo.git", "requirements": "requirements.txt", "entry": "server.py",
        "versions": [
            {
                "label": "vulnerable", "commit": "a" * 40,
                "expected": expected if expected is not None else [
                    {"tool": "git_diff", "parameter": "target"},
                    {"tool": "git_checkout", "parameter": "branch_name", "out_of_scope": REASON},
                ],
            },
            {"label": "fixed", "commit": "b" * 40},
        ],
    }
    data.update(overrides)
    return RealManifest.model_validate(data)


def _finding(tool, parameter, surface=None):
    return Finding(
        case="x", rule_id="r", vuln_class=VulnClass.COMMAND_INJECTION, tool=tool, severity="critical", message="m",
        validated=True, parameter=parameter, technique="argument_injection_output_bare", surface=surface,
        evidence="Canario creado", reproduction=[ReproductionCall(tool=tool, arguments={parameter: "--output=/tmp/x"})],
    )


# -- el manifiesto -----------------------------------------------------------------------------

def test_the_reason_is_kept_and_stripped():
    manifest = _manifest([{"tool": "t", "parameter": "p", "out_of_scope": f"  {REASON}  "}])
    assert manifest.versions[0].expected[0].out_of_scope == REASON


@pytest.mark.parametrize("reason", ["", "   ", "x" * 301, "dos\nlíneas", True, 3])
def test_the_reason_is_mandatory_and_must_be_one_short_line(reason):
    with pytest.raises(ValidationError):
        _manifest([{"tool": "t", "parameter": "p", "out_of_scope": reason}])


def test_an_entry_cannot_be_both_in_and_out_of_scope():
    with pytest.raises(ValidationError, match="dentro y fuera de alcance"):
        _manifest([{"tool": "t", "parameter": "p"}, {"tool": "t", "parameter": "p", "out_of_scope": REASON}])


def test_the_same_tool_and_parameter_on_another_surface_is_a_different_entry():
    manifest = _manifest([
        {"tool": "fetch", "parameter": "url"},
        {"tool": "fetch", "parameter": "url", "surface": "prompt", "out_of_scope": REASON},
    ])
    assert len(manifest.versions[0].expected) == 2


# -- la comparación -----------------------------------------------------------------------------

def _patch_pipeline(monkeypatch, tmp_path, findings):
    monkeypatch.setattr(real_bench.real_source, "clone_repo_once", lambda repo, cache_root=None: tmp_path)
    monkeypatch.setattr(real_bench.real_source, "prepare_version_source", lambda *a, **k: tmp_path)
    monkeypatch.setattr(real_bench.real_source, "commit_date", lambda *a, **k: "2026-01-01")
    monkeypatch.setattr(
        build_mod, "run_build",
        lambda target, requirements, **k: build_mod.BuildResult(
            tag="lynceus-target:aaaaaaaaaaaa", resolved_path=tmp_path / "r", cache_dir=tmp_path, versions=[],
            skipped_image_build=True,
        ),
    )
    monkeypatch.setattr(real_bench, "validate_case_for", lambda vc: (lambda target, **kw: (findings, [], [])))


def _run(manifest, version_index=0, **kwargs):
    return real_bench._run_one_version(
        manifest, manifest.versions[version_index], jobs=1, ctx=None, cache_root=None, **kwargs
    )


def test_out_of_scope_entries_are_not_expected_and_cost_no_false_negative(monkeypatch, tmp_path):
    _patch_pipeline(monkeypatch, tmp_path, [_finding("git_diff", "target")])
    result = _run(_manifest())
    assert result.expected == [("git_diff", "target")]
    assert (result.tp, result.fp, result.fn) == (1, 0, 0)
    assert result.out_of_scope == [(("git_checkout", "branch_name"), REASON)]
    assert result.out_of_scope_confirmed == []


def test_confirming_an_out_of_scope_entry_is_neither_tp_nor_fp_and_is_flagged(monkeypatch, tmp_path):
    _patch_pipeline(monkeypatch, tmp_path, [_finding("git_diff", "target"), _finding("git_checkout", "branch_name")])
    result = _run(_manifest())
    assert (result.tp, result.fp, result.fn) == (1, 0, 0)
    assert result.out_of_scope_confirmed == [("git_checkout", "branch_name")]
    assert ("git_checkout", "branch_name") in result.found  # sigue en lo obtenido


def test_other_unexpected_findings_are_still_false_positives(monkeypatch, tmp_path):
    _patch_pipeline(monkeypatch, tmp_path, [_finding("git_diff", "target"), _finding("git_show", "revision")])
    assert _run(_manifest()).fp == 1


def test_a_missing_in_scope_entry_is_still_a_false_negative(monkeypatch, tmp_path):
    _patch_pipeline(monkeypatch, tmp_path, [])
    result = _run(_manifest())
    assert (result.tp, result.fp, result.fn) == (0, 0, 1)  # solo git_diff; git_checkout no cuenta


def test_out_of_scope_entries_of_a_surface_that_is_not_attacked_are_not_listed(monkeypatch, tmp_path):
    _patch_pipeline(monkeypatch, tmp_path, [])
    manifest = _manifest([{"tool": "fetch", "parameter": "url", "surface": "prompt", "out_of_scope": REASON}])
    assert _run(manifest).out_of_scope == []
    assert len(_run(manifest, surfaces=("tools", "prompts")).out_of_scope) == 1


def test_the_counter_ignores_versions_that_could_not_run(monkeypatch, tmp_path):
    _patch_pipeline(monkeypatch, tmp_path, [_finding("git_diff", "target")])
    ok = _run(_manifest())
    broken = _run(_manifest())
    broken.error = "build falló"
    assert len(real_bench._assemble_real_result([ok]).out_of_scope) == 1
    assert real_bench._assemble_real_result([ok, broken]).out_of_scope == real_bench._assemble_real_result([ok]).out_of_scope


def test_the_shipped_git_manifest_expects_git_checkout_in_scope_and_none_is_out_of_scope():
    manifests = {m.id: m for m in load_real_manifests()}
    git = manifests["mcp-server-git-argument-injection-68144"]
    assert [(e.tool, e.parameter, e.out_of_scope) for e in git.versions[0].expected] == [
        ("git_diff", "target", None),
        ("git_checkout", "branch_name", None),  # confirmada por lectura de ficheros (--pathspec-from-file)
    ]
    assert git.versions[1].expected == []
    # Ninguna entrada de la suite real está hoy fuera de alcance (el mecanismo sigue disponible).
    assert all(e.out_of_scope is None for m in manifests.values() for v in m.versions for e in v.expected)


# -- la salida del bench ---------------------------------------------------------------------------

def _bench_output(version_results, manifest):
    fake = real_bench._assemble_real_result(version_results)
    with patch("lynceus_sec.cli.load_real_manifests", return_value=[manifest]), \
         patch("lynceus_sec.cli.real_bench.run_real_benchmark", return_value=fake):
        return runner.invoke(app, ["bench", "--suite", "real", "--classes", "command_injection", "--plain"])


def _version_result(**overrides):
    base = {
        "manifest_id": "cve-test", "cve": "CVE-TEST", "vuln_class": VulnClass.COMMAND_INJECTION, "label": "vulnerable",
        "expected": [("git_diff", "target")], "found": [("git_diff", "target")], "image_tag": "lynceus-target:abc123def456",
        "tp": 1, "out_of_scope": [(("git_checkout", "branch_name"), REASON)],
    }
    base.update(overrides)
    return real_bench.RealVersionResult(**base)


def test_the_bench_shows_the_entry_per_version_and_a_counter_right_after_the_global_line():
    result = _bench_output([_version_result()], _manifest())
    assert result.exit_code == 0, result.stdout
    lines = result.stdout.splitlines()
    version_line = next(line for line in lines if "version=vulnerable" in line)
    assert f"fuera_de_alcance=git_checkout/branch_name ({REASON})" in version_line
    assert "resultado=OK" in version_line
    global_index = next(i for i, line in enumerate(lines) if line.startswith("Global:"))
    assert lines[global_index].startswith("Global: tp=1 fp=0 fn=0")
    assert lines[global_index + 1] == "fuera de alcance: 1 (git_checkout/branch_name)"
    assert "AVISO" not in result.stdout


def test_the_bench_warns_with_the_reproduction_when_an_out_of_scope_entry_is_confirmed():
    confirmed = _version_result(
        found=[("git_diff", "target"), ("git_checkout", "branch_name")],
        findings=[_finding("git_checkout", "branch_name")],
        out_of_scope_confirmed=[("git_checkout", "branch_name")],
    )
    result = _bench_output([confirmed], _manifest())
    assert "fuera de alcance: 1 (git_checkout/branch_name)" in result.stdout
    assert "AVISO: git_checkout/branch_name (versión vulnerable" in result.stdout
    assert "pásalo a `expected`" in result.stdout
    assert "reproduccion=git_checkout(branch_name='--output=/tmp/x')" in result.stdout
    assert "hallazgos no esperados" not in result.stdout  # no se trata además como un falso positivo
    assert "Global: tp=1 fp=0 fn=0" in result.stdout


def test_without_out_of_scope_entries_the_output_has_no_extra_lines():
    plain = _version_result(out_of_scope=[])
    result = _bench_output([plain], _manifest([{"tool": "git_diff", "parameter": "target"}]))
    assert "fuera de alcance" not in result.stdout and "fuera_de_alcance" not in result.stdout
