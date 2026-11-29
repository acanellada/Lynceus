"""Valor por defecto de `--surfaces` en `scan` y `bench`: `tools,prompts` en la
CLI; `DEFAULT_SURFACES` (solo `tools`) sigue siendo el de la API de librería, y
`--surfaces tools` reproduce las llamadas de antes (sin kwarg `surfaces`)."""

import re
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from lynceus_sec.cli import app
from lynceus_sec.core.metrics import compute_metrics
from lynceus_sec.core.surfaces import CLI_DEFAULT_SURFACES, DEFAULT_SURFACES
from lynceus_sec.validator.bench import CLASS_CONFIG, BenchResult

runner = CliRunner()

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")


@pytest.fixture
def case_dir(tmp_path):
    target = tmp_path / "case"
    target.mkdir()
    (target / "server.py").write_text("# dummy server.py\n")
    return target


def _empty_result(class_name, **_kwargs):
    return BenchResult(
        class_name=class_name, vuln_class=CLASS_CONFIG[class_name]["vuln_class"], case_results=[],
        all_findings=[], labels={}, inconclusive_by_case={}, metrics=compute_metrics([], {}),
        missed_due_to_inconclusive=0,
    )


def _scan(case_dir, *extra):
    with patch("lynceus_sec.validator.cmdi.validate_case", return_value=([], [])) as cmdi, \
         patch("lynceus_sec.validator.ptrav.validate_case", return_value=([], [])) as ptrav, \
         patch("lynceus_sec.validator.ssrf.validate_case", return_value=([], [])) as ssrf:
        result = runner.invoke(app, ["scan", str(case_dir), "--plain", *extra])
    assert result.exit_code == 0, result.stdout
    return cmdi, ptrav, ssrf


def _bench(*extra):
    with patch("lynceus_sec.cli.run_class_benchmark", side_effect=_empty_result) as bench:
        result = runner.invoke(app, ["bench", "--plain", *extra])
    assert result.exit_code == 0, result.stdout
    return bench


# -- las constantes -----------------------------------------------------------

def test_cli_default_is_tools_and_prompts_and_api_default_is_still_tools_only():
    assert CLI_DEFAULT_SURFACES == ("tools", "prompts")
    assert DEFAULT_SURFACES == ("tools",)


def test_validator_api_default_is_still_tools_only():
    from lynceus_sec.validator import cmdi, ptrav, ssrf
    from lynceus_sec.validator.common import DEFAULT_SURFACES as validator_default

    assert validator_default == ("tools",)
    for module in (cmdi, ptrav, ssrf):
        assert module.validate_case.__kwdefaults__["surfaces"] == ("tools",)


# -- scan ---------------------------------------------------------------------

def test_scan_default_attacks_tools_and_prompts(case_dir):
    mocks = _scan(case_dir)
    for mock in mocks:
        mock.assert_called_once()
        assert mock.call_args.kwargs["surfaces"] == ("tools", "prompts")


def test_scan_explicit_tools_and_prompts_is_the_same_as_the_default(case_dir):
    default = [mock.call_args for mock in _scan(case_dir)]
    explicit = [mock.call_args for mock in _scan(case_dir, "--surfaces", "tools,prompts")]
    assert default == explicit


def test_scan_surfaces_tools_reproduces_the_previous_call(case_dir):
    cmdi, ptrav, ssrf = _scan(case_dir, "--surfaces", "tools")
    cmdi.assert_called_once_with(case_dir, entry="server.py", pythonpath=[])
    ptrav.assert_called_once_with(case_dir, fs_root="/tmp/lynceus-root", entry="server.py", pythonpath=[])
    ssrf.assert_called_once_with(case_dir, entry="server.py", pythonpath=[])


def test_scan_surfaces_prompts_only_is_forwarded(case_dir):
    for mock in _scan(case_dir, "--surfaces", "prompts"):
        assert mock.call_args.kwargs["surfaces"] == ("prompts",)


# -- bench --------------------------------------------------------------------

def test_bench_default_attacks_tools_and_prompts():
    bench = _bench()
    assert bench.call_count == 3
    for call in bench.call_args_list:
        assert call.kwargs["surfaces"] == ("tools", "prompts")


def test_bench_surfaces_tools_reproduces_the_previous_call():
    bench = _bench("--surfaces", "tools")
    assert bench.call_count == 3
    for call in bench.call_args_list:
        assert "surfaces" not in call.kwargs


def test_bench_real_suite_default_attacks_tools_and_prompts():
    result_stub = type("R", (), {})()
    with patch("lynceus_sec.cli.load_real_manifests", return_value=[]), \
         patch("lynceus_sec.cli.real_bench.run_real_benchmark") as run_real, \
         patch("lynceus_sec.cli.render_real_versions_table"), \
         patch("lynceus_sec.cli.render_unexpected_real_findings"), \
         patch("lynceus_sec.cli.render_metrics_table"), \
         patch("lynceus_sec.cli.render_inconclusive_counts"), \
         patch("lynceus_sec.cli.render_errored_versions"):
        run_real.return_value = result_stub
        runner.invoke(app, ["bench", "--suite", "real", "--plain"])
        default_kwargs = run_real.call_args.kwargs
        runner.invoke(app, ["bench", "--suite", "real", "--plain", "--surfaces", "tools"])
        tools_kwargs = run_real.call_args.kwargs

    assert default_kwargs["surfaces"] == ("tools", "prompts")
    assert "surfaces" not in tools_kwargs


# -- ayuda y documentación -----------------------------------------------------

@pytest.mark.parametrize("command", ["scan", "bench"])
def test_help_shows_the_new_default_and_how_to_keep_the_old_behaviour(command):
    result = runner.invoke(app, [command, "--help"], env={"COLUMNS": "200", "NO_COLOR": "1"})
    text = " ".join(_ANSI_RE.sub("", result.stdout).split())
    assert "tools,prompts" in text
    assert "--surfaces tools mantiene el comportamiento anterior" in text.replace("│", "").replace("  ", " ")


def test_readme_documents_the_behaviour_change():
    from pathlib import Path

    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    assert "## Cambios de comportamiento" in readme
    section = readme.split("## Cambios de comportamiento", 1)[1].split("\n## ", 1)[0]
    assert "prompts por defecto" in section
    assert "salga con 1" in section or "sale con 1" in section
    assert "--surfaces tools" in section
