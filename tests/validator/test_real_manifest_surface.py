"""`surface` y `source` en `expected` de los manifiestos reales."""

import pytest

from lynceus_sec.core.model import Finding, ReproductionCall, VulnClass
from lynceus_sec.validator import real_bench
from lynceus_sec.validator.real_manifest import (
    REAL,
    ExpectedFinding,
    RealManifest,
    load_real_manifest,
    load_real_manifests,
)

FETCH = REAL / "mcp-server-fetch-ssrf-4838.toml"


def _manifest(expected):
    return RealManifest.model_validate({
        "id": "m", "advisory": "https://example.com/a", "class": "ssrf", "repo": "https://example.com/r.git",
        "requirements": "requirements.txt", "entry": "server.py",
        "versions": [{"label": "vulnerable", "commit": "a" * 40, "expected": expected}],
    })


def test_expected_without_surface_or_source_is_a_tool_entry():
    item = _manifest([{"tool": "fetch", "parameter": "url"}]).versions[0].expected[0]

    assert (item.surface, item.source, item.key) == (None, None, ("fetch", "url"))


def test_expected_reads_surface_and_source():
    item = _manifest([{"tool": "fetch", "parameter": "url", "surface": "prompt", "source": "code-review"}]) \
        .versions[0].expected[0]

    assert (item.surface, item.source) == ("prompt", "code-review")
    assert item.key == ("fetch", "url", "prompt")


@pytest.mark.parametrize("extra", [{"surface": "tool"}, {"surface": "sockets"}, {"source": "guess"}])
def test_expected_rejects_unknown_surface_or_source_values(extra):
    with pytest.raises(ValueError):
        ExpectedFinding(tool="t", parameter="p", **extra)


def test_the_fetch_manifest_expects_the_tool_and_the_code_reviewed_prompt():
    manifest = load_real_manifest(FETCH)
    vulnerable, fixed = manifest.versions

    assert vulnerable.label == "vulnerable" and fixed.label == "fixed"
    assert [(e.tool, e.parameter, e.surface, e.source) for e in vulnerable.expected] == [
        ("fetch", "url", None, None),
        ("fetch", "url", "prompt", "code-review"),
    ]
    assert fixed.expected == []
    assert vulnerable.commit.startswith("9a4d513") and fixed.commit.startswith("3423e57")


def test_no_other_manifest_declares_a_surface():
    others = [
        entry for manifest in load_real_manifests() if manifest.id != "mcp-server-fetch-ssrf-4838"
        for version in manifest.versions for entry in version.expected
    ]

    assert others and all(entry.surface is None and entry.source is None for entry in others)


def _finding(surface):
    return Finding(
        case="x", rule_id="r", vuln_class=VulnClass.SSRF, tool="fetch", severity="high", message="m",
        validated=True, parameter="url", surface=surface,
        reproduction=[ReproductionCall(tool="fetch", arguments={}, surface=surface)],
    )


def test_finding_key_keeps_tool_pairs_and_appends_the_surface_otherwise():
    assert real_bench.finding_key(_finding(None)) == ("fetch", "url")
    assert real_bench.finding_key(_finding("prompt")) == ("fetch", "url", "prompt")


def test_prompt_and_tool_with_the_same_name_are_different_keys_for_tp_fp_fn():
    expected = [("fetch", "url"), ("fetch", "url", "prompt")]

    assert real_bench.compare_expected(expected, [("fetch", "url")]) == (1, 0, 1)
    assert real_bench.compare_expected(expected, [("fetch", "url"), ("fetch", "url", "prompt")]) == (2, 0, 0)
    assert real_bench.compare_expected([("fetch", "url")], [("fetch", "url"), ("fetch", "url", "prompt")]) == (1, 1, 0)


def test_run_one_version_counts_the_expected_prompt_as_tp(tmp_path, monkeypatch):
    from lynceus_sec.validator import build as build_mod

    monkeypatch.setattr(real_bench.real_source, "clone_repo_once", lambda repo, cache_root=None: tmp_path)
    monkeypatch.setattr(real_bench.real_source, "prepare_version_source", lambda *a, **k: tmp_path)
    monkeypatch.setattr(real_bench.real_source, "commit_date", lambda *a, **k: "2026-01-01")
    monkeypatch.setattr(
        real_bench.build_mod, "run_build",
        lambda *a, **k: build_mod.BuildResult(
            tag="lynceus-target:t", resolved_path=tmp_path / "r.txt", cache_dir=tmp_path, versions=[],
            skipped_image_build=True,
        ),
    )
    manifest = _manifest([
        {"tool": "fetch", "parameter": "url"},
        {"tool": "fetch", "parameter": "url", "surface": "prompt", "source": "code-review"},
    ])
    seen = {}

    def fake_validate_case(target_dir, **kwargs):
        seen.update(kwargs)
        return [_finding(None), _finding("prompt")], []

    monkeypatch.setattr(real_bench, "validate_case_for", lambda vuln_class: fake_validate_case)

    result = real_bench._run_one_version(
        manifest, manifest.versions[0], jobs=1, ctx=None, cache_root=None, surfaces=("tools", "prompts"),
    )

    assert (result.tp, result.fp, result.fn) == (2, 0, 0)
    assert seen["surfaces"] == ("tools", "prompts")
    assert result.found == [("fetch", "url"), ("fetch", "url", "prompt")]


def test_the_unexpected_finding_report_ignores_an_expected_prompt_finding():
    from rich.console import Console

    from lynceus_sec.cli_render import render_unexpected_real_findings

    result = real_bench.RealVersionResult(
        manifest_id="m", cve=None, vuln_class=VulnClass.SSRF, label="vulnerable",
        expected=[("fetch", "url"), ("fetch", "url", "prompt")], findings=[_finding(None), _finding("prompt")],
    )
    console = Console(no_color=True, force_terminal=False, soft_wrap=True, width=200, record=True)

    render_unexpected_real_findings(console, [result], plain=True)

    assert console.export_text() == ""


def _run_with(monkeypatch, tmp_path, surfaces, findings):
    from lynceus_sec.validator import build as build_mod

    monkeypatch.setattr(real_bench.real_source, "clone_repo_once", lambda repo, cache_root=None: tmp_path)
    monkeypatch.setattr(real_bench.real_source, "prepare_version_source", lambda *a, **k: tmp_path)
    monkeypatch.setattr(real_bench.real_source, "commit_date", lambda *a, **k: "2026-01-01")
    monkeypatch.setattr(
        real_bench.build_mod, "run_build",
        lambda *a, **k: build_mod.BuildResult(
            tag="lynceus-target:t", resolved_path=tmp_path / "r.txt", cache_dir=tmp_path, versions=[],
            skipped_image_build=True,
        ),
    )
    monkeypatch.setattr(real_bench, "validate_case_for", lambda vuln_class: (lambda target, **kw: (findings, [])))
    manifest = _manifest([
        {"tool": "fetch", "parameter": "url"},
        {"tool": "fetch", "parameter": "url", "surface": "prompt", "source": "code-review"},
    ])
    return real_bench._run_one_version(
        manifest, manifest.versions[0], jobs=1, ctx=None, cache_root=None, surfaces=surfaces,
    )


def test_an_expected_prompt_is_not_missed_when_prompts_are_not_enabled(tmp_path, monkeypatch):
    result = _run_with(monkeypatch, tmp_path, ("tools",), [_finding(None)])

    assert result.expected == [("fetch", "url")]
    assert (result.tp, result.fp, result.fn) == (1, 0, 0)


def test_an_expected_prompt_is_missed_when_prompts_are_enabled_and_not_found(tmp_path, monkeypatch):
    result = _run_with(monkeypatch, tmp_path, ("tools", "prompts"), [_finding(None)])

    assert result.expected == [("fetch", "url"), ("fetch", "url", "prompt")]
    assert (result.tp, result.fp, result.fn) == (1, 0, 1)
