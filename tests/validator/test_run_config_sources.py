"""De dónde sale un `RunConfig`: la tabla `[run]` de un manifiesto real (y
`[versions.run]`, que la sustituye entera), el bloque `run:` de un `labels.yaml`
del benchmark propio y los casos nuevos que lo usan."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from lynceus_sec.core.labels import (
    load_case_run_configs,
    load_case_surfaces,
    load_labels,
)
from lynceus_sec.core.run_config import RunConfigError
from lynceus_sec.validator import bench, real_bench
from lynceus_sec.validator import build as build_mod
from lynceus_sec.validator.real_manifest import RealManifest, load_real_manifests

ROOT = Path(__file__).resolve().parents[2]
CASES = ROOT / "benchmark" / "cases"


def _manifest(**overrides):
    data = {
        "id": "cve-test", "cve": "CVE-TEST", "advisory": "https://example.com/a", "class": "ssrf",
        "repo": "https://example.com/repo.git", "requirements": "requirements.txt", "entry": "server.py",
        "versions": [
            {"label": "vulnerable", "commit": "a" * 40, "expected": [{"tool": "fetch", "parameter": "url"}]},
            {"label": "fixed", "commit": "b" * 40},
        ],
    }
    data.update(overrides)
    return RealManifest.model_validate(data)


RUN = {"args": ["--fb-token", "DUMMY-fb-token"], "fixed": [{"tool": "fetch", "parameter": "k", "value": "v"}]}


# -- manifiestos reales ------------------------------------------------------------------------

def test_a_manifest_run_applies_to_every_version_and_a_version_run_replaces_it_entirely():
    manifest = _manifest(run=RUN)
    manifest.versions[1].run = RealManifest.model_validate(
        {**manifest.model_dump(by_alias=True), "run": {"env": {"REGION": "eu"}}}
    ).run
    assert manifest.run_config_for(manifest.versions[0]).args == ["--fb-token", "DUMMY-fb-token"]
    replaced = manifest.run_config_for(manifest.versions[1])
    assert replaced.env == {"REGION": "eu"} and replaced.args == [] and replaced.fixed == []  # sin mezclar


def test_without_run_there_is_no_run_config():
    manifest = _manifest()
    assert manifest.run_config_for(manifest.versions[0]) is None


def test_a_manifest_with_a_real_looking_secret_is_rejected():
    with pytest.raises(ValidationError, match="DUMMY"):
        _manifest(run={"args": ["--fb-token", "EAAGm0PX4ZCpsBAKabcdefghijklmnopqrstuvwxyz01"]})


def test_manifest_toml_supports_run_and_versions_run(tmp_path):
    path = tmp_path / "m.toml"
    path.write_text(
        'id = "x"\nadvisory = "https://example.com/a"\nclass = "ssrf"\nrepo = "https://example.com/r.git"\n'
        'requirements = "requirements.txt"\nentry = "server.py"\n\n'
        '[run]\nargs = ["--token", "DUMMY-1"]\n\n'
        '[[run.fixed]]\ntool = "*"\nparameter = "repo_path"\nvalue = "/tmp/r"\n\n'
        '[[versions]]\nlabel = "vulnerable"\ncommit = "' + "a" * 40 + '"\n'
        'expected = [{ tool = "fetch", parameter = "url" }]\n\n'
        '[[versions]]\nlabel = "fixed"\ncommit = "' + "b" * 40 + '"\n\n'
        '[versions.run]\nargs = ["--token", "DUMMY-2"]\n'
    )
    [manifest] = load_real_manifests(tmp_path)
    assert manifest.run.fixed[0].wildcard
    assert manifest.versions[0].run is None
    assert manifest.run_config_for(manifest.versions[1]).args == ["--token", "DUMMY-2"]


def test_only_the_manifests_that_need_it_declare_a_run_table():
    manifests = {m.id: m for m in load_real_manifests()}
    with_run = {name for name, m in manifests.items() if m.run is not None}
    assert with_run == {"mcp-server-git-argument-injection-68144", "meta-ads-mcp-ssrf-54549"}
    assert all(v.run is None for m in manifests.values() for v in m.versions)
    assert manifests["meta-ads-mcp-ssrf-54549"].run.fixed[0].wildcard
    assert manifests["meta-ads-mcp-ssrf-54549"].run.fixed[0].value.startswith("DUMMY")
    assert manifests["mcp-server-git-argument-injection-68144"].run.fixtures[0].kind == "git_repo"


def _patch_source_and_build(monkeypatch, tmp_path):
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


def test_real_bench_passes_the_versions_run_config_only_when_there_is_one(tmp_path, monkeypatch):
    seen = []
    _patch_source_and_build(monkeypatch, tmp_path)
    monkeypatch.setattr(
        real_bench, "validate_case_for", lambda vc: (lambda target, **kwargs: seen.append(kwargs) or ([], [], []))
    )
    manifest = _manifest(run=RUN)
    manifest.versions[1].run = manifest.run.model_copy(update={"args": ["--other", "DUMMY-x"]})
    real_bench._run_one_version(manifest, manifest.versions[0], jobs=1, ctx=None, cache_root=None)
    real_bench._run_one_version(manifest, manifest.versions[1], jobs=1, ctx=None, cache_root=None)
    plain = _manifest()
    real_bench._run_one_version(plain, plain.versions[0], jobs=1, ctx=None, cache_root=None)

    assert seen[0]["run_config"].args == ["--fb-token", "DUMMY-fb-token"]
    assert seen[1]["run_config"].args == ["--other", "DUMMY-x"]
    assert "run_config" not in seen[2]


# -- benchmark propio ---------------------------------------------------------------------------

def test_cases_with_a_run_block_are_loaded_and_the_others_are_untouched():
    configs = load_case_run_configs(CASES)
    assert set(configs) == {
        "cmdi-06-vulnerable", "cmdi-06-fixed", "cmdi-07-vulnerable", "cmdi-07-fixed",
        "ssrf-06-vulnerable", "ssrf-06-fixed", "ssrf-08-authgate-vulnerable", "ssrf-08-authgate-fixed",
    }
    assert configs["cmdi-06-vulnerable"].fixed[0].wildcard
    assert configs["cmdi-06-vulnerable"].fixtures[0].kind == "git_repo"
    assert configs["ssrf-06-vulnerable"].args == ["--api-token", "DUMMY-ssrf-06"]


def test_an_invalid_run_block_in_labels_is_a_clear_error(tmp_path):
    case = tmp_path / "x-01-vulnerable"
    case.mkdir()
    (case / "labels.yaml").write_text(
        "case: x-01-vulnerable\nvulnerabilities: []\nrun:\n  env:\n    API_KEY: real\n"
    )
    with pytest.raises(ValueError, match="DUMMY"):
        load_case_run_configs(tmp_path)


def test_the_new_cases_are_labelled_as_tool_cases():
    labels = load_labels(CASES)
    assert [(label.tool, label.parameter) for label in labels["cmdi-06-vulnerable"]] == [("git_diff", "target")]
    assert [(label.tool, label.parameter) for label in labels["ssrf-06-vulnerable"]] == [("fetch_page", "url")]
    assert labels["cmdi-06-fixed"] == [] and labels["ssrf-06-fixed"] == []
    needed = load_case_surfaces(CASES)
    assert all(needed[name] == frozenset({None}) for name in labels if name.endswith(("-06-vulnerable", "-06-fixed")))


def test_the_benchmark_calls_cases_with_run_config_only_when_they_declare_one(monkeypatch):
    seen = {}

    def fake_validate_case_for(vuln_class):
        def fake(case_dir, **kwargs):
            seen[Path(case_dir).name] = kwargs
            return [], [], []
        return fake

    monkeypatch.setattr(bench, "validate_case_for", fake_validate_case_for)
    bench.run_class_benchmark("command_injection")
    assert seen["cmdi-06-vulnerable"]["run_config"].fixtures[0].path == "/tmp/lynceus-fixture/repo"
    assert seen["cmdi-06-fixed"]["run_config"].fixed[0].parameter == "repo_path"
    assert all("run_config" not in kwargs for name, kwargs in seen.items() if not name.startswith(("cmdi-06", "cmdi-07", "ssrf-08")))


def test_the_new_cases_are_complete():
    for name in ("cmdi-06", "ssrf-06"):
        for kind in ("vulnerable", "fixed"):
            directory = CASES / f"{name}-{kind}"
            assert (directory / "server.py").is_file() and (directory / "labels.yaml").is_file()
    assert issubclass(RunConfigError, ValueError)
