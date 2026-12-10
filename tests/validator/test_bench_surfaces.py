"""`--surfaces` en el benchmark: un caso solo se ejecuta (y sus etiquetas solo
cuentan) si todas las superficies que necesita están activadas."""

import pytest

from lynceus_sec.core.labels import load_case_surfaces, load_labels
from lynceus_sec.core.model import Finding, VulnClass
from lynceus_sec.validator import bench
from lynceus_sec.validator.bench import BENCH, run_class_benchmark

PROMPT_CASES = {
    "command_injection": "cmdi-05",
    "path_traversal": "ptrav-05",
    "ssrf": "ssrf-05",
}
# Casos de tools por clase y, de ellos, los vulnerables: `cmdi-06`/`cmdi-07`,
# `ssrf-06` y `ssrf-08` son de tools y llevan `run:` en su labels.yaml, así que reciben `run_config`;
# `cmdi-08` a `cmdi-10` y `ptrav-06` son controles negativos (sin etiquetas).
TOOL_CASES = {"command_injection": 15, "path_traversal": 9, "ssrf": 13}
TOOL_VULNERABLE_CASES = {"command_injection": 6, "path_traversal": 4, "ssrf": 6}


def _without_run_config(kwargs):
    return {key: value for key, value in kwargs.items() if key != "run_config"}


def test_prompt_cases_declare_the_prompt_surface_and_the_rest_are_tool_cases():
    needed = load_case_surfaces(BENCH)

    for prefix in PROMPT_CASES.values():
        assert needed[f"{prefix}-vulnerable"] == frozenset({"prompt"})
        assert needed[f"{prefix}-fixed"] == frozenset({"prompt"})
    assert needed["cmdi-01-vulnerable"] == frozenset({None})
    assert sum(1 for wanted in needed.values() if wanted == frozenset({"prompt"})) == 6


def test_prompt_case_labels_name_the_prompt_surface():
    labels = load_labels(BENCH)

    for prefix in PROMPT_CASES.values():
        [label] = labels[f"{prefix}-vulnerable"]
        assert label.surface == "prompt"
        assert labels[f"{prefix}-fixed"] == []


@pytest.fixture
def seen_cases(monkeypatch):
    seen: list[tuple[str, dict]] = []

    def fake_validate_case_for(vuln_class):
        def validate_case(case_dir, **kwargs):
            seen.append((case_dir.name, kwargs))
            return [], []

        return validate_case

    monkeypatch.setattr(bench, "validate_case_for", fake_validate_case_for)
    return seen


@pytest.mark.parametrize("class_name", list(PROMPT_CASES))
def test_default_surfaces_skip_the_prompt_cases_and_their_labels(seen_cases, class_name):
    result = run_class_benchmark(class_name)

    names = [name for name, _kwargs in seen_cases]
    assert not any(name.startswith(PROMPT_CASES[class_name]) for name in names)
    assert len(names) == TOOL_CASES[class_name]
    assert all(_without_run_config(kwargs) == {} for _name, kwargs in seen_cases)  # llamada idéntica a la de siempre
    assert not any(case_id.startswith(PROMPT_CASES[class_name]) for case_id in result.labels)
    assert (result.metrics.tp, result.metrics.fp, result.metrics.fn) == (0, 0, TOOL_VULNERABLE_CASES[class_name])


@pytest.mark.parametrize("class_name", list(PROMPT_CASES))
def test_prompts_enabled_runs_the_prompt_cases_with_the_surfaces_argument(seen_cases, class_name):
    result = run_class_benchmark(class_name, surfaces=("tools", "prompts"))

    names = [name for name, _kwargs in seen_cases]
    assert f"{PROMPT_CASES[class_name]}-vulnerable" in names and f"{PROMPT_CASES[class_name]}-fixed" in names
    assert len(names) == TOOL_CASES[class_name] + 2
    assert all(_without_run_config(kwargs) == {"surfaces": ("tools", "prompts")} for _name, kwargs in seen_cases)
    assert result.metrics.fn == TOOL_VULNERABLE_CASES[class_name] + 1


def test_prompts_only_runs_just_the_prompt_cases(seen_cases):
    run_class_benchmark("ssrf", surfaces=("prompts",))

    assert sorted(name for name, _kwargs in seen_cases) == ["ssrf-05-fixed", "ssrf-05-vulnerable"]


def test_a_prompt_finding_matches_only_the_prompt_label(monkeypatch):
    finding = Finding(
        case="cmdi-05-vulnerable", rule_id="r", vuln_class=VulnClass.COMMAND_INJECTION, tool="diagnose_host",
        severity="critical", message="m", surface="prompt", parameter="host",
    )

    def fake_validate_case_for(vuln_class):
        return lambda case_dir, **kwargs: ([finding] if case_dir.name == "cmdi-05-vulnerable" else [], [])

    monkeypatch.setattr(bench, "validate_case_for", fake_validate_case_for)

    result = run_class_benchmark("command_injection", surfaces=("tools", "prompts"))

    assert (result.metrics.tp, result.metrics.fp, result.metrics.fn) == (1, 0, TOOL_VULNERABLE_CASES["command_injection"])
