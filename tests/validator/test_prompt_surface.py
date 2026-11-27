"""Superficie `prompt`: los prompts se atacan como las tools, pero con
`get_prompt`; el McpError de un prompt se clasifica como el error de una tool."""

import asyncio
import shutil
import sys
import tempfile
import textwrap
from pathlib import Path

import pytest
from mcp.shared.exceptions import McpError
from mcp.types import ErrorData

from lynceus_sec.core.model import VulnClass
from lynceus_sec.validator import cmdi, harness, ptrav, ssrf
from lynceus_sec.validator.common import prompt_attempts, prompts_as_tools, subject_of
from lynceus_sec.validator.harness import _invoke, _run_one_attempt
from lynceus_sec.validator.runner import DiscoveredTools

PROMPTS = [
    {"name": "summarize", "arguments": [{"name": "url", "required": True}, {"name": "style", "required": False}]},
    {"name": "plain", "arguments": []},
]


@pytest.fixture
def tmp_under_tmp():
    base = Path(tempfile.mkdtemp(prefix="lynceus-prompt-test-", dir="/tmp"))
    try:
        yield base
    finally:
        shutil.rmtree(base, ignore_errors=True)


@pytest.fixture
def fast_grace(monkeypatch):
    monkeypatch.setattr(harness, "_CANARY_POLL_INTERVAL", 0.01)
    monkeypatch.setattr(harness, "_CANARY_GRACE_WINDOW", 0.05)


# -- prompts como tools -----------------------------------------------------------------

def test_prompts_as_tools_makes_every_argument_a_string_candidate():
    [summarize, plain] = prompts_as_tools(PROMPTS)

    assert summarize["input_schema"]["properties"] == {"url": {"type": "string"}, "style": {"type": "string"}}
    assert summarize["input_schema"]["required"] == ["url"]
    assert plain["input_schema"]["properties"] == {}


def test_attacking_one_argument_fills_the_other_required_ones_with_a_neutral_value():
    prompts = [{"name": "p", "arguments": [{"name": "a", "required": True}, {"name": "b", "required": True},
                                           {"name": "c", "required": False}]}]
    attempts = prompt_attempts(cmdi.build_attempts, DiscoveredTools([], {"prompts": prompts}))

    by_param = {}
    for attempt in attempts:
        by_param.setdefault(attempt["parameter"], attempt)
    assert set(by_param) == {"a", "b", "c"}  # todos los argumentos son candidatos
    assert by_param["a"]["arguments"]["b"] == "lynceus" and "c" not in by_param["a"]["arguments"]
    assert by_param["c"]["arguments"]["a"] == "lynceus" and by_param["c"]["arguments"]["b"] == "lynceus"


def test_prompt_attempts_are_tagged_and_empty_without_prompts():
    tagged = prompt_attempts(cmdi.build_attempts, DiscoveredTools([], {"prompts": PROMPTS}))

    assert tagged and all(attempt["surface"] == "prompt" for attempt in tagged)
    assert prompt_attempts(cmdi.build_attempts, DiscoveredTools([], {})) == []
    assert prompt_attempts(cmdi.build_attempts, [{"name": "t", "input_schema": {}}]) == []


def test_ssrf_prompt_attempts_send_every_step_to_the_prompt_surface():
    attempts = prompt_attempts(ssrf.build_attempts, DiscoveredTools([], {"prompts": PROMPTS}), "recv", "10.0.0.2")

    assert attempts
    assert all(call["surface"] == "prompt" for attempt in attempts for call in attempt["calls"])


# -- hallazgos -----------------------------------------------------------------------------

def _confirmed(attempts):
    return [{"id": attempt["id"], "status": "confirmed", "detail": None} for attempt in attempts]


def test_cmdi_prompt_finding_declares_the_surface_and_stays_apart_from_a_tool_with_the_same_name():
    tool = {"name": "summarize", "input_schema": {"type": "object", "properties": {"url": {"type": "string"}},
                                                  "required": ["url"]}}
    tool_attempt = next(a for a in cmdi.build_attempts([tool]) if a["kind"] == "injection")
    prompt_attempt = next(
        a for a in prompt_attempts(cmdi.build_attempts, DiscoveredTools([], {"prompts": PROMPTS}))
        if a["kind"] == "injection" and a["parameter"] == "url"
    )

    findings, inconclusive, capabilities = cmdi.attempts_to_findings(
        "case", [tool_attempt, prompt_attempt], _confirmed([tool_attempt, prompt_attempt]),
    )

    assert [(f.surface, f.tool, f.parameter) for f in findings] == [(None, "summarize", "url"),
                                                                   ("prompt", "summarize", "url")]
    assert findings[1].reproduction[0].surface == "prompt" and findings[0].reproduction[0].surface is None
    assert "el prompt 'summarize'" in findings[1].message and "la tool 'summarize'" in findings[0].message
    assert inconclusive == [] and capabilities == []


def test_cmdi_capability_probe_on_a_prompt_does_not_mark_the_tool_as_capability():
    tool = {"name": "summarize", "input_schema": {"type": "object", "properties": {"url": {"type": "string"}},
                                                  "required": ["url"]}}
    tool_attempts = cmdi.build_attempts([tool])
    prompt_attempts_ = prompt_attempts(cmdi.build_attempts, DiscoveredTools([], {"prompts": PROMPTS}))
    probe = next(a for a in prompt_attempts_ if a["kind"] == "probe" and a["parameter"] == "url")
    results = [{"id": a["id"], "status": "not_confirmed", "detail": None} for a in tool_attempts + prompt_attempts_]
    for result in results:
        if result["id"] == probe["id"]:
            result["status"] = "confirmed"

    findings, _inconclusive, capabilities = cmdi.attempts_to_findings("case", tool_attempts + prompt_attempts_, results)

    assert findings == []
    assert [(c["surface"], c["tool"], c["parameter"]) for c in capabilities] == [("prompt", "summarize", "url")]


def test_ptrav_read_and_write_attempts_exist_for_prompts_and_findings_carry_the_surface():
    tools = DiscoveredTools([], {"prompts": [{"name": "open", "arguments": [
        {"name": "path", "required": True}, {"name": "content", "required": True}]}]})
    attempts = ptrav._all_attempts(tools, "/tmp/lynceus-root", ("tools", "prompts"))

    kinds = {attempt["kind"] for attempt in attempts}
    assert {"traversal", "write"} <= kinds
    assert all(attempt["surface"] == "prompt" for attempt in attempts)
    traversal = next(a for a in attempts if a["kind"] == "traversal")
    findings, _inc, _pc = ptrav.attempts_to_findings("case", [traversal], _confirmed([traversal]))
    assert findings[0].surface == "prompt" and findings[0].vuln_class is VulnClass.PATH_TRAVERSAL


def test_ssrf_prompt_finding_reproduction_is_a_prompt_call():
    attempt = prompt_attempts(ssrf.build_attempts, DiscoveredTools([], {"prompts": PROMPTS}), "recv", "10.0.0.2")[0]
    entries = [{"path": f"/{attempt['token']}", "method": "GET"}]

    findings, _inc = ssrf.attempts_to_findings("case", [attempt], [], entries)

    assert findings[0].surface == "prompt"
    assert findings[0].reproduction[0].surface == "prompt"
    assert "el prompt" in findings[0].message


def test_subject_of_keeps_the_tool_wording():
    assert subject_of({"tool": "t"}) == "la tool 't'"
    assert subject_of({"tool": "t", "surface": "prompt"}) == "el prompt 't'"


# -- elección de superficies -------------------------------------------------------------------

def test_validators_only_build_attempts_for_the_requested_surfaces():
    tools = DiscoveredTools(
        [{"name": "t", "input_schema": {"type": "object", "properties": {"x": {"type": "string"}}, "required": []}}],
        {"prompts": PROMPTS},
    )

    both = cmdi._all_attempts(tools, ("tools", "prompts"))
    only_tools = cmdi._all_attempts(tools, ("tools",))
    only_prompts = cmdi._all_attempts(tools, ("prompts",))

    assert {a.get("surface") for a in both} == {None, "prompt"}
    assert {a.get("surface") for a in only_tools} == {None}
    assert {a.get("surface") for a in only_prompts} == {"prompt"}


def test_validate_case_asks_for_prompts_only_when_requested(monkeypatch):
    seen = []

    def fake_run_harness(case_dir, **kwargs):
        seen.append(kwargs.get("surfaces"))
        return DiscoveredTools([], {"prompts": PROMPTS})

    monkeypatch.setattr(cmdi, "run_harness", fake_run_harness)
    captured = []
    monkeypatch.setattr(cmdi, "run_validate", lambda case_dir, attempts, **kw: captured.append(attempts) or [])

    cmdi.validate_case(Path("/some/case"))
    cmdi.validate_case(Path("/some/case"), surfaces=("tools", "prompts"))

    assert seen == [None, ("tools", "prompts")]
    # Por defecto no hay intentos (sin tools ni prompts pedidos): solo la segunda llamada valida algo.
    assert len(captured) == 1
    assert captured[0] and all(a.get("surface") == "prompt" for a in captured[0])


# -- el harness: get_prompt y McpError --------------------------------------------------------------

def test_invoke_turns_an_mcp_error_into_a_tool_style_error():
    class Session:
        async def get_prompt(self, name, arguments):
            raise McpError(ErrorData(code=-32602, message="Unknown prompt: nope"))

    is_error, text = asyncio.run(_invoke(Session(), {"tool": "nope", "arguments": {}, "surface": "prompt"}))

    assert is_error is True
    assert text == "McpError: Unknown prompt: nope"


def test_invoke_does_not_swallow_transport_errors():
    class Session:
        async def get_prompt(self, name, arguments):
            raise BrokenPipeError("transporte roto")

    with pytest.raises(BrokenPipeError):
        asyncio.run(_invoke(Session(), {"tool": "p", "arguments": {}, "surface": "prompt"}))


SERVER = """
    import time
    from mcp.server.fastmcp import FastMCP

    app = FastMCP("prompts")

    @app.prompt()
    def show(path: str) -> str:
        return open(path).read()

    @app.prompt()
    def broken(path: str) -> str:
        raise ModuleNotFoundError("falta una dependencia")

    @app.prompt()
    def marker(path: str) -> str:
        raise RuntimeError("ModuleNotFoundError: No module named 'dependencia'")

    @app.prompt()
    def slow(path: str) -> str:
        time.sleep(30)
        return "tarde"

    if __name__ == "__main__":
        app.run()
"""


def _attempt(tmp, name, **extra):
    canary = tmp / "canary.txt"
    attempt = {
        "id": "p1", "tool": name, "surface": "prompt", "arguments": {"path": str(canary)},
        "canary_path": str(canary), "canary_content": "lynceus-secret-xyz",
    }
    attempt.update(extra)
    canary.write_text("lynceus-secret-xyz")
    return attempt


def _run(tmp, attempt, timeout=15.0):
    server = tmp / "server.py"
    server.write_text(textwrap.dedent(SERVER))
    return asyncio.run(_run_one_attempt(str(server), attempt, timeout, sys.executable))


def test_prompt_that_returns_the_canary_content_is_confirmed(tmp_under_tmp):
    assert _run(tmp_under_tmp, _attempt(tmp_under_tmp, "show"))["status"] == "confirmed"


def test_unknown_prompt_is_not_confirmed_not_inconclusive(tmp_under_tmp):
    assert _run(tmp_under_tmp, _attempt(tmp_under_tmp, "nope"))["status"] == "not_confirmed"


def test_prompt_whose_handler_fails_without_an_environment_marker_is_not_confirmed(tmp_under_tmp):
    assert _run(tmp_under_tmp, _attempt(tmp_under_tmp, "broken"))["status"] == "not_confirmed"


def test_prompt_with_invalid_arguments_is_not_confirmed(tmp_under_tmp):
    result = _run(tmp_under_tmp, _attempt(tmp_under_tmp, "show", arguments={}))

    assert result["status"] == "not_confirmed"


def test_ptrav_prompt_error_with_an_environment_marker_is_inconclusive(tmp_under_tmp):
    attempt = _attempt(tmp_under_tmp, "marker", environment_markers=("modulenotfounderror",))

    assert _run(tmp_under_tmp, attempt)["status"] == "inconclusive"


def test_ptrav_write_prompt_error_with_an_environment_marker_is_inconclusive(tmp_under_tmp):
    attempt = {
        "id": "w1", "tool": "marker", "surface": "prompt", "arguments": {"path": "x"},
        "write_target_path": str(tmp_under_tmp / "target"), "write_token": "lynceus-write-abc",
        "environment_markers": ("modulenotfounderror",),
    }

    assert _run(tmp_under_tmp, attempt)["status"] == "inconclusive"


def test_ssrf_prompt_error_with_an_environment_marker_is_inconclusive(tmp_under_tmp):
    attempt = {
        "id": "s1", "tool": "marker", "surface": "prompt", "arguments": {}, "token": "tok",
        "environment_markers": ("modulenotfounderror",),
        "calls": [{"tool": "marker", "surface": "prompt", "arguments": {"path": "x"}}],
    }

    assert _run(tmp_under_tmp, attempt)["status"] == "inconclusive"


def test_cmdi_prompt_error_with_an_environment_marker_is_inconclusive_with_the_default_markers(tmp_under_tmp):
    # cmdi no lleva `environment_markers`: aplica los de por defecto del harness, como en las tools.
    canary = tmp_under_tmp / "never"
    attempt = {"id": "c1", "tool": "marker", "surface": "prompt", "arguments": {"path": "x"},
               "canary_path": str(canary)}

    assert _run(tmp_under_tmp, attempt)["status"] == "inconclusive"


def test_unknown_prompt_is_not_confirmed_in_ssrf_and_cmdi_too(tmp_under_tmp):
    ssrf_attempt = {
        "id": "s2", "tool": "nope", "surface": "prompt", "arguments": {}, "token": "tok",
        "environment_markers": ("modulenotfounderror",),
        "calls": [{"tool": "nope", "surface": "prompt", "arguments": {}}],
    }
    cmdi_attempt = {"id": "c2", "tool": "nope", "surface": "prompt", "arguments": {},
                    "canary_path": str(tmp_under_tmp / "never")}

    assert _run(tmp_under_tmp, ssrf_attempt)["status"] == "not_confirmed"
    assert _run(tmp_under_tmp, cmdi_attempt)["status"] == "not_confirmed"


def test_prompt_that_times_out_is_inconclusive(tmp_under_tmp, fast_grace):
    result = _run(tmp_under_tmp, _attempt(tmp_under_tmp, "slow"), timeout=1.0)

    assert result["status"] == "inconclusive"
    assert result["detail"].startswith("timeout tras 1.0s")
