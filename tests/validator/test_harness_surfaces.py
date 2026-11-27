"""Descubrimiento paginado de tools y descubrimiento de prompts/resources.

`_list_surfaces` se prueba contra servidores de prueba mínimos arrancados con el
Python de los tests (no son servidores del benchmark), y `_list_all` con
páginas simuladas."""

import asyncio
import json
import subprocess
import sys
import textwrap
from pathlib import Path
from types import SimpleNamespace

import pytest

from lynceus_sec.validator import harness, runner
from lynceus_sec.validator.runner import (
    parse_harness_output,
    parse_harness_surfaces,
    run_harness_surfaces,
)

CASE_DIR = Path("/some/case")


def _write(tmp_path, body: str) -> str:
    path = tmp_path / "server.py"
    path.write_text(textwrap.dedent(body))
    return str(path)


FASTMCP_SERVER = """
    from mcp.server.fastmcp import FastMCP

    app = FastMCP("surfaces")

    @app.tool()
    def ping(host: str) -> str:
        return host

    @app.prompt()
    def summarize(url: str, style: str = "short") -> str:
        return url

    @app.resource("note://fixed")
    def fixed() -> str:
        return "x"

    @app.resource("note://{name}")
    def by_name(name: str) -> str:
        return name

    if __name__ == "__main__":
        app.run()
"""

TOOLS_ONLY_SERVER = """
    import anyio
    from mcp.server.lowlevel import Server
    from mcp.server.stdio import stdio_server
    from mcp.types import Tool

    server = Server("tools-only")

    @server.list_tools()
    async def list_tools():
        return [Tool(name="ping", description="d", inputSchema={"type": "object", "properties": {}})]

    async def main():
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())

    anyio.run(main)
"""


def test_default_surfaces_return_only_tools(tmp_path):
    payload = asyncio.run(harness._list_surfaces(_write(tmp_path, FASTMCP_SERVER), sys.executable))

    assert list(payload) == ["tools"]
    assert payload["tools"][0]["name"] == "ping"


def test_list_tools_wrapper_keeps_its_output(tmp_path):
    payload = asyncio.run(harness._list_tools(_write(tmp_path, FASTMCP_SERVER), sys.executable))

    assert payload == {"tools": [{"name": "ping", "input_schema": payload["tools"][0]["input_schema"]}]}


def test_prompts_and_resources_are_listed_when_requested(tmp_path):
    payload = asyncio.run(harness._list_surfaces(
        _write(tmp_path, FASTMCP_SERVER), sys.executable, ("tools", "prompts", "resources"),
    ))

    assert payload["prompts"] == [{
        "name": "summarize",
        "arguments": [{"name": "url", "required": True}, {"name": "style", "required": False}],
    }]
    assert [resource["uri"] for resource in payload["resources"]] == ["note://fixed"]
    assert [template["uri_template"] for template in payload["resource_templates"]] == ["note://{name}"]
    assert "errors" not in payload and "truncated" not in payload


def test_surfaces_not_declared_by_the_server_are_not_queried(tmp_path):
    payload = asyncio.run(harness._list_surfaces(
        _write(tmp_path, TOOLS_ONLY_SERVER), sys.executable, ("tools", "prompts", "resources"),
    ))

    assert [tool["name"] for tool in payload["tools"]] == ["ping"]
    assert "prompts" not in payload and "resources" not in payload and "errors" not in payload


# -- paginación -----------------------------------------------------------------

def _pages(*pages):
    calls = []

    async def fetch(cursor):
        calls.append(cursor)
        items, next_cursor = pages[len(calls) - 1]
        return SimpleNamespace(tools=items, nextCursor=next_cursor)

    return fetch, calls


def test_list_all_follows_next_cursor_across_pages():
    fetch, calls = _pages((["a", "b"], "c1"), (["c"], "c2"), (["d"], None))

    items, reason = asyncio.run(harness._list_all(fetch, "tools"))

    assert items == ["a", "b", "c", "d"]
    assert reason is None
    assert calls == [None, "c1", "c2"]


def test_list_all_stops_at_the_page_cap(monkeypatch):
    monkeypatch.setattr(harness, "_MAX_LIST_PAGES", 3)
    calls = []

    async def fetch(cursor):
        calls.append(cursor)
        return SimpleNamespace(tools=["x"], nextCursor=f"c{len(calls)}")

    items, reason = asyncio.run(harness._list_all(fetch, "tools"))

    assert len(calls) == 3
    assert items == ["x", "x", "x"]
    assert reason == "page_cap"


def test_list_all_stops_at_the_item_cap(monkeypatch):
    monkeypatch.setattr(harness, "_MAX_LIST_ITEMS", 5)
    fetch, _calls = _pages((list("abc"), "c1"), (list("def"), "c2"), (list("ghi"), None))

    items, reason = asyncio.run(harness._list_all(fetch, "tools"))

    assert items == list("abcde")
    assert reason == "item_cap"


def test_list_all_stops_on_a_repeated_cursor():
    fetch, calls = _pages((["a"], "same"), (["b"], "same"), (["never"], None))

    items, reason = asyncio.run(harness._list_all(fetch, "tools"))

    assert items == ["a", "b"]
    assert reason == "repeated_cursor"
    assert len(calls) == 2


# -- harness como proceso y runner ---------------------------------------------------

def test_harness_main_rejects_an_unknown_surface(tmp_path):
    proc = subprocess.run(
        [sys.executable, str(Path(harness.__file__)), str(tmp_path / "server.py"), "--surfaces", "tools,sockets"],
        capture_output=True, text=True, check=False,
    )

    assert proc.returncode == 1
    assert "--surfaces no válido" in json.loads(proc.stdout)["error"]


def test_parse_harness_surfaces_returns_the_whole_payload_and_parse_harness_output_is_unchanged():
    payload = {"tools": [{"name": "t", "input_schema": {}}], "prompts": [{"name": "p", "arguments": []}]}

    assert parse_harness_surfaces(payload) == payload
    assert parse_harness_output(payload) == payload["tools"]
    with pytest.raises(runner.RunnerError):
        parse_harness_surfaces({"error": "boom"})


def _fake_docker(monkeypatch, stdout):
    seen = {}
    monkeypatch.setattr(runner, "_docker_available", lambda: True)
    monkeypatch.setattr(runner, "_image_exists", lambda image: True)

    def fake_run(cmd, **kwargs):
        seen["cmd"] = cmd
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=json.dumps(stdout), stderr="")

    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    return seen


def test_run_harness_surfaces_passes_the_surfaces_to_the_harness(monkeypatch):
    seen = _fake_docker(monkeypatch, {"tools": [], "prompts": []})

    payload = run_harness_surfaces(CASE_DIR, ("tools", "prompts"))

    assert payload == {"tools": [], "prompts": []}
    assert seen["cmd"][-2:] == ["--surfaces", "tools,prompts"]


def test_run_harness_does_not_pass_surfaces(monkeypatch):
    seen = _fake_docker(monkeypatch, {"tools": []})

    assert runner.run_harness(CASE_DIR) == []
    assert "--surfaces" not in seen["cmd"]


FAILING_PROMPTS_SERVER = """
    import anyio
    from mcp.server.lowlevel import Server
    from mcp.server.stdio import stdio_server
    from mcp.types import Tool

    server = Server("failing-prompts")

    @server.list_tools()
    async def list_tools():
        return [Tool(name="ping", description="d", inputSchema={"type": "object", "properties": {}})]

    @server.list_prompts()
    async def list_prompts():
        raise RuntimeError("listado de prompts roto")

    async def main():
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())

    anyio.run(main)
"""


def test_a_failing_prompts_listing_goes_to_errors_without_losing_the_tools(tmp_path):
    payload = asyncio.run(harness._list_surfaces(
        _write(tmp_path, FAILING_PROMPTS_SERVER), sys.executable, ("tools", "prompts"),
    ))

    assert [tool["name"] for tool in payload["tools"]] == ["ping"]
    assert "prompts" not in payload
    assert "listado de prompts roto" in payload["errors"]["prompts"]
