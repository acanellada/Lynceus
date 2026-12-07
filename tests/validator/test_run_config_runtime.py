"""`[run]` en ejecución: el comando de Docker no cambia sin configuración (byte a
byte), el sandbox no se relaja con ella, el harness arranca el servidor con sus
argumentos y entorno, las fixtures se crean bajo /tmp y los parámetros fijados
no se atacan."""

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from lynceus_sec.core.run_config import RunConfig, parse_run_config
from lynceus_sec.validator import cmdi, harness, ptrav, runner, ssrf
from lynceus_sec.validator.common import (
    DiscoveryLog,
    apply_run_config,
    base_arguments,
    prompt_attempts,
    record_discovery,
    string_params,
)
from lynceus_sec.validator.runner import DiscoveredTools, build_docker_command

NAME = "lynceus-sandbox-test"
SECURITY_FLAGS = [
    "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m", "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges", "--pids-limit", "64", "--memory", "256m", "--memory-swap", "256m",
    "--cpus", "1", "--user", "10001:10001", "-e", "HOME=/tmp/lynceus-root",
]


def _expected(case: Path, *, stdin=False, network="none", env=(), image="lynceus-sandbox:0.1", tail=()):
    """El comando de Docker tal como lo generaba la versión anterior a `[run]`
    (copiado literalmente de su salida)."""
    return [
        "docker", "run", "--rm", *(["-i"] if stdin else []), "--name", NAME, "--network", network,
        *SECURITY_FLAGS, *env,
        "-v", f"{case.resolve()}:/case:ro", "-v", f"{runner.HARNESS_PATH}:/harness/harness.py:ro",
        image, "python", "/harness/harness.py", *tail,
    ]


@pytest.fixture
def commands(monkeypatch, tmp_path):
    """Captura los comandos `docker run` de run_harness/run_validate sin ejecutar nada."""
    captured: list[list[str]] = []
    monkeypatch.setattr(runner, "_check_docker_and_image", lambda image: None)

    def fake_execute(case_dir, cmd, name, **kwargs):
        captured.append(cmd)
        return {"tools": [{"name": "t", "input_schema": {}}], "results": []}

    monkeypatch.setattr(runner, "_execute", fake_execute)
    monkeypatch.setattr(
        runner, "_execute_watched", lambda case_dir, cmd, name, wall, **kwargs: captured.append(cmd) or {"results": []}
    )
    case = tmp_path / "case"
    case.mkdir()
    return case, captured


# -- sin [run]: idéntico byte a byte ---------------------------------------------------

def test_without_run_config_the_docker_commands_are_byte_identical_to_the_previous_ones(commands):
    case, captured = commands
    assert build_docker_command(case, container_name=NAME)[1] == _expected(
        case, tail=["/case/server.py", "--timeout", "20.0"]
    )

    runner.run_harness(case, container_name=NAME)
    runner.run_harness(
        case, container_name=NAME, surfaces=("tools", "prompts"), image="lynceus-target:abc",
        server_python=runner.TARGET_PYTHON, entry="app.py", pythonpath=["src"],
    )
    runner.run_harness_surfaces(case, ("tools", "prompts"), container_name=NAME)
    runner.run_validate(case, [{"id": "a"}], container_name=NAME, total_timeout=30.0)

    assert captured[0] == _expected(case, tail=["/case/server.py", "--timeout", "20.0"])
    assert captured[1] == _expected(
        case, image="lynceus-target:abc", env=["-e", "PYTHONPATH=/case/src"],
        tail=["/case/app.py", "--timeout", "20.0", "--server-python", "/opt/target/bin/python", "--surfaces", "tools,prompts"],
    )
    assert captured[2] == _expected(
        case, tail=["/case/server.py", "--timeout", "20.0", "--surfaces", "tools,prompts"]
    )
    assert captured[3] == _expected(
        case, stdin=True,
        tail=["/case/server.py", "--timeout", "15.0", "--mode", "validate", "--attempts-stdin", "--progress", "--total-timeout", "30.0"],
    )


def test_an_empty_or_fixed_only_run_config_does_not_change_the_docker_command_either(commands):
    case, captured = commands
    runner.run_harness(case, container_name=NAME)
    runner.run_harness(case, container_name=NAME, run_config=RunConfig())
    only_fixed = parse_run_config({"fixed": [{"tool": "t", "parameter": "p", "value": "v"}]})
    runner.run_harness(case, container_name=NAME, run_config=only_fixed)
    assert captured[0] == captured[1] == captured[2]


# -- con [run]: solo un argumento más para el harness; el sandbox no cambia ---------------

def test_a_run_config_only_appends_run_config_to_the_harness_arguments(commands):
    case, captured = commands
    config = parse_run_config(
        {
            "args": ["--api-token", "DUMMY-x"],
            "env": {"REGION": "eu"},
            "fixtures": [{"kind": "dir", "path": "/tmp/lynceus-fixture"}],
        }
    )
    runner.run_harness(case, container_name=NAME)
    runner.run_harness(case, container_name=NAME, run_config=config)
    runner.run_validate(case, [{"id": "a"}], container_name=NAME, total_timeout=30.0, run_config=config)

    base, with_config, validate = captured
    assert with_config[: len(base)] == base
    assert with_config[len(base):][0] == "--run-config"
    assert json.loads(with_config[len(base):][1])["server_args"] == ["--api-token", "DUMMY-x"]
    assert validate[-2] == "--run-config"
    # Ni el valor ni los nombres llegan a `docker run` como -e/-v: solo el argumento del harness.
    for cmd in (with_config, validate):
        docker_part = cmd[: cmd.index("lynceus-sandbox:0.1")]
        assert docker_part.count("-e") == 1  # solo HOME, como siempre
        assert docker_part.count("-v") == 2  # solo el caso y el harness, como siempre


def test_the_security_flags_and_mounts_are_the_same_with_and_without_run_config(commands):
    case, captured = commands
    config = parse_run_config({"env": {"REGION": "eu"}, "fixtures": [{"kind": "dir", "path": "/tmp/f"}]})
    runner.run_harness(case, container_name=NAME)
    runner.run_harness(case, container_name=NAME, run_config=config)
    image_index = captured[0].index("lynceus-sandbox:0.1")
    assert captured[0][:image_index] == captured[1][:image_index]
    assert runner._security_flags("256m", "1", 64) == SECURITY_FLAGS


# -- harness: argumentos, entorno y fixtures --------------------------------------------

@pytest.fixture
def run_state():
    saved = dict(harness._RUN)
    harness._RUN.clear()
    try:
        yield harness._RUN
    finally:
        harness._RUN.clear()
        harness._RUN.update(saved)


def test_the_server_is_started_with_its_args_and_env_only_when_configured(run_state, monkeypatch):
    monkeypatch.delenv("PYTHONPATH", raising=False)
    params = harness._server_params("/case/server.py", "/usr/bin/python")
    assert params.args == ["/case/server.py"] and params.env is None

    run_state.update({"server_args": ["--api-token", "DUMMY-x"], "server_env": {"REGION": "eu"}})
    params = harness._server_params("/case/server.py", "/usr/bin/python")
    assert params.args == ["/case/server.py", "--api-token", "DUMMY-x"]
    assert params.env == {"REGION": "eu"}

    monkeypatch.setenv("PYTHONPATH", "/case/src")
    assert harness._server_params("/case/server.py", "/usr/bin/python").env == {"PYTHONPATH": "/case/src", "REGION": "eu"}


def test_parse_run_config_arg_checks_the_shape_only():
    assert harness._parse_run_config_arg('{"server_args":["--x"]}') == {"server_args": ["--x"]}
    for bad in ('[]', '{"other":1}', '{"server_args":[1]}', '{"server_env":{"A":1}}', '{"fixtures":{}}', "no json"):
        with pytest.raises((ValueError, TypeError)):
            harness._parse_run_config_arg(bad)


def test_main_reports_an_invalid_run_config_as_json_error(run_state, capsys, monkeypatch):
    monkeypatch.setattr("sys.argv", ["harness.py", "/case/server.py", "--run-config", "[]"])
    assert harness.main() == 1
    assert "--run-config no válido" in json.loads(capsys.readouterr().out)["error"]


@pytest.fixture
def tmp_under_tmp():
    base = Path(tempfile.mkdtemp(prefix="lynceus-runcfg-test-", dir="/tmp"))
    try:
        yield base
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_dir_and_file_fixtures_are_created_and_recreated_each_time(run_state, tmp_under_tmp):
    target = tmp_under_tmp / "data"
    note = tmp_under_tmp / "note.txt"
    run_state["fixtures"] = [
        {"kind": "dir", "path": str(target), "files": {"a/b.txt": "hola"}},
        {"kind": "file", "path": str(note), "content": "nota"},
    ]
    harness._prepare_fixtures()
    assert (target / "a" / "b.txt").read_text() == "hola" and note.read_text() == "nota"

    (target / "extra.txt").write_text("residuo")  # un intento anterior ensució la fixture
    note.write_text("cambiada")
    harness._prepare_fixtures()
    assert not (target / "extra.txt").exists()
    assert note.read_text() == "nota"


def test_fixtures_outside_tmp_are_refused_without_creating_anything(run_state):
    run_state["fixtures"] = [{"kind": "dir", "path": "/var/lynceus-nope"}]
    with pytest.raises(ValueError, match="fuera de /tmp"):
        harness._prepare_fixtures()
    assert not Path("/var/lynceus-nope").exists()


@pytest.mark.skipif(shutil.which("git") is None, reason="git no está instalado")
def test_git_repo_fixture_is_a_repository_with_one_commit_and_no_hooks(run_state, tmp_under_tmp):
    repo = tmp_under_tmp / "repo"
    run_state["fixtures"] = [
        {"kind": "git_repo", "path": str(repo), "files": {"README.md": "x\n"}, "message": "mensaje fijo"}
    ]
    harness._prepare_fixtures()
    log = subprocess.run(
        ["git", "-C", str(repo), "log", "--format=%s|%an"], capture_output=True, text=True, check=True,
    ).stdout.split()
    assert log == ["mensaje", "fijo|lynceus"] or "".join(log) == "mensajefijo|lynceus"
    status = subprocess.run(["git", "-C", str(repo), "status", "--short"], capture_output=True, text=True, check=True)
    assert status.stdout == ""
    harness._prepare_fixtures()  # recrear no falla ni duplica commits
    count = subprocess.run(
        ["git", "-C", str(repo), "rev-list", "--count", "HEAD"], capture_output=True, text=True, check=True,
    ).stdout.strip()
    assert count == "1"


# -- parámetros fijados ---------------------------------------------------------------------

REPO_TOOL = {
    "name": "git_diff",
    "input_schema": {
        "type": "object",
        "properties": {"repo_path": {"type": "string"}, "target": {"type": "string"}, "context": {"type": "integer"}},
        "required": ["repo_path", "target"],
    },
}
STATUS_TOOL = {
    "name": "git_status",
    "input_schema": {"type": "object", "properties": {"repo_path": {"type": "string"}}, "required": ["repo_path"]},
}


def _tools(*tools, prompts=None):
    return DiscoveredTools([json.loads(json.dumps(t)) for t in tools], {"prompts": prompts or []})


def _config(*fixed):
    return parse_run_config({"fixed": list(fixed)})


def test_a_fixed_parameter_is_not_attacked_and_keeps_its_value():
    tools = _tools(REPO_TOOL)
    apply_run_config(tools, _config({"tool": "git_diff", "parameter": "repo_path", "value": "/tmp/r"}))
    assert string_params(tools[0]) == ["target"]
    assert base_arguments(tools[0], skip="target") == {"repo_path": "/tmp/r"}


def test_fixed_optional_parameters_are_sent_too():
    tool = {"name": "up", "input_schema": {"type": "object", "properties": {
        "account": {"type": "string"}, "access_token": {"type": ["string", "null"]}}, "required": ["account"]}}
    tools = _tools(tool)
    apply_run_config(tools, _config({"tool": "up", "parameter": "access_token", "value": "DUMMY-t"}))
    assert base_arguments(tools[0], skip="account")["access_token"] == "DUMMY-t"


@pytest.mark.parametrize("module", [cmdi, ptrav, ssrf])
def test_no_attempt_of_any_class_puts_a_payload_in_a_fixed_parameter(module):
    tools = _tools(REPO_TOOL, STATUS_TOOL)
    apply_run_config(tools, _config({"tool": "*", "parameter": "repo_path", "value": "/tmp/r"}))
    attempts = module.build_attempts(tools, "receiver", "10.0.0.2") if module is ssrf else module.build_attempts(tools)
    assert attempts
    assert {attempt["parameter"] for attempt in attempts} == {"target"}
    for attempt in attempts:
        calls = attempt.get("calls") or [{"tool": attempt["tool"], "arguments": attempt["arguments"]}]
        for call in calls:
            if "repo_path" in call["arguments"]:
                assert call["arguments"]["repo_path"] == "/tmp/r"


def test_ptrav_write_attempts_keep_fixed_values_instead_of_neutral_text():
    tool = {"name": "save", "input_schema": {"type": "object", "properties": {
        "path": {"type": "string"}, "content": {"type": "string"}, "repo_path": {"type": "string"}}, "required": ["path"]}}
    tools = _tools(tool)
    apply_run_config(tools, _config({"tool": "save", "parameter": "repo_path", "value": "/tmp/r"}))
    writes = ptrav.build_write_attempts(tools)
    assert writes
    assert all(attempt["arguments"]["repo_path"] == "/tmp/r" for attempt in writes)
    assert all(attempt["parameter"] != "repo_path" and attempt["content_parameter"] != "repo_path" for attempt in writes)


def test_ssrf_second_step_calls_use_the_fixed_value_of_each_tool():
    other = {"name": "other", "input_schema": {"type": "object", "properties": {"repo_path": {"type": "string"}}, "required": ["repo_path"]}}
    tools = _tools(REPO_TOOL, other)
    apply_run_config(tools, _config({"tool": "*", "parameter": "repo_path", "value": "/tmp/r"}))
    attempts = ssrf.build_attempts(tools, "receiver", "10.0.0.2")
    second_steps = [call for attempt in attempts for call in attempt["calls"][1:]]
    assert second_steps and all(call["arguments"]["repo_path"] == "/tmp/r" for call in second_steps)


def test_a_named_entry_beats_the_wildcard_and_unmatched_entries_are_reported():
    tools = _tools(REPO_TOOL, STATUS_TOOL)
    matches = apply_run_config(
        tools,
        _config(
            {"tool": "*", "parameter": "repo_path", "value": "/tmp/all"},
            {"tool": "git_diff", "parameter": "repo_path", "value": "/tmp/one"},
            {"tool": "git_diff", "parameter": "no_such", "value": "x"},
            {"tool": "ghost", "parameter": "repo_path", "value": "x"},
        ),
    )
    assert tools[0]["fixed"] == {"repo_path": "/tmp/one"}
    assert tools[1]["fixed"] == {"repo_path": "/tmp/all"}
    by_key = {(m["tool"], m["parameter"]): m for m in matches}
    assert by_key[("*", "repo_path")]["matched"] == ["git_status"]  # git_diff lo pisa una entrada con su nombre
    assert by_key[("git_diff", "repo_path")]["matched"] == ["git_diff"]
    assert by_key[("git_diff", "no_such")]["matched"] == []
    assert by_key[("ghost", "repo_path")]["matched"] == []


def test_fixed_parameters_of_prompts_apply_only_with_surface_prompt():
    prompts = [{"name": "summarize", "arguments": [{"name": "url", "required": True}, {"name": "style", "required": False}]}]
    tools = _tools(prompts=prompts)
    apply_run_config(
        tools,
        _config(
            {"tool": "summarize", "parameter": "style", "value": 3, "surface": "prompt"},
            {"tool": "summarize", "parameter": "url", "value": "DUMMY"},  # surface por defecto = tool: no coincide
        ),
    )
    assert tools.prompts[0]["fixed"] == {"style": "3"}  # get_prompt solo admite cadenas
    attempts = prompt_attempts(cmdi.build_attempts, tools)
    assert {a["parameter"] for a in attempts} == {"url"}
    assert all(a["arguments"]["style"] == "3" for a in attempts)


def test_discovery_log_merges_where_fixed_parameters_matched():
    log = DiscoveryLog()
    config = _config({"tool": "*", "parameter": "repo_path", "value": "/tmp/r"})
    with log.active():
        record_discovery(_tools(REPO_TOOL), config)
        record_discovery(_tools(REPO_TOOL, STATUS_TOOL), config)  # otra clase descubre lo mismo
    [entry] = log.fixed()
    assert entry["tool"] == "*" and entry["wildcard"] is True
    assert entry["matched"] == ["git_diff", "git_status"]


def test_discovery_without_run_config_is_untouched():
    tools = _tools(REPO_TOOL)
    record_discovery(tools)
    assert "fixed" not in tools[0]


# -- validate_case reenvía la configuración -------------------------------------------------

@pytest.mark.parametrize("module", [cmdi, ptrav])
def test_validate_case_forwards_run_config_only_when_given(monkeypatch, module):
    seen = {}

    def fake_run_harness(case_dir, **kwargs):
        seen["harness"] = kwargs
        return _tools(REPO_TOOL)

    def fake_run_validate(case_dir, attempts, **kwargs):
        seen["validate"] = kwargs
        seen["attempts"] = attempts
        return [{"id": a["id"], "status": "not_confirmed", "detail": None} for a in attempts]

    monkeypatch.setattr(module, "run_harness", fake_run_harness)
    monkeypatch.setattr(module, "run_validate", fake_run_validate)

    module.validate_case(Path("/some/case"))
    assert "run_config" not in seen["harness"] and "run_config" not in seen["validate"]

    config = parse_run_config({"fixed": [{"tool": "*", "parameter": "repo_path", "value": "/tmp/r"}], "args": ["--x"]})
    module.validate_case(Path("/some/case"), run_config=config)
    assert seen["harness"]["run_config"] is config and seen["validate"]["run_config"] is config
    assert {a["parameter"] for a in seen["attempts"]} == {"target"}
