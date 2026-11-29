"""Vigilante de inactividad de `run_validate` y su diagnóstico.

Sin Docker real: `_execute_watched` ejecuta `cmd` con `Popen`, así que el doble de
`docker run` es un proceso de Python que habla el mismo protocolo (lee el token y
los intentos de stdin, escribe líneas `LYNCEUS_PROGRESS` en stderr y el JSON final
en stdout). `docker` en sí (kill, info, logs...) se sustituye por funciones falsas.
"""

import argparse
import asyncio
import io
import json
import logging
import os
import stat
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from lynceus_sec.validator import diagnostics, harness, runner
from lynceus_sec.validator.runner import RunnerError

CASE_DIR = Path("/some/case")
TOKEN = "tok-0123456789abcdef"
ATTEMPTS = [{"id": "a1"}, {"id": "a2"}, {"id": "a3"}]

PROGRESS = diagnostics.PROGRESS_PREFIX


def _standin(body: str) -> list[str]:
    """`docker run` de mentira: un Python que lee el token y los intentos de stdin
    (como el harness) y ejecuta `body`, que puede usar `emit(id, status)`, `hang()`
    y `finish()`."""
    script = textwrap.dedent(
        f"""
        import json, sys, time
        token = sys.stdin.readline().strip()
        attempts = json.loads(sys.stdin.read())
        PREFIX = {PROGRESS!r}

        def emit(attempt_id, status="not_confirmed", tok=None):
            result = {{"id": attempt_id, "status": status, "detail": "d-" + attempt_id}}
            sys.stderr.write(f"{{PREFIX}} {{tok or token}} {{json.dumps(result)}}\\n")
            sys.stderr.flush()
            return result

        def finish(results):
            print(json.dumps({{"results": results}}))

        def hang():
            time.sleep(120)
        """
    ) + textwrap.dedent(body)
    return [sys.executable, "-c", script]


@pytest.fixture
def fast_watch(monkeypatch):
    """Sondeo rápido y sin tocar Docker: kill y diagnóstico quedan registrados."""
    monkeypatch.setattr(runner, "_WATCH_POLL_INTERVAL", 0.02)
    events = []
    monkeypatch.setattr(runner, "kill_container", lambda name, **kw: events.append(("kill", name)) or True)

    def fake_diagnose(container_name, start_mono, start_wall, reason, *, token=None):
        events.append(("diagnose", container_name, reason))
        return diagnostics.Diagnostics(text="TEXTO-DIAG", path=Path("/cache/diagnostics/x.txt"))

    monkeypatch.setattr(runner, "_diagnose", fake_diagnose)
    return events


def _watch(cmd, *, idle_timeout, wall=60.0, attempts=ATTEMPTS):
    return runner._execute_watched(
        CASE_DIR, cmd, "lynceus-sandbox-test", wall,
        input_text=json.dumps(attempts), idle_timeout=idle_timeout, token=TOKEN, attempts=attempts,
    )


# -- corte por inactividad ---------------------------------------------------------

def test_idle_cut_keeps_finished_results_and_marks_the_rest_inconclusive(fast_watch):
    cmd = _standin('emit("a1", "confirmed")\nhang()\n')

    started = time.monotonic()
    payload = _watch(cmd, idle_timeout=0.6)
    elapsed = time.monotonic() - started

    results = {result["id"]: result for result in payload["results"]}
    assert [result["id"] for result in payload["results"]] == ["a1", "a2", "a3"]  # mismo orden que los intentos
    assert results["a1"]["status"] == "confirmed"  # lo terminado se conserva tal cual
    for attempt_id in ("a2", "a3"):
        assert results[attempt_id]["status"] == "inconclusive"
        assert "sin progreso en 1s" in results[attempt_id]["detail"]
        assert "/cache/diagnostics/x.txt" in results[attempt_id]["detail"]
    assert all(result["status"] != "not_confirmed" for result in payload["results"][1:])
    assert elapsed < 15  # no esperó a los 120 s del doble colgado


def test_idle_cut_with_no_progress_at_all_makes_every_attempt_inconclusive(fast_watch):
    payload = _watch(_standin("hang()\n"), idle_timeout=0.5)

    assert [result["status"] for result in payload["results"]] == ["inconclusive"] * 3


def test_diagnostics_are_collected_before_the_container_is_killed(fast_watch):
    _watch(_standin("hang()\n"), idle_timeout=0.5)

    kinds = [event[0] for event in fast_watch]
    assert kinds == ["diagnose", "kill"]
    assert fast_watch[0][1] == fast_watch[1][1] == "lynceus-sandbox-test"
    assert "sin progreso" in fast_watch[0][2]


def test_slow_but_progressing_server_is_not_cut(fast_watch):
    """Cada intento tarda 0,25 s y el vigilante espera 1 s sin progreso: el total
    (1 s) lo supera de sobra, pero nunca pasa tanto entre dos líneas."""
    body = """
    results = []
    for attempt in attempts:
        time.sleep(0.25)
        results.append(emit(attempt["id"]))
    finish(results)
    """
    payload = _watch(_standin(body), idle_timeout=1.0, attempts=[{"id": f"a{i}"} for i in range(5)])

    assert [result["status"] for result in payload["results"]] == ["not_confirmed"] * 5
    assert fast_watch == []  # ni diagnóstico ni kill


def test_a_finished_run_returns_stdout_json_not_the_progress_lines(fast_watch):
    body = """
    emit("a1", "confirmed")
    finish([{"id": "a1", "status": "not_confirmed", "detail": "autoridad: stdout"}])
    """
    payload = _watch(_standin(body), idle_timeout=5.0, attempts=[{"id": "a1"}])

    assert payload == {"results": [{"id": "a1", "status": "not_confirmed", "detail": "autoridad: stdout"}]}


def test_progress_lines_without_the_token_are_ignored(fast_watch):
    """El servidor analizado hereda el stderr del harness: sus líneas ni cuentan
    como resultado ni mantienen vivo al vigilante."""
    body = """
    for _ in range(40):
        emit("a1", "confirmed", tok="token-falso")
        time.sleep(0.05)
    hang()
    """
    payload = _watch(_standin(body), idle_timeout=0.8)

    assert [result["status"] for result in payload["results"]] == ["inconclusive"] * 3


def test_failing_harness_reports_its_stderr_without_progress_lines(fast_watch):
    body = """
    emit("a1")
    sys.stderr.write("boom en el harness\\n")
    sys.exit(3)
    """
    with pytest.raises(RunnerError, match="code=3") as excinfo:
        _watch(_standin(body), idle_timeout=5.0)

    assert "boom en el harness" in str(excinfo.value)
    assert PROGRESS not in str(excinfo.value)


# -- límite de seguridad -----------------------------------------------------------

def test_wall_clock_limit_still_raises_runner_error_with_diagnostics(fast_watch):
    with pytest.raises(RunnerError, match="no terminó en 0.6s") as excinfo:
        _watch(_standin("hang()\n"), idle_timeout=100.0, wall=0.6)

    assert "TEXTO-DIAG" in str(excinfo.value)
    assert "/cache/diagnostics/x.txt" in str(excinfo.value)
    assert [event[0] for event in fast_watch] == ["diagnose", "kill"]


def test_wall_clock_error_says_so_when_docker_kill_hangs(fast_watch, monkeypatch):
    monkeypatch.setattr(runner, "kill_container", lambda name, **kw: False)

    with pytest.raises(RunnerError, match="docker kill lynceus-sandbox-test no respondió"):
        _watch(_standin("hang()\n"), idle_timeout=100.0, wall=0.5)


def test_run_validate_keeps_the_safety_formula_and_adds_the_idle_default(monkeypatch):
    monkeypatch.setattr(runner, "_docker_available", lambda: True)
    monkeypatch.setattr(runner, "_image_exists", lambda image: True)
    captured = {}

    def fake_watched(case_dir, cmd, name, wall_clock_timeout, **kwargs):
        captured.update(kwargs, wall=wall_clock_timeout, cmd=cmd)
        return {"results": []}

    monkeypatch.setattr(runner, "_execute_watched", fake_watched)
    attempts = [{"id": f"a{i}"} for i in range(255)]

    runner.run_validate(CASE_DIR, attempts)

    assert captured["wall"] == 255 * (15.0 + 5.0) + 20.0  # 5120 s: la fórmula de siempre
    assert "5100.0" in captured["cmd"]  # --total-timeout sin tocar
    assert captured["idle_timeout"] == 15.0 + 30.0
    assert "--progress" in captured["cmd"]
    assert len(captured["token"]) == 32 and captured["token"] not in " ".join(captured["cmd"])

    runner.run_validate(CASE_DIR, attempts[:3], call_timeout=7.0)
    assert captured["idle_timeout"] == 37.0


def test_run_validate_returns_the_watchdog_results(monkeypatch):
    monkeypatch.setattr(runner, "_docker_available", lambda: True)
    monkeypatch.setattr(runner, "_image_exists", lambda image: True)
    cut = [{"id": "a1", "status": "inconclusive", "detail": "sin progreso en 45s"}]
    monkeypatch.setattr(runner, "_execute_watched", lambda *a, **k: {"results": cut})

    assert runner.run_validate(CASE_DIR, [{"id": "a1"}]) == cut


# -- kill_container ----------------------------------------------------------------

def test_kill_container_passes_a_timeout(monkeypatch):
    seen = {}

    def fake_run(cmd, **kwargs):
        seen.update(cmd=cmd, **kwargs)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(runner.subprocess, "run", fake_run)

    assert runner.kill_container("c1") is True
    assert seen["cmd"] == ["docker", "kill", "c1"]
    assert seen["timeout"] == 10.0


def test_kill_container_that_hangs_is_swallowed_and_logged(monkeypatch, caplog):
    def fake_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])

    monkeypatch.setattr(runner.subprocess, "run", fake_run)

    with caplog.at_level(logging.WARNING, logger=runner.__name__):
        assert runner.kill_container("c-colgado") is False  # no lanza

    assert any("c-colgado" in record.getMessage() and "10s" in record.getMessage() for record in caplog.records)


def test_kill_container_without_docker_binary_is_swallowed_and_logged(monkeypatch, caplog):
    def fake_run(cmd, **kwargs):
        raise FileNotFoundError("docker")

    monkeypatch.setattr(runner.subprocess, "run", fake_run)

    with caplog.at_level(logging.WARNING, logger=runner.__name__):
        assert runner.kill_container("c1") is False

    assert caplog.records


def test_short_path_timeout_also_diagnoses_before_killing(monkeypatch):
    """`_execute` (descubrimiento) usa el mismo orden: diagnóstico y luego kill."""
    events = []

    def fake_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 0))

    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    monkeypatch.setattr(
        runner, "_diagnose",
        lambda name, *a, **k: events.append("diagnose") or diagnostics.Diagnostics("TEXTO-DIAG", None),
    )
    monkeypatch.setattr(runner, "kill_container", lambda name, **kw: events.append("kill") or True)

    with pytest.raises(RunnerError, match="no terminó") as excinfo:
        runner._execute(CASE_DIR, ["docker", "run"], "c1", 1.0)

    assert events == ["diagnose", "kill"]
    assert "TEXTO-DIAG" in str(excinfo.value)


# -- diagnóstico -------------------------------------------------------------------

class FakeDocker:
    """`subprocess.run` falso: responde según el subcomando y guarda las llamadas."""

    def __init__(self, **overrides):
        self.calls = []
        long_logs = "\n".join(f"linea {i} " + "x" * 90 for i in range(50))
        self.outputs = {
            "info": "27.1.0",
            "ps": "lynceus-sandbox-abc\tUp 5 minutes\t5 minutes ago\nlynceus-sandbox-old\tUp 2 hours\t2 hours ago",
            "inspect": json.dumps({
                "Status": "running", "Running": True, "Pid": 4242, "OOMKilled": False, "ExitCode": 0,
                "StartedAt": "2026-11-27T21:49:08Z", "Health": {"Log": ["no debe salir"]},
                "Env": ["SECRETO=hunter2"],
            }),
            "logs": (
                long_logs + "\n"  # relleno primero: el recorte a 4 KB conserva el final
                f"{PROGRESS} {TOKEN} " + json.dumps({"id": "a1", "status": "confirmed"}) + "\n"
                'File "/Users/alberto/proyecto/server.py", line 3\n'
                "API_TOKEN=abc123xyz\n"
                f"token de sesion {TOKEN}\n"
                "con\x07control\x1b[31m\n"
            ),
            "top": "PID PPID STAT ETIME COMM\n1 0 Ss 00:05 python\n7 1 D 00:04 git",
            "stats": "cpu=0.00% mem=20MiB / 256MiB pids=3",
        }
        self.outputs.update(overrides)

    def __call__(self, cmd, **kwargs):
        self.calls.append((cmd, kwargs))
        out = self.outputs[cmd[1]]
        if isinstance(out, BaseException):
            raise out
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")


def _collect(fake, **kwargs):
    return diagnostics.collect("lynceus-sandbox-abc", run=fake, secrets=(TOKEN,), **kwargs)


def test_diagnostics_run_the_agreed_commands_with_bounded_arguments(monkeypatch):
    fake = FakeDocker()
    _collect(fake)

    commands = {cmd[1]: cmd for cmd, _ in fake.calls}
    assert set(commands) == {"info", "ps", "inspect", "logs", "top", "stats"}
    assert commands["inspect"][2:4] == ["--format", "{{json .State}}"]  # solo State, nunca el inspect entero
    assert commands["logs"][2:4] == ["--tail", "50"]
    assert commands["top"][-2:] == ["-eo", "pid,ppid,stat,etime,comm"]  # sin la línea de comandos de los procesos
    assert "--no-stream" in commands["stats"]
    assert all(kwargs["timeout"] <= 10.0 for _, kwargs in fake.calls)


def test_diagnostics_state_keeps_only_the_listed_fields():
    text = _collect(FakeDocker())

    assert '"Pid": 4242' in text and '"Status": "running"' in text
    assert "Health" not in text and "hunter2" not in text and "SECRETO" not in text


def test_diagnostics_are_sanitized(monkeypatch):
    monkeypatch.setenv("HOME", "/Users/alberto")
    text = _collect(FakeDocker())

    assert "/Users/alberto" not in text
    assert "~/proyecto/server.py" in text
    assert "abc123xyz" not in text and "API_TOKEN=***" in text
    assert TOKEN not in text  # el token de progreso nunca sale
    assert PROGRESS not in text  # los latidos se quitan de los logs
    assert "\x07" not in text and "\x1b" not in text


def test_diagnostics_logs_are_bounded_to_4kb():
    text = _collect(FakeDocker())

    logs = text.split("== logs", 1)[1].split("\n== ", 1)[0]
    assert len(logs.encode()) <= diagnostics.LOG_MAX_BYTES + 200  # + el título de la sección
    assert "linea 49" in logs and "linea 0 " not in logs  # se conserva el final, no el principio
    assert len(text) <= diagnostics.FILE_MAX_CHARS


def test_diagnostics_mark_the_target_container_in_ps_and_list_the_others():
    text = _collect(FakeDocker())

    assert "-> lynceus-sandbox-abc" in text and "   lynceus-sandbox-old" in text


def test_diagnostics_skip_the_rest_when_the_daemon_does_not_answer():
    fake = FakeDocker(info=subprocess.TimeoutExpired("docker", 10))

    text = _collect(fake)

    assert "NO responde" in text and "se omiten" in text
    assert [cmd[1] for cmd, _ in fake.calls] == ["info"]


def test_diagnostics_survive_a_failing_command():
    text = _collect(FakeDocker(logs=subprocess.TimeoutExpired("docker", 10), top=OSError("sin docker")))

    assert "timeout tras 10s" in text
    assert "== estado (State) ==" in text and "== recursos (stats) ==" in text


def test_diagnostics_flag_a_wall_vs_monotonic_gap_as_a_suspended_host():
    text = _collect(FakeDocker(), wall_elapsed=5489.0, monotonic_elapsed=5120.0)

    assert "desfase=369s" in text
    assert "suspendido" in text and "Docker" in text


def test_diagnostics_do_not_flag_a_small_gap():
    text = _collect(FakeDocker(), wall_elapsed=100.0, monotonic_elapsed=99.5)

    assert "AVISO" not in text


def test_sanitize_masks_extra_secrets_and_home(monkeypatch):
    monkeypatch.setenv("HOME", "/Users/alberto")

    out = diagnostics.sanitize("ruta /Users/alberto/x y /home/otro/y secreto=hola Authorization: Bearer abc", secrets=("hola",))

    assert "alberto" not in out and "/home/otro" not in out
    assert "hola" not in out and "Bearer abc" not in out


def test_diagnostics_message_is_bounded_and_points_to_the_file():
    diag = diagnostics.Diagnostics(text="x" * 10_000, path=Path("/cache/diagnostics/d.txt"))

    message = diag.message()

    assert len(message) < diagnostics.MESSAGE_MAX_CHARS + 100
    assert message.endswith("(diagnóstico completo: /cache/diagnostics/d.txt)")


def test_diagnostics_file_is_0600_in_a_0700_directory_under_the_cache_dir():
    from lynceus_sec.validator.build import cache_base_dir

    path = diagnostics.write_file("contenido", "lynceus-sandbox-abc")

    assert path is not None
    assert path.parent == Path(cache_base_dir()) / "diagnostics"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert path.read_text(encoding="utf-8").strip() == "contenido"


def test_diagnostics_file_name_cannot_escape_the_directory():
    path = diagnostics.write_file("x", "../../etc/passwd")

    assert path is not None and path.parent.name == "diagnostics"
    assert ".." not in path.name and "/" not in path.name


def test_diagnostics_file_failure_is_not_fatal(monkeypatch):
    monkeypatch.setattr(os, "open", lambda *a, **k: (_ for _ in ()).throw(PermissionError("no")))

    assert diagnostics.write_file("x", "c") is None
    assert diagnostics.collect_and_store("c", run=FakeDocker()).path is None


def test_runner_diagnose_never_raises(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("fallo inesperado")

    monkeypatch.setattr(runner.diagnostics, "collect_and_store", boom)

    diag = runner._diagnose("c1", time.monotonic(), time.time(), "motivo")

    assert "no se pudo recoger" in diag.text and diag.path is None


# -- harness: líneas de progreso y faulthandler ---------------------------------------

def test_harness_emits_one_authenticated_progress_line_per_finished_attempt(monkeypatch, capsys):
    async def fake_attempt(server_path, attempt, timeout, interpreter):
        return {"id": attempt["id"], "status": "not_confirmed", "detail": "ok"}

    monkeypatch.setattr(harness, "_run_one_attempt", fake_attempt)
    monkeypatch.setattr(harness, "_arm_stack_dump", lambda seconds: None)

    payload = asyncio.run(harness._validate("/x", ATTEMPTS, 15.0, 60.0, "py", progress_token=TOKEN))

    lines = [line for line in capsys.readouterr().err.splitlines() if line.startswith(PROGRESS)]
    assert len(lines) == 3
    for line, attempt in zip(lines, ATTEMPTS):
        prefix, token, body = line.split(" ", 2)
        assert prefix == PROGRESS and token == TOKEN
        assert json.loads(body)["id"] == attempt["id"]
    assert [result["id"] for result in payload["results"]] == ["a1", "a2", "a3"]  # la salida final no cambia


def test_harness_announces_attempts_skipped_by_the_total_timeout_too(monkeypatch, capsys):
    monkeypatch.setattr(harness, "_arm_stack_dump", lambda seconds: None)

    asyncio.run(harness._validate("/x", ATTEMPTS, 15.0, -1.0, "py", progress_token=TOKEN))

    err = capsys.readouterr().err
    assert err.count(PROGRESS) == 3 and "tiempo total agotado" in err


def test_harness_without_a_token_behaves_as_before(monkeypatch, capsys):
    async def fake_attempt(server_path, attempt, timeout, interpreter):
        return {"id": attempt["id"], "status": "not_confirmed"}

    armed = []
    monkeypatch.setattr(harness, "_run_one_attempt", fake_attempt)
    monkeypatch.setattr(harness, "_arm_stack_dump", lambda seconds: armed.append(seconds))

    asyncio.run(harness._validate("/x", ATTEMPTS, 15.0, 60.0, "py"))

    assert capsys.readouterr().err == "" and armed == []


def test_harness_rearms_the_stack_dump_per_attempt_and_always_disarms(monkeypatch):
    events = []

    async def fake_attempt(server_path, attempt, timeout, interpreter):
        events.append(("run", attempt["id"]))
        if attempt["id"] == "a2":
            raise RuntimeError("explota")
        return {"id": attempt["id"], "status": "not_confirmed"}

    monkeypatch.setattr(harness, "_run_one_attempt", fake_attempt)
    monkeypatch.setattr(harness, "_arm_stack_dump", lambda seconds: events.append(("arm", seconds)))
    monkeypatch.setattr(harness, "_disarm_stack_dump", lambda: events.append(("disarm",)))
    monkeypatch.setattr(harness, "_emit_progress", lambda token, result: None)

    with pytest.raises(RuntimeError):
        asyncio.run(harness._validate("/x", ATTEMPTS, 15.0, 60.0, "py", progress_token=TOKEN))

    assert events == [
        ("arm", 15.0 + harness._STACK_DUMP_MARGIN), ("run", "a1"), ("disarm",),
        ("arm", 15.0 + harness._STACK_DUMP_MARGIN), ("run", "a2"), ("disarm",),  # también tras una excepción
    ]


def test_harness_reads_the_token_from_the_first_stdin_line(monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO(f"{TOKEN}\n" + json.dumps(ATTEMPTS)))
    args = argparse.Namespace(attempts_stdin=True, attempts=None, progress=True)

    assert harness._load_attempts(args) == ATTEMPTS
    assert args.progress_token == TOKEN


def test_harness_stdin_without_progress_is_just_the_attempts_json(monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(ATTEMPTS)))
    args = argparse.Namespace(attempts_stdin=True, attempts=None, progress=False)

    assert harness._load_attempts(args) == ATTEMPTS
    assert not hasattr(args, "progress_token")


def test_harness_stack_dump_failure_is_not_fatal(monkeypatch):
    def boom(*a, **k):
        raise ValueError("stderr sin descriptor")

    monkeypatch.setattr(harness.faulthandler, "dump_traceback_later", boom)

    harness._arm_stack_dump(10.0)  # no lanza
