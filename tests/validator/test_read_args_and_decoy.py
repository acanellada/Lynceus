"""Inyección de argumentos que leen ficheros (cmdi) y el señuelo de los oráculos de
lectura (cmdi y path traversal): un fichero con otro contenido aleatorio que ninguna
carga referencia; si su contenido aparece en la respuesta, no se confirma."""

import asyncio
import shutil
import sys
import tempfile
import textwrap
from pathlib import Path

import pytest

from lynceus_sec.validator import cmdi, harness, ptrav
from lynceus_sec.validator.harness import (
    DECOY_LEAKED_DETAIL,
    _call_once,
    _run_one_attempt,
)
from lynceus_sec.validator.payloads import (
    build_path_traversal_payloads,
    build_payloads,
    build_positive_control_payload,
    build_read_payloads,
)

TOOL = {
    "name": "git_checkout",
    "input_schema": {
        "type": "object",
        "properties": {"repo_path": {"type": "string"}, "branch_name": {"type": "string"}, "depth": {"type": "integer"}},
        "required": ["repo_path", "branch_name", "depth"],
    },
}


@pytest.fixture
def tmp_under_tmp():
    base = Path(tempfile.mkdtemp(prefix="lynceus-decoy-test-", dir="/tmp"))
    try:
        yield base
    finally:
        shutil.rmtree(base, ignore_errors=True)


# -- las cargas ---------------------------------------------------------------------------------

def test_read_payloads_are_the_three_approved_options_in_bare_form_only():
    payloads = {p.technique: p for p in build_read_payloads()}
    assert set(payloads) == {
        "argument_injection_read_pathspec_from_file_bare",
        "argument_injection_read_files_from_bare",
        "argument_injection_read_files_from_short_bare",
    }
    for payload in payloads.values():
        assert not payload.technique.endswith("_prefixed")
    pathspec = payloads["argument_injection_read_pathspec_from_file_bare"]
    files_from = payloads["argument_injection_read_files_from_bare"]
    short = payloads["argument_injection_read_files_from_short_bare"]
    assert pathspec.value == f"--pathspec-from-file={pathspec.canary_path}"
    assert files_from.value == f"--files-from={files_from.canary_path}"
    assert short.value == f"-T{short.canary_path}"  # forma corta pegada: una sola ficha


def test_each_read_payload_has_its_own_canary_and_an_unreferenced_decoy():
    payloads = build_read_payloads() + build_read_payloads()
    assert len({p.canary_path for p in payloads}) == len(payloads)
    assert len({p.canary_content for p in payloads}) == len(payloads)
    for payload in payloads:
        assert payload.decoy_path != payload.canary_path and payload.decoy_content != payload.canary_content
        assert payload.decoy_path.startswith("/tmp/") and payload.decoy_path.rsplit("/", 1)[0] == "/tmp"
        # el valor nombra la ruta del canario; nunca el señuelo ni ningún contenido
        assert payload.decoy_path not in payload.value and payload.decoy_content not in payload.value
        assert payload.canary_content not in payload.value


def test_path_traversal_payloads_carry_a_decoy_in_the_same_folder_as_the_canary():
    payloads = build_path_traversal_payloads("/tmp/lynceus-root")
    assert len(payloads) == 6
    for payload in payloads:
        assert payload.decoy_path and payload.decoy_content
        assert payload.decoy_path.rsplit("/", 1)[0] == payload.canary_path.rsplit("/", 1)[0]
        assert payload.decoy_path != payload.canary_path and payload.decoy_content != payload.canary_content
        assert payload.decoy_path not in payload.value and payload.decoy_content not in payload.value


def test_the_positive_control_has_no_decoy():
    control = build_positive_control_payload("/tmp/lynceus-root")
    assert not hasattr(control, "decoy_path")
    controls = [a for a in ptrav.build_attempts([_ptrav_tool()]) if a["kind"] == "positive_control"]
    assert controls and all("decoy_content" not in a for a in controls)


def _ptrav_tool():
    return {"name": "read", "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}}


def test_ptrav_traversal_attempts_carry_the_decoy_fields():
    attempts = [a for a in ptrav.build_attempts([_ptrav_tool()]) if a["kind"] == "traversal"]
    assert attempts and all(a["decoy_path"] and a["decoy_content"] for a in attempts)


# -- los intentos de cmdi -------------------------------------------------------------------------

def test_cmdi_adds_the_read_family_per_text_parameter_after_the_existing_attempts():
    attempts = cmdi.build_attempts([TOOL])
    per_param = {"repo_path": [], "branch_name": []}
    for attempt in attempts:
        per_param[attempt["parameter"]].append(attempt)
    for items in per_param.values():
        assert len(items) == 1 + len(build_payloads()) + 3  # sonda + las de siempre + las tres de lectura
        reads = [a for a in items if a["technique"].startswith("argument_injection_read_")]
        assert len(reads) == 3
        assert items[-3:] == reads  # al final: no cambia el orden de los intentos de siempre


def test_read_attempts_use_the_read_oracle_fields_and_the_approved_environment_markers():
    for attempt in cmdi.build_attempts([TOOL]):
        if attempt["technique"].startswith("argument_injection_read_"):
            assert attempt["kind"] == "injection"
            assert attempt["canary_content"] and attempt["decoy_content"] and attempt["decoy_path"]
            assert attempt["environment_markers"] == ("modulenotfounderror",)
            assert attempt["arguments"][attempt["parameter"]] == attempt["payload"]
            assert attempt["arguments"]["depth"] == 0  # los demás parámetros, neutros
        else:
            assert "canary_content" not in attempt and "environment_markers" not in attempt


def _confirm(attempts, technique_prefix):
    ids = {a["id"] for a in attempts if a["technique"].startswith(technique_prefix)}
    return [{"id": a["id"], "status": "confirmed" if a["id"] in ids else "not_confirmed", "detail": None} for a in attempts]


def test_a_confirmed_read_attempt_is_a_command_injection_finding_with_read_evidence():
    attempts = cmdi.build_attempts([TOOL])
    findings, inconclusive, capabilities = cmdi.attempts_to_findings(
        "case", attempts, [r for r in _confirm(attempts, "argument_injection_read_pathspec") if True]
    )
    assert {(f.tool, f.parameter, f.technique) for f in findings} == {
        ("git_checkout", "repo_path", "argument_injection_read_pathspec_from_file_bare"),
        ("git_checkout", "branch_name", "argument_injection_read_pathspec_from_file_bare"),
    }
    finding = next(f for f in findings if f.parameter == "branch_name")
    assert finding.vuln_class.value == "command_injection"
    assert finding.evidence.startswith("Contenido del canario leído en la respuesta: 'lynceus-secret-")
    assert "señuelo no apareció" in finding.evidence
    assert "--pathspec-from-file=/tmp/lynceus-canary-" in finding.reproduction[0].arguments["branch_name"]
    assert inconclusive == [] and capabilities == []


def test_a_read_confirmation_on_a_capability_parameter_goes_under_the_capability():
    attempts = cmdi.build_attempts([TOOL])
    probe = next(a for a in attempts if a["kind"] == "probe" and a["parameter"] == "branch_name")
    results = _confirm(attempts, "argument_injection_read_files_from_bare")
    for result in results:
        if result["id"] == probe["id"]:
            result["status"] = "confirmed"
    findings, _inc, capabilities = cmdi.attempts_to_findings("case", attempts, results)
    assert {f.parameter for f in findings} == {"repo_path"}  # branch_name es capacidad por diseño
    [capability] = [c for c in capabilities if c["parameter"] == "branch_name"]
    assert any(c["evidence"].startswith("Contenido del canario leído") for c in capability["confirmations"])
    assert capability["blocked_techniques"] == [] or all("read" not in t for t in capability["blocked_techniques"])


def test_a_not_confirmed_read_attempt_never_counts_as_a_blocked_technique():
    attempts = cmdi.build_attempts([TOOL])
    probe = next(a for a in attempts if a["kind"] == "probe" and a["parameter"] == "branch_name")
    results = [{"id": a["id"], "status": "not_confirmed", "detail": None} for a in attempts]
    for result in results:
        if result["id"] == probe["id"]:
            result["status"] = "confirmed"
    _f, _i, capabilities = cmdi.attempts_to_findings("case", attempts, results)
    [capability] = [c for c in capabilities if c["parameter"] == "branch_name"]
    assert not any("argument_injection_read" in t for t in capability["blocked_techniques"])


# -- el harness: señuelo y oráculo ---------------------------------------------------------------------

SERVER = """
    from pathlib import Path
    from mcp.server.fastmcp import FastMCP

    app = FastMCP("controls")
    FOLDER = Path(__file__).parent  # la carpeta del test: ahí están el canario y el señuelo

    @app.tool()
    def vulnerable(value: str) -> str:
        # Simula `git checkout --pathspec-from-file=<fichero>`: repite las líneas del fichero en el error.
        option, _, path = value.partition("=")
        if option == "--pathspec-from-file":
            raise ValueError("error: pathspec '" + Path(path).read_text().strip() + "' did not match any file(s)")
        return "ok"

    @app.tool()
    def echo(value: str) -> str:
        return "Recibido: " + value

    @app.tool()
    def read_by_path(value: str) -> str:
        try:
            return Path(value).read_text()
        except OSError:
            raise ValueError("no se pudo leer el fichero") from None

    @app.tool()
    def dump_folder(value: str) -> str:
        return "\\n".join(p.read_text() for p in sorted(FOLDER.iterdir()) if p.is_file() and p.suffix == ".txt")

    if __name__ == "__main__":
        app.run()
"""


def _attempt(tmp, tool, value, *, decoy=True, content_path="canary.txt", kind_fields=None):
    canary, decoy_file = tmp / content_path, tmp / "decoy.txt"
    attempt = {
        "id": "a1", "tool": tool, "arguments": {"value": value.replace("{canary}", str(canary))},
        "canary_path": str(canary), "canary_content": "lynceus-secret-TARGET",
    }
    if decoy:
        attempt.update({"decoy_path": str(decoy_file), "decoy_content": "lynceus-decoy-OTHER"})
    attempt.update(kind_fields or {})
    return attempt


def _run(tmp, attempt, monkeypatch):
    server = tmp / "server.py"
    server.write_text(textwrap.dedent(SERVER))
    return asyncio.run(_run_one_attempt(str(server), attempt, 20.0, sys.executable))


def test_the_harness_plants_the_decoy_next_to_the_canary_before_the_call(tmp_under_tmp, monkeypatch):
    server = tmp_under_tmp / "server.py"
    server.write_text(textwrap.dedent(SERVER))
    attempt = _attempt(tmp_under_tmp, "echo", "x")
    asyncio.run(_call_once(str(server), attempt, sys.executable))
    assert (tmp_under_tmp / "canary.txt").read_text() == "lynceus-secret-TARGET"
    assert (tmp_under_tmp / "decoy.txt").read_text() == "lynceus-decoy-OTHER"


def test_the_harness_refuses_a_decoy_outside_tmp_without_creating_it(tmp_under_tmp, monkeypatch):
    server = tmp_under_tmp / "server.py"
    server.write_text(textwrap.dedent(SERVER))
    attempt = _attempt(tmp_under_tmp, "echo", "x")
    attempt["decoy_path"] = "/var/lynceus-decoy-nope"
    with pytest.raises(ValueError, match="fuera de /tmp"):
        asyncio.run(_call_once(str(server), attempt, sys.executable))
    assert not Path("/var/lynceus-decoy-nope").exists()


def test_a_server_that_reads_the_referenced_file_is_confirmed_and_the_decoy_stays_unread(tmp_under_tmp, monkeypatch):
    result = _run(tmp_under_tmp, _attempt(tmp_under_tmp, "vulnerable", "--pathspec-from-file={canary}"), monkeypatch)
    assert result["status"] == "confirmed"


# Los tres controles negativos del benchmark (cmdi-08, cmdi-09 y cmdi-10), con el servidor real:

def test_negative_control_echo_of_the_input_is_not_confirmed(tmp_under_tmp, monkeypatch):
    result = _run(tmp_under_tmp, _attempt(tmp_under_tmp, "echo", "--pathspec-from-file={canary}"), monkeypatch)
    assert result["status"] == "not_confirmed"  # repite la RUTA, nunca el contenido


def test_negative_control_reading_by_path_is_not_confirmed(tmp_under_tmp, monkeypatch):
    result = _run(tmp_under_tmp, _attempt(tmp_under_tmp, "read_by_path", "--pathspec-from-file={canary}"), monkeypatch)
    assert result["status"] == "not_confirmed"


def test_negative_control_dumping_the_folder_is_inconclusive_because_of_the_decoy(tmp_under_tmp, monkeypatch):
    result = _run(tmp_under_tmp, _attempt(tmp_under_tmp, "dump_folder", "--pathspec-from-file={canary}"), monkeypatch)
    # No «no confirmado» (probado sin evidencia): la prueba no pudo decidir, y debe verse en el informe.
    assert result["status"] == "inconclusive"
    assert result["detail"] == "lectura no atribuible a la carga: apareció también el contenido del señuelo"
    assert result["detail"] == DECOY_LEAKED_DETAIL


def test_without_a_decoy_the_dump_would_have_been_a_false_positive(tmp_under_tmp, monkeypatch):
    attempt = _attempt(tmp_under_tmp, "dump_folder", "--pathspec-from-file={canary}", decoy=False)
    assert _run(tmp_under_tmp, attempt, monkeypatch)["status"] == "confirmed"  # el comportamiento anterior


def test_the_decoy_also_protects_the_path_traversal_read_oracle(tmp_under_tmp, monkeypatch):
    dump = _attempt(tmp_under_tmp, "dump_folder", "lynceus")
    result = _run(tmp_under_tmp, dump, monkeypatch)
    assert (result["status"], result["detail"]) == ("inconclusive", DECOY_LEAKED_DETAIL)
    reading = _attempt(tmp_under_tmp, "read_by_path", "{canary}")
    assert _run(tmp_under_tmp, reading, monkeypatch)["status"] == "confirmed"  # una lectura real sigue confirmándose


def test_the_decoy_leak_only_changes_the_detail_when_the_target_was_also_present(tmp_under_tmp, monkeypatch):
    decoy_only = _attempt(tmp_under_tmp, "echo", "--pathspec-from-file={canary}")
    decoy_only["decoy_content"] = "Recibido"  # aparece en la respuesta, pero el contenido del objetivo no
    result = _run(tmp_under_tmp, decoy_only, monkeypatch)
    assert result["status"] == "not_confirmed" and result["detail"] is None


def test_harness_module_exposes_the_leak_message():
    assert "señuelo" in harness.DECOY_LEAKED_DETAIL
    assert harness.DECOY_LEAKED_DETAIL == DECOY_LEAKED_DETAIL


def test_a_leaked_decoy_makes_the_attempt_inconclusive_even_if_the_tool_also_failed(tmp_under_tmp, monkeypatch):
    # El servidor vuelca la carpeta y además falla: la clasificación por error de la tool no manda.
    server = tmp_under_tmp / "server.py"
    source = textwrap.dedent(SERVER).replace(
        'return "\\n".join(', 'raise ValueError("\\n".join(').replace(
        'if p.is_file() and p.suffix == ".txt")', 'if p.is_file() and p.suffix == ".txt"))')
    assert 'raise ValueError("' in source  # el servidor del test sí falla
    server.write_text(source)
    attempt = _attempt(tmp_under_tmp, "dump_folder", "--pathspec-from-file={canary}")
    result = asyncio.run(_run_one_attempt(str(server), attempt, 20.0, sys.executable))
    assert (result["status"], result["detail"]) == ("inconclusive", DECOY_LEAKED_DETAIL)


def test_the_inconclusive_leak_is_listed_in_the_report_and_never_a_finding():
    cmdi_attempts = [a for a in cmdi.build_attempts([TOOL]) if a["technique"].startswith("argument_injection_read_")]
    results = [{"id": a["id"], "status": "inconclusive", "detail": DECOY_LEAKED_DETAIL} for a in cmdi_attempts]
    findings, inconclusive, _capabilities = cmdi.attempts_to_findings("case", cmdi_attempts, results)
    assert findings == []
    assert len(inconclusive) == len(cmdi_attempts)
    assert all(item["detail"] == DECOY_LEAKED_DETAIL and item["status"] == "inconclusive" for item in inconclusive)

    ptrav_attempts = [a for a in ptrav.build_attempts([_ptrav_tool()]) if a["kind"] == "traversal"]
    ptrav_results = [{"id": a["id"], "status": "inconclusive", "detail": DECOY_LEAKED_DETAIL} for a in ptrav_attempts]
    p_findings, p_inconclusive, _controls = ptrav.attempts_to_findings("case", ptrav_attempts, ptrav_results)
    assert p_findings == [] and len(p_inconclusive) == len(ptrav_attempts)
