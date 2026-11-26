from unittest.mock import patch

from rich.console import Console
from typer.testing import CliRunner

from lynceus_sec.cli import app
from lynceus_sec.cli_render import render_metrics_table
from lynceus_sec.core.metrics import ClassMetrics, compute_metrics
from lynceus_sec.validator.bench import CLASS_CONFIG, BenchResult

runner = CliRunner()


def _console():
    return Console(no_color=True, force_terminal=False, soft_wrap=True, width=200)


def _metrics(tp=0, fp=0, fn=0):
    return ClassMetrics(
        tp=tp, fp=fp, fn=fn,
        precision=None if tp + fp == 0 else tp / (tp + fp),
        recall=None if tp + fn == 0 else tp / (tp + fn),
    )


def _render(rows, capsys, **kwargs):
    render_metrics_table(_console(), rows, plain=True, **kwargs)
    return capsys.readouterr().out


def test_plain_fn_says_how_many_had_inconclusive_attempts(capsys):
    out = _render([("Inyección de comandos", _metrics(tp=3, fn=1))], capsys,
                  fn_with_inconclusive={"Inyección de comandos": 1})
    assert "fn=1 (1 con intentos inconclusos) precision=1.0 recall=0.75" in out


def test_plain_fn_is_unchanged_when_count_is_zero_or_missing(capsys):
    rows = [("A", _metrics(tp=3, fn=1)), ("B", _metrics(tp=1, fn=1))]
    out = _render(rows, capsys, fn_with_inconclusive={"A": 0})
    assert "A: tp=3 fp=0 fn=1 precision=1.0" in out
    assert "B: tp=1 fp=0 fn=1 precision=1.0" in out
    assert "inconclusos" not in out


def test_plain_without_argument_keeps_the_original_line(capsys):
    out = _render([("SSRF", _metrics(tp=2, fn=1))], capsys)
    assert out.strip() == "SSRF: tp=2 fp=0 fn=1 precision=1.0 recall=0.6666666666666666"


def test_plain_count_applies_to_the_global_row_too(capsys):
    rows = [("A", _metrics(tp=3, fn=1)), ("Global", _metrics(tp=3, fn=1))]
    out = _render(rows, capsys, fn_with_inconclusive={"A": 1, "Global": 1})
    assert "A: tp=3 fp=0 fn=1 (1 con intentos inconclusos)" in out
    assert "Global: tp=3 fp=0 fn=1 (1 con intentos inconclusos)" in out


def test_count_never_changes_metric_values(capsys):
    plain = _render([("A", _metrics(tp=3, fp=1, fn=2))], capsys)
    marked = _render([("A", _metrics(tp=3, fp=1, fn=2))], capsys, fn_with_inconclusive={"A": 2})
    assert "precision=0.75 recall=0.6" in plain
    assert "precision=0.75 recall=0.6" in marked


def test_rich_table_shows_the_same_wording(capsys):
    render_metrics_table(
        _console(), [("Inyección de comandos", _metrics(tp=3, fn=1))], plain=False,
        fn_with_inconclusive={"Inyección de comandos": 1},
    )
    assert "1 (1 con intentos inconclusos)" in capsys.readouterr().out


def _result(class_name, missed):
    return BenchResult(
        class_name=class_name, vuln_class=CLASS_CONFIG[class_name]["vuln_class"], case_results=[],
        all_findings=[], labels={}, inconclusive_by_case={}, metrics=compute_metrics([], {}),
        missed_due_to_inconclusive=missed,
    )


def _bench(missed_by_class, extra_args=()):
    def fake_run_class_benchmark(class_name, **kwargs):
        return _result(class_name, missed_by_class.get(class_name, 0))

    # Los resultados de prueba no tienen etiquetas: las métricas por clase salen a 0,
    # así que el recuento se comprueba sobre el texto, no sobre fn.
    with patch("lynceus_sec.cli.run_class_benchmark", side_effect=fake_run_class_benchmark):
        return runner.invoke(app, ["bench", "--plain", *extra_args])


def test_bench_without_missed_keeps_lines_unchanged():
    result = _bench({})
    assert result.exit_code == 0
    assert "Inyección de comandos: tp=0 fp=0 fn=0 precision" in result.stdout
    assert "Global: tp=0 fp=0 fn=0 precision" in result.stdout
    assert "con intentos inconclusos" not in result.stdout


def test_bench_marks_class_and_global_rows_from_missed_due_to_inconclusive():
    result = _bench({"command_injection": 1})
    assert result.exit_code == 0
    assert "Inyección de comandos: tp=0 fp=0 fn=0 (1 con intentos inconclusos)" in result.stdout
    assert "Global: tp=0 fp=0 fn=0 (1 con intentos inconclusos)" in result.stdout
    assert "Path traversal: tp=0 fp=0 fn=0 precision" in result.stdout


def test_bench_global_is_the_sum_over_classes():
    result = _bench({"command_injection": 1, "ssrf": 2})
    assert "Global: tp=0 fp=0 fn=0 (3 con intentos inconclusos)" in result.stdout


def test_bench_parallel_path_marks_rows_too():
    result = _bench({"command_injection": 1}, extra_args=("--jobs", "2"))
    assert result.exit_code == 0
    assert "Inyección de comandos: tp=0 fp=0 fn=0 (1 con intentos inconclusos)" in result.stdout
    assert "Global: tp=0 fp=0 fn=0 (1 con intentos inconclusos)" in result.stdout
