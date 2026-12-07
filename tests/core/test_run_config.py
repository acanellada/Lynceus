"""`RunConfig`: validación estricta de argumentos, entorno, parámetros fijados y
fixtures, y la regla de que los valores son siempre ficticios."""

import json

import pytest

from lynceus_sec.core.run_config import (
    RunConfig,
    RunConfigError,
    load_run_config_file,
    parse_run_config,
    run_kwargs,
)

GOOD = {
    "args": ["--fb-token", "DUMMY-fb-token", "--repository", "/tmp/lynceus-fixture/repo"],
    "env": {"FB_APP_ID": "DUMMY-app-id", "REGION": "eu"},
    "fixed": [
        {"tool": "git_diff", "parameter": "repo_path", "value": "/tmp/lynceus-fixture/repo"},
        {"tool": "*", "parameter": "access_token", "value": "DUMMY-token"},
    ],
    "fixtures": [{"kind": "git_repo", "path": "/tmp/lynceus-fixture/repo", "files": {"README.md": "x"}}],
}


def test_a_complete_config_is_accepted():
    config = parse_run_config(GOOD)
    assert not config.is_empty
    assert config.args[0] == "--fb-token"


def test_an_empty_config_is_empty_and_adds_no_kwargs():
    assert RunConfig().is_empty
    assert run_kwargs(None) == {}
    assert run_kwargs(RunConfig()) == {}
    assert "run_config" in run_kwargs(parse_run_config(GOOD))


def test_unknown_keys_are_rejected():
    with pytest.raises(RunConfigError, match="Extra inputs"):
        parse_run_config({"argz": []})


# -- secretos: solo valores ficticios ------------------------------------------------

@pytest.mark.parametrize(
    "raw",
    [
        {"args": ["--fb-token", "realtoken1234"]},
        {"args": ["--fb-token=abc"]},
        {"args": ["--api-key", "no-dummy"]},
        {"env": {"API_KEY": "x"}},
        {"env": {"DB_PASSWORD": "hunter2"}},
        {"fixed": [{"tool": "t", "parameter": "access_token", "value": "abc"}]},
        {"fixed": [{"tool": "*", "parameter": "authorization", "value": "Bearer abc"}]},
    ],
)
def test_secret_named_keys_require_the_dummy_prefix(raw):
    with pytest.raises(RunConfigError, match="DUMMY"):
        parse_run_config(raw)


@pytest.mark.parametrize(
    "value",
    [
        "AKIAABCDEFGHIJKLMNOP",
        "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        "xoxb-1234567890-abcdefghij",
        "sk-abcdefghijklmnopqrstuvwx",
        "EAAGm0PX4ZCpsBAKabcdefghijklmnopqrstuvwxyz0123456789",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefgh",
        "-----BEGIN RSA PRIVATE KEY-----",
        "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fG3hJ5",
    ],
)
def test_values_that_look_like_real_credentials_are_rejected_even_for_innocent_names(value):
    with pytest.raises(RunConfigError, match="credencial real"):
        parse_run_config({"env": {"SOME_SETTING": value}})


def test_a_dummy_prefix_does_not_hide_a_real_credential_inside():
    with pytest.raises(RunConfigError, match="credencial real"):
        parse_run_config({"env": {"APP_TOKEN": "DUMMY-ghp_abcdefghijklmnopqrstuvwxyz0123456789"}})


@pytest.mark.parametrize("value", ["${HOME}", "$HOME", "$(cat /etc/passwd)", "`id`", "a\nb", "x" * 201])
def test_values_are_literals_without_expansion_newlines_or_excess_length(value):
    with pytest.raises(RunConfigError):
        parse_run_config({"env": {"SETTING": value}})


def test_paths_and_ordinary_values_are_not_mistaken_for_secrets():
    parse_run_config(
        {
            "args": ["--repository", "/tmp/lynceus-fixture/some/rather/long/path/with-123/and-more-segments"],
            "env": {"SETTING": "plain-value-123", "COMMIT": "0123456789abcdef0123456789abcdef01234567"},
        }
    )


# -- entorno -------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["PATH", "HOME", "LD_PRELOAD", "PYTHONPATH", "LYNCEUS_X", "DOCKER_HOST", "GIT_DIR", "lower", "1BAD"])
def test_denied_or_malformed_environment_names_are_rejected(name):
    with pytest.raises(RunConfigError):
        parse_run_config({"env": {name: "x"}})


# -- parámetros fijados ----------------------------------------------------------------

def test_fixed_requires_an_explicit_tool():
    with pytest.raises(RunConfigError, match="tool"):
        parse_run_config({"fixed": [{"parameter": "repo_path", "value": "/tmp/r"}]})


def test_wildcard_is_explicit_and_flagged():
    config = parse_run_config({"fixed": [{"tool": "*", "parameter": "repo_path", "value": "/tmp/r"}]})
    assert config.fixed[0].wildcard is True
    named = parse_run_config({"fixed": [{"tool": "git_diff", "parameter": "repo_path", "value": "/tmp/r"}]})
    assert named.fixed[0].wildcard is False


def test_duplicate_fixed_entries_are_rejected():
    entry = {"tool": "t", "parameter": "p", "value": "v"}
    with pytest.raises(RunConfigError, match="duplicado"):
        parse_run_config({"fixed": [entry, dict(entry)]})


def test_a_named_tool_wins_over_the_wildcard():
    config = parse_run_config(
        {
            "fixed": [
                {"tool": "*", "parameter": "repo_path", "value": "/tmp/all"},
                {"tool": "git_diff", "parameter": "repo_path", "value": "/tmp/one"},
            ]
        }
    )
    assert config.fixed_for("git_diff", None) == {"repo_path": "/tmp/one"}
    assert config.fixed_for("git_log", None) == {"repo_path": "/tmp/all"}
    assert config.fixed_for("git_log", "prompt") == {}


def test_resource_surface_is_not_supported_yet():
    with pytest.raises(RunConfigError, match="resource"):
        parse_run_config({"fixed": [{"tool": "t", "parameter": "p", "value": "v", "surface": "resource"}]})


# -- fixtures -------------------------------------------------------------------------

@pytest.mark.parametrize(
    "fixture",
    [
        {"kind": "dir", "path": "/etc/x"},
        {"kind": "dir", "path": "/tmp"},
        {"kind": "dir", "path": "/tmp/../etc"},
        {"kind": "dir", "path": "relative"},
        {"kind": "git_repo", "path": "/tmp/r", "files": {"../a": "b"}},
        {"kind": "git_repo", "path": "/tmp/r", "files": {"/abs": "b"}},
        {"kind": "git_repo", "path": "/tmp/r", "files": {".git/config": "b"}},
        {"kind": "git_repo", "path": "/tmp/r"},
        {"kind": "file", "path": "/tmp/f"},
        {"kind": "file", "path": "/tmp/f", "content": "x", "files": {"a": "b"}},
        {"kind": "dir", "path": "/tmp/d", "content": "x"},
        {"kind": "script", "path": "/tmp/s"},
        {"kind": "dir", "path": "/tmp/d", "files": {"a": "x" * 5000}},
    ],
)
def test_invalid_fixtures_are_rejected(fixture):
    with pytest.raises(RunConfigError):
        parse_run_config({"fixtures": [fixture]})


def test_overlapping_fixtures_are_rejected():
    with pytest.raises(RunConfigError, match="solapan"):
        parse_run_config({"fixtures": [{"kind": "dir", "path": "/tmp/a"}, {"kind": "dir", "path": "/tmp/a/b"}]})


# -- harness -----------------------------------------------------------------------------

def test_harness_args_are_empty_without_anything_to_run_inside_the_sandbox():
    only_fixed = parse_run_config({"fixed": [{"tool": "t", "parameter": "p", "value": "v"}]})
    assert only_fixed.harness_args() == []
    assert RunConfig().harness_args() == []


def test_harness_args_carry_args_env_and_fixtures_but_not_fixed():
    args = parse_run_config(GOOD).harness_args()
    assert args[0] == "--run-config" and len(args) == 2
    payload = json.loads(args[1])
    assert set(payload) == {"server_args", "server_env", "fixtures"}
    assert payload["server_args"] == GOOD["args"]
    assert payload["fixtures"][0]["kind"] == "git_repo"


# -- fichero -----------------------------------------------------------------------------

def test_run_config_file_needs_a_run_table(tmp_path):
    good = tmp_path / "rc.toml"
    good.write_text('[run]\nargs = ["--x"]\n')
    assert load_run_config_file(good).args == ["--x"]

    for text in ('args = ["--x"]\n', '[run]\nargs = []\n[other]\nx = 1\n', "no es toml ["):
        bad = tmp_path / "bad.toml"
        bad.write_text(text)
        with pytest.raises(RunConfigError):
            load_run_config_file(bad)
    with pytest.raises(RunConfigError, match="no se pudo leer"):
        load_run_config_file(tmp_path / "missing.toml")
