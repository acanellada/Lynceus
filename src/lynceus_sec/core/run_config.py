"""Configuración de ejecución del servidor analizado (`RunConfig`).

Un servidor real a veces no arranca, o no llega al código vulnerable, sin ayuda:
pide un argumento de línea de órdenes (`--fb-token`), una variable de entorno,
un repositorio que exista, o un parámetro que solo tiene sentido con un valor
concreto (`repo_path`, `access_token`). `RunConfig` lo declara, con límites
estrictos, en tres sitios con el mismo formato: la tabla `[run]` de un manifiesto
de la suite real (`[versions.run]` la sustituye entera para esa versión), el
bloque `run:` de un `labels.yaml` del benchmark propio y `scan --run-config`.

Qué es y qué no es:

- `args` y `env` van al proceso del servidor analizado, nunca al harness ni a
  `docker run` (el comando de Docker no cambia: solo recibe un argumento más
  para el harness). Los valores son literales del fichero: no se expande
  ninguna variable ni se lee el entorno del anfitrión.
- Los valores son siempre ficticios. Si la clave se llama como un secreto
  (token, secret, password, api_key, authorization...) el valor debe empezar por
  `DUMMY`; además, cualquier valor que parezca una credencial real se rechaza.
- `fixed` fija el valor de un parámetro de una tool o prompt concretos (o de
  todas con `tool = "*"`, explícito y destacado en el informe). Un parámetro
  fijado **no se ataca**: no recibe cargas, y el informe lo dice.
- `fixtures` prepara ficheros o un repositorio git bajo `/tmp` dentro del
  sandbox, con un vocabulario cerrado (no hay scripts).

Este módulo solo valida y serializa; no ejecuta nada.
"""

from __future__ import annotations

import json
import math
import re
import tomllib
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from lynceus_sec.core.model import Surface

WILDCARD = "*"

MAX_ARGS = 32
MAX_ENV = 32
MAX_FIXED = 64
MAX_FIXTURES = 8
MAX_FIXTURE_FILES = 16
MAX_FILE_CHARS = 4096
MAX_VALUE_CHARS = 200
DUMMY_PREFIX = "DUMMY"

_ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
_ENV_DENIED_EXACT = frozenset({
    "PATH", "HOME", "PWD", "OLDPWD", "USER", "LOGNAME", "SHELL", "TMPDIR", "IFS", "ENV", "BASH_ENV",
    "LANG", "LC_ALL", "TZ", "TERM",
})
_ENV_DENIED_PREFIXES = ("LD_", "DYLD_", "PYTHON", "LYNCEUS_", "DOCKER", "GIT_", "PIP_", "UV_", "HTTP_PROXY", "HTTPS_PROXY")
_PARAM_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")

# Nombres que delatan un secreto: para ellos el valor debe ser `DUMMY...`.
_SECRET_NAME = re.compile(
    r"(?i)(token|secret|passw(?:or)?d|passwd|api[_-]?key|apikey|credential|auth|bearer|private[_-]?key"
    r"|access[_-]?key|session|cookie|signature)"
)
_DUMMY_VALUE = re.compile(r"^DUMMY[A-Za-z0-9._-]{0,59}$")

# Formas conocidas de credencial real. Se buscan en cualquier valor, con o sin
# prefijo DUMMY: un valor ficticio no debe contener una credencial de verdad.
_SECRET_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    re.compile(r"\bEAA[A-Za-z0-9]{40,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"hooks\.slack\.com/services/[A-Za-z0-9/]{20,}"),
)
_BLOB = re.compile(r"^[A-Za-z0-9+/_=-]{32,}$")
_INTERPOLATION = re.compile(r"\$\{|\$\(|`|\$[A-Za-z_]")


class RunConfigError(ValueError):
    """Configuración inválida, con un mensaje apto para el usuario."""


def _entropy(text: str) -> float:
    counts = Counter(text)
    total = len(text)
    return -sum(n / total * math.log2(n / total) for n in counts.values())


def _check_literal(value: str, where: str) -> None:
    if len(value) > MAX_VALUE_CHARS:
        raise ValueError(f"{where}: valor de más de {MAX_VALUE_CHARS} caracteres")
    if any(ch in value for ch in ("\x00", "\n", "\r")):
        raise ValueError(f"{where}: el valor no puede llevar saltos de línea ni NUL")
    if _INTERPOLATION.search(value):
        raise ValueError(
            f"{where}: los valores son literales; no se admite expansión de variables ni de comandos "
            "(no se lee el entorno del anfitrión)"
        )


def _check_not_real_secret(value: str, where: str) -> None:
    for pattern in _SECRET_PATTERNS:
        if pattern.search(value):
            raise ValueError(f"{where}: el valor parece una credencial real; usa un valor ficticio (DUMMY...)")
    if (
        _BLOB.fullmatch(value)
        and not value.startswith((DUMMY_PREFIX, "/"))
        and any(ch.isdigit() for ch in value)
        and any(ch.isalpha() for ch in value)
        and _entropy(value) >= 4.0
    ):
        raise ValueError(f"{where}: el valor parece una credencial real (cadena larga y aleatoria); usa DUMMY...")


def check_dummy_value(value: str, *, name: str | None, where: str) -> None:
    """`name` es la clave (variable de entorno, parámetro o la opción que
    precede al valor). Si suena a secreto, el valor debe ser `DUMMY...`."""
    _check_literal(value, where)
    if name is not None and _SECRET_NAME.search(name) and not _DUMMY_VALUE.fullmatch(value):
        raise ValueError(
            f"{where}: {name!r} parece un secreto, así que su valor debe ser ficticio y empezar por "
            f"{DUMMY_PREFIX} (por ejemplo {DUMMY_PREFIX}-{name.lower().strip('-_')})"
        )
    _check_not_real_secret(value, where)


def _secret_flag_for(args: list[str], index: int) -> tuple[str | None, str]:
    """Para el argumento `args[index]`: (clave que lo nombra, valor a comprobar).
    `--flag=valor` -> (`--flag`, `valor`); un valor tras `--flag` -> (`--flag`, valor)."""
    token = args[index]
    if token.startswith("-") and "=" in token:
        flag, _, value = token.partition("=")
        return flag, value
    if token.startswith("-"):
        return token, ""
    previous = args[index - 1] if index > 0 else None
    if previous is not None and previous.startswith("-") and "=" not in previous:
        return previous, token
    return None, token


def _validate_fixture_path(value: str) -> str:
    path = PurePosixPath(value)
    if not path.is_absolute() or ".." in path.parts or "\x00" in value:
        raise ValueError(f"path {value!r} debe ser absoluto, sin '..'")
    try:
        path.relative_to("/tmp")
    except ValueError as exc:
        raise ValueError(f"path {value!r} debe estar bajo /tmp") from exc
    if str(path) == "/tmp":
        raise ValueError("path no puede ser /tmp mismo; usa una subcarpeta")
    return str(path)


def _validate_relative_file_name(name: str) -> str:
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or not name or "\x00" in name:
        raise ValueError(f"fichero {name!r} debe ser relativo, sin '..'")
    if path.parts[0] == ".git":
        raise ValueError(f"fichero {name!r}: no se puede escribir dentro de .git")
    return name


class FixedParam(BaseModel):
    """Valor fijo de un parámetro. `tool` es obligatorio: un nombre, o `"*"`
    (todas las tools con ese parámetro) de forma explícita."""

    model_config = ConfigDict(extra="forbid")

    tool: str
    parameter: str
    value: str | int | float | bool
    # Ausente = tool; `prompt` si el parámetro es un argumento de un prompt.
    surface: Surface | None = None

    @field_validator("tool")
    @classmethod
    def _tool(cls, value: str) -> str:
        if not value or len(value) > 128 or any(not ch.isprintable() for ch in value):
            raise ValueError("tool debe ser un nombre (o \"*\" para todas las tools de forma explícita)")
        return value

    @field_validator("parameter")
    @classmethod
    def _parameter(cls, value: str) -> str:
        if not _PARAM_NAME.fullmatch(value):
            raise ValueError(f"parameter {value!r} no es un nombre de parámetro válido")
        return value

    @field_validator("surface")
    @classmethod
    def _surface(cls, value: str | None) -> str | None:
        if value == "resource":
            raise ValueError("surface = \"resource\" aún no está soportada")
        return value

    @model_validator(mode="after")
    def _value_is_dummy(self) -> FixedParam:
        if isinstance(self.value, str):
            check_dummy_value(self.value, name=self.parameter, where=f"fixed {self.tool}.{self.parameter}")
        return self

    @property
    def wildcard(self) -> bool:
        return self.tool == WILDCARD

    @property
    def key(self) -> tuple[str, str, str | None]:
        return (self.tool, self.parameter, self.surface)


class Fixture(BaseModel):
    """Preparación del sandbox, recreada antes de cada arranque del servidor.
    `git_repo` hace `git init` y un único commit con `files`."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["git_repo", "file", "dir"]
    path: str
    files: dict[str, str] = Field(default_factory=dict)  # git_repo / dir: nombre relativo -> contenido
    content: str | None = None  # file
    message: str = "lynceus fixture"  # git_repo: mensaje del commit

    @field_validator("path")
    @classmethod
    def _path(cls, value: str) -> str:
        return _validate_fixture_path(value)

    @field_validator("message")
    @classmethod
    def _message(cls, value: str) -> str:
        if not value or len(value) > 100 or any(not ch.isprintable() for ch in value):
            raise ValueError("message debe ser una línea corta de texto imprimible")
        return value

    @model_validator(mode="after")
    def _shape(self) -> Fixture:
        if len(self.files) > MAX_FIXTURE_FILES:
            raise ValueError(f"como mucho {MAX_FIXTURE_FILES} ficheros por fixture")
        for name, text in self.files.items():
            _validate_relative_file_name(name)
            if len(text) > MAX_FILE_CHARS:
                raise ValueError(f"fichero {name!r}: más de {MAX_FILE_CHARS} caracteres")
        if self.kind == "file":
            if self.content is None or self.files:
                raise ValueError("kind = \"file\" lleva `content` y no `files`")
            if len(self.content) > MAX_FILE_CHARS:
                raise ValueError(f"content: más de {MAX_FILE_CHARS} caracteres")
        elif self.content is not None:
            raise ValueError(f"kind = {self.kind!r} lleva `files`, no `content`")
        if self.kind == "git_repo" and not self.files:
            raise ValueError("kind = \"git_repo\" necesita al menos un fichero en `files` para el commit")
        return self


class RunConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    fixed: list[FixedParam] = Field(default_factory=list)
    fixtures: list[Fixture] = Field(default_factory=list)

    @field_validator("args")
    @classmethod
    def _args(cls, value: list[str]) -> list[str]:
        if len(value) > MAX_ARGS:
            raise ValueError(f"como mucho {MAX_ARGS} argumentos")
        for index, token in enumerate(value):
            name, checked = _secret_flag_for(value, index)
            where = f"args[{index}]"
            if token.startswith("-") and "=" not in token:
                _check_literal(token, where)  # una opción sola: nada que comprobar como valor
                continue
            check_dummy_value(checked, name=name, where=where)
        return value

    @field_validator("env")
    @classmethod
    def _env(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > MAX_ENV:
            raise ValueError(f"como mucho {MAX_ENV} variables de entorno")
        for name, text in value.items():
            if not _ENV_NAME.fullmatch(name):
                raise ValueError(f"variable {name!r}: nombre en MAYÚSCULAS, dígitos y '_'")
            if name in _ENV_DENIED_EXACT or name.startswith(_ENV_DENIED_PREFIXES):
                raise ValueError(f"variable {name!r}: no se puede fijar (la controla Lynceus o el sandbox)")
            check_dummy_value(text, name=name, where=f"env.{name}")
        return value

    @field_validator("fixed")
    @classmethod
    def _fixed(cls, value: list[FixedParam]) -> list[FixedParam]:
        if len(value) > MAX_FIXED:
            raise ValueError(f"como mucho {MAX_FIXED} parámetros fijados")
        seen: set[tuple[str, str, str | None]] = set()
        for item in value:
            if item.key in seen:
                raise ValueError(f"parámetro fijado duplicado: {item.tool}.{item.parameter}")
            seen.add(item.key)
        return value

    @field_validator("fixtures")
    @classmethod
    def _fixtures(cls, value: list[Fixture]) -> list[Fixture]:
        if len(value) > MAX_FIXTURES:
            raise ValueError(f"como mucho {MAX_FIXTURES} fixtures")
        paths = [PurePosixPath(item.path) for item in value]
        for i, first in enumerate(paths):
            for second in paths[i + 1:]:
                if first == second or first in second.parents or second in first.parents:
                    raise ValueError(f"las fixtures {first} y {second} se solapan")
        return value

    @property
    def is_empty(self) -> bool:
        return not (self.args or self.env or self.fixed or self.fixtures)

    def harness_args(self) -> list[str]:
        """Argumentos extra del harness (solo lo que se ejecuta dentro del
        sandbox; `fixed` lo aplica el anfitrión). Vacío si no hay nada que
        pasar: así el comando de Docker no cambia sin `[run]`."""
        payload: dict[str, Any] = {}
        if self.args:
            payload["server_args"] = list(self.args)
        if self.env:
            payload["server_env"] = dict(self.env)
        if self.fixtures:
            payload["fixtures"] = [item.model_dump(exclude_defaults=True) for item in self.fixtures]
        if not payload:
            return []
        return ["--run-config", json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)]

    def fixed_for(self, name: str, surface: str | None) -> dict[str, Any]:
        """Parámetros fijados de la tool/prompt `name`. Una entrada con el
        nombre de la tool tiene prioridad sobre un `*`."""
        values: dict[str, Any] = {}
        for item in self.fixed:
            if item.surface == surface and item.wildcard:
                values[item.parameter] = item.value
        for item in self.fixed:
            if item.surface == surface and item.tool == name:
                values[item.parameter] = item.value
        return values


def parse_run_config(raw: Any, *, where: str = "run") -> RunConfig:
    """Valida un diccionario ya leído (TOML/YAML). Mensaje claro, sin traza."""
    if not isinstance(raw, dict):
        raise RunConfigError(f"{where} debe ser una tabla")
    try:
        return RunConfig.model_validate(raw)
    except ValidationError as exc:
        details = "; ".join(
            f"{'.'.join(str(part) for part in error['loc']) or '(raíz)'}: {error['msg'].removeprefix('Value error, ')}"
            for error in exc.errors()
        )
        raise RunConfigError(f"{where} inválido: {details}") from exc


def load_run_config_file(path: Path) -> RunConfig:
    """Lee el fichero de `scan --run-config`: un TOML con una tabla `[run]`
    (el mismo formato que un manifiesto de la suite real)."""
    try:
        data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise RunConfigError(f"no se pudo leer {path}: {exc.strerror or exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise RunConfigError(f"{path} no es un TOML válido: {exc}") from exc
    unknown = sorted(set(data) - {"run"})
    if unknown or "run" not in data:
        raise RunConfigError(f"{path} debe contener solo una tabla [run] (claves no admitidas: {unknown or 'ninguna; falta [run]'})")
    return parse_run_config(data["run"], where=f"[run] de {path}")


def run_kwargs(run_config: RunConfig | None) -> dict[str, RunConfig]:
    """`{}` sin configuración (o vacía): así las llamadas a los validadores y al
    runner son idénticas a las de siempre; solo se añade `run_config` si hay algo."""
    return {} if run_config is None or run_config.is_empty else {"run_config": run_config}
