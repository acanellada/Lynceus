"""Manifiestos de servidores reales (`benchmark/real/*.toml`): un fichero por
vulnerabilidad real, con sus versiones (vulnerable y, si existe, corregida) y
los hallazgos `(tool, parameter)` esperados en cada una.

`expected` sale siempre del aviso (`advisory`, obligatorio) y del código del
commit, nunca de ejecutar Lynceus: comparar contra la propia herramienta que
se evalúa sería circular. Si el aviso nombra una herramienta que Lynceus no
puede confirmar (p. ej. una escritura, que su oráculo de path traversal no
lee de vuelta), ese hallazgo se incluye igual en `expected` y aparecerá como
falso negativo: el resultado correcto, no uno que haya que ocultar. La única
salida es `out_of_scope = "<motivo>"` en esa entrada, para lo que el aviso
nombra pero ningún oráculo actual puede ver: queda fuera de tp/fn/fp, pero se
muestra por versión y en un contador junto al `Global` del bench, y avisa si
Lynceus llega a confirmarla. El motivo es obligatorio y va en el propio campo.

No todo fallo real tiene un CVE asignado (puede quedarse en un issue o un
GHSA sin número de CVE); por eso `cve` es opcional y `advisory` es el único
campo obligatorio que sostiene `expected`.

Formato, validado de forma estricta con pydantic (`tomllib` solo parsea):

    id = "cve-2026-7400"
    cve = "CVE-2026-7400"               # opcional: omítelo si el fallo no tiene CVE asignado
    advisory = "https://nvd.nist.gov/vuln/detail/CVE-2026-7400"  # obligatorio, solo https
    class = "path_traversal"            # command_injection | path_traversal | ssrf
    repo = "https://github.com/..."     # solo https
    subdir = "src/fetch"                # opcional, relativo al repo
    requirements = "pyproject.toml"     # relativo a repo/subdir
    entry = "server.py"                 # relativo a repo/subdir, termina en .py
    pythonpath = ["src"]                # opcional, relativo a repo/subdir
    fs_root = "/tmp/lynceus-root"       # opcional, solo path_traversal

    [run]                               # opcional: ver core/run_config.py
    args = ["--token", "DUMMY-token"]   # argv del servidor (valores ficticios)
    [run.env]
    APP_ID = "DUMMY-app-id"             # entorno del servidor
    [[run.fixed]]                       # parámetros que NO se atacan; `tool` obligatorio ("*" = todas)
    tool = "git_diff"
    parameter = "repo_path"
    value = "/tmp/lynceus-fixture/repo"
    [[run.fixtures]]                    # preparación bajo /tmp del sandbox (dir | file | git_repo)
    kind = "git_repo"
    path = "/tmp/lynceus-fixture/repo"
    files = { "README.md" = "fixture" }

    [[versions]]
    label = "vulnerable"
    commit = "<40 hex>"
    resolve_date = "2026-01-15"         # opcional; por defecto, fecha del commit
    # [versions.run] opcional: sustituye al [run] del manifiesto entero para esta versión
    expected = [{ tool = "read_file", parameter = "path" }]
    # Una entrada que el aviso no nombra, o de un prompt/resource, lleva
    # `surface` (prompt | resource, ausente = tool) y `source = "code-review"`,
    # con un comentario que justifique el código y la confirmación:
    #   { tool = "fetch", parameter = "url", surface = "prompt", source = "code-review" }

    [[versions]]
    label = "fixed"
    commit = "<40 hex>"
    expected = []
"""

from __future__ import annotations

import re
import tomllib
from datetime import date
from pathlib import Path
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from lynceus_sec.core.model import Surface, VulnClass
from lynceus_sec.core.run_config import RunConfig

ROOT = Path(__file__).resolve().parents[3]
REAL = ROOT / "benchmark" / "real"

_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
MAX_OUT_OF_SCOPE_REASON = 300


def _as_relative(value: str, field_name: str) -> str:
    """Relativo, sin componentes '..' ni absoluto: mismo criterio que
    `cli._validate_entry`/`_validate_pythonpaths`/`_validate_requirements_path`
    para los campos equivalentes de `scan`/`build`, aplicado aquí al
    manifiesto en vez de a opciones de línea de comandos."""
    path = Path(value)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError(f"{field_name} {value!r} debe ser relativo, sin rutas absolutas ni '..'")
    return value


class ExpectedFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool: str
    parameter: str
    # Ausente = tool; `prompt` o `resource` si el hallazgo esperado es de otra
    # superficie (`tool` es entonces el nombre del prompt o del resource).
    surface: Surface | None = None
    # De dónde sale esta entrada: `advisory` (por defecto, lo que nombra el
    # aviso) o `code-review` (una revisión del código del commit que el aviso
    # no nombra; se explica en un comentario junto a la entrada).
    source: Literal["advisory", "code-review"] | None = None

    # El aviso nombra esta entrada, pero ningún oráculo actual de Lynceus puede
    # confirmarla. El valor es el motivo (obligatorio, una línea): la entrada
    # queda fuera de tp/fn/fp, se muestra en el bench y avisa si se confirma.
    out_of_scope: str | None = None

    @field_validator("out_of_scope")
    @classmethod
    def _validate_out_of_scope(cls, value: str | None) -> str | None:
        if value is None:
            return None
        reason = value.strip()
        if not reason:
            raise ValueError("out_of_scope necesita un motivo: el propio valor es la explicación, no un booleano")
        if len(reason) > MAX_OUT_OF_SCOPE_REASON or any(not ch.isprintable() for ch in reason):
            raise ValueError(
                f"el motivo de out_of_scope debe ser una línea de texto de como mucho {MAX_OUT_OF_SCOPE_REASON} caracteres"
            )
        return reason

    @property
    def key(self) -> tuple[str, ...]:
        """`(tool, parameter)`; con la superficie al final si no es una tool
        (misma clave que `real_bench.finding_key`)."""
        return (self.tool, self.parameter) if self.surface is None else (self.tool, self.parameter, self.surface)


class RealVersion(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: str
    commit: str
    resolve_date: str | None = None
    expected: list[ExpectedFinding] = Field(default_factory=list)
    # Sustituye al `[run]` del manifiesto (no se mezclan) en esta versión.
    run: RunConfig | None = None

    @model_validator(mode="after")
    def _validate_expected_keys(self) -> RealVersion:
        keys = [item.key for item in self.expected]
        if len(keys) != len(set(keys)):
            raise ValueError(f"entradas duplicadas en expected de la versión {self.label!r}: una entrada no puede estar a la vez dentro y fuera de alcance")
        return self

    @field_validator("commit")
    @classmethod
    def _validate_commit(cls, value: str) -> str:
        if not _SHA_RE.fullmatch(value):
            raise ValueError(
                f"commit {value!r} debe ser un SHA completo de 40 caracteres hexadecimales en minúsculas"
            )
        return value

    @field_validator("resolve_date")
    @classmethod
    def _validate_resolve_date(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            date.fromisoformat(value)
        except ValueError as exc:
            raise ValueError(f"resolve_date {value!r} debe tener el formato AAAA-MM-DD") from exc
        return value


class RealManifest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    cve: str | None = None
    advisory: str
    vuln_class: VulnClass = Field(alias="class")
    repo: str
    subdir: str | None = None
    requirements: str
    entry: str
    pythonpath: list[str] = Field(default_factory=list)
    fs_root: str | None = None
    run: RunConfig | None = None
    versions: list[RealVersion]

    def run_config_for(self, version: RealVersion) -> RunConfig | None:
        """`[versions.run]` si la versión lo declara; si no, `[run]`."""
        return version.run if version.run is not None else self.run

    @field_validator("repo")
    @classmethod
    def _validate_repo(cls, value: str) -> str:
        if not value.startswith("https://"):
            raise ValueError(f"repo {value!r} debe ser una URL https")
        return value

    @field_validator("advisory")
    @classmethod
    def _validate_advisory(cls, value: str) -> str:
        if not value.startswith("https://"):
            raise ValueError(f"advisory {value!r} debe ser una URL https")
        return value

    @field_validator("subdir")
    @classmethod
    def _validate_subdir(cls, value: str | None) -> str | None:
        return None if value is None else _as_relative(value, "subdir")

    @field_validator("requirements")
    @classmethod
    def _validate_requirements(cls, value: str) -> str:
        return _as_relative(value, "requirements")

    @field_validator("entry")
    @classmethod
    def _validate_entry(cls, value: str) -> str:
        if not value.endswith(".py"):
            raise ValueError(f"entry {value!r} debe ser un fichero .py")
        return _as_relative(value, "entry")

    @field_validator("pythonpath")
    @classmethod
    def _validate_pythonpath(cls, value: list[str]) -> list[str]:
        return [_as_relative(item, "pythonpath") for item in value]

    @field_validator("fs_root")
    @classmethod
    def _validate_fs_root(cls, value: str | None) -> str | None:
        """Mismo criterio que `cli._validate_fs_root`: absoluto, bajo /tmp,
        sin '..' y distinto de /tmp mismo."""
        if value is None:
            return None
        path = Path(value)
        if not path.is_absolute() or ".." in path.parts:
            raise ValueError(f"fs_root {value!r} debe ser una ruta absoluta, sin componentes '..'")
        try:
            path.relative_to("/tmp")
        except ValueError as exc:
            raise ValueError(f"fs_root {value!r} debe estar bajo /tmp") from exc
        if path == Path("/tmp"):
            raise ValueError("fs_root no puede ser /tmp mismo; usa una subcarpeta")
        return value

    @model_validator(mode="after")
    def _validate_versions(self) -> RealManifest:
        if not self.versions:
            raise ValueError("un manifiesto necesita al menos una versión en 'versions'")
        labels = [v.label for v in self.versions]
        if len(labels) != len(set(labels)):
            raise ValueError(f"etiquetas de versión duplicadas en 'versions': {labels}")
        return self


def load_real_manifest(path: Path) -> RealManifest:
    raw = tomllib.loads(Path(path).read_text())
    try:
        return RealManifest.model_validate(raw)
    except ValidationError as exc:
        raise ValueError(f"Manifiesto inválido en {path}: {exc}") from exc


def load_real_manifests(real_dir: Path | None = None) -> list[RealManifest]:
    """Todos los manifiestos de `real_dir` (por defecto `benchmark/real`),
    en orden alfabético de fichero: determinista, con independencia del
    orden del sistema de ficheros."""
    real_dir = real_dir or REAL
    return [load_real_manifest(p) for p in sorted(real_dir.glob("*.toml"))]
