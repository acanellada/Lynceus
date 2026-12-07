from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from lynceus_sec.core.model import Label, Surface, VulnClass
from lynceus_sec.core.run_config import RunConfig, RunConfigError, parse_run_config


class _VulnEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    vuln_class: VulnClass = Field(alias="class")
    tool: str
    file: str
    parameter: str
    surface: Surface | None = None


class _LabelsFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case: str
    vulnerabilities: list[_VulnEntry]
    notes: str | None = None
    # Superficies que ejercita el caso, además de (o en vez de) las tools. Solo
    # hace falta declararlas en los casos de prompts/resources: sin este campo
    # el caso es de tools. Los casos corregidos no tienen etiquetas, así que no
    # se pueden deducir de ellas.
    surfaces: list[Surface] | None = None
    # Configuración de ejecución del servidor del caso (`core/run_config.py`):
    # argumentos y entorno ficticios, parámetros fijos y fixtures. Se aplica
    # igual al caso vulnerable y al corregido (cada uno tiene su `labels.yaml`).
    run: dict[str, Any] | None = None


def load_case_surfaces(benchmark_dir: Path) -> dict[str, frozenset[str | None]]:
    """Superficies que necesita cada caso (`None` = tools) para ejecutarse:
    las declaradas en `surfaces`, o solo las tools por defecto. Un caso solo
    se ejecuta si todas están activadas (`--surfaces`)."""
    result: dict[str, frozenset[str | None]] = {}
    for case_dir in sorted(p for p in benchmark_dir.iterdir() if p.is_dir()):
        labels_path = case_dir / "labels.yaml"
        if not labels_path.is_file():
            continue
        parsed = _LabelsFile.model_validate(yaml.safe_load(labels_path.read_text()))
        result[case_dir.name] = frozenset(parsed.surfaces) if parsed.surfaces else frozenset({None})
    return result


def load_case_run_configs(benchmark_dir: Path) -> dict[str, RunConfig]:
    """Configuración de ejecución de los casos que declaran `run:` (los demás no
    aparecen: se ejecutan como siempre)."""
    result: dict[str, RunConfig] = {}
    for case_dir in sorted(p for p in benchmark_dir.iterdir() if p.is_dir()):
        labels_path = case_dir / "labels.yaml"
        if not labels_path.is_file():
            continue
        parsed = _LabelsFile.model_validate(yaml.safe_load(labels_path.read_text()))
        if parsed.run is None:
            continue
        try:
            result[case_dir.name] = parse_run_config(parsed.run, where=f"run de {labels_path}")
        except RunConfigError as exc:
            raise ValueError(str(exc)) from exc
    return result


def load_labels(benchmark_dir: Path) -> dict[str, list[Label]]:
    """Carga labels.yaml de cada subcarpeta de benchmark_dir, indexados por id de caso."""
    labels_by_case: dict[str, list[Label]] = {}

    for case_dir in sorted(p for p in benchmark_dir.iterdir() if p.is_dir()):
        labels_path = case_dir / "labels.yaml"
        if not labels_path.is_file():
            continue

        case_id = case_dir.name
        raw = yaml.safe_load(labels_path.read_text())
        try:
            parsed = _LabelsFile.model_validate(raw)
        except ValidationError as exc:
            raise ValueError(f"labels.yaml inválido en {labels_path}: {exc}") from exc

        if parsed.case != case_id:
            raise ValueError(
                f"El campo 'case' ({parsed.case!r}) de {labels_path} no coincide "
                f"con el nombre de la carpeta ({case_id!r})"
            )

        seen_keys: set[tuple[VulnClass, str | None, str]] = set()
        labels: list[Label] = []
        for entry in parsed.vulnerabilities:
            key = (entry.vuln_class, entry.surface, entry.tool)
            if key in seen_keys:
                raise ValueError(
                    f"Etiqueta duplicada en {labels_path}: class={entry.vuln_class.value}, "
                    f"tool={entry.tool!r}" + (f", surface={entry.surface}" if entry.surface else "")
                )
            seen_keys.add(key)
            labels.append(
                Label(
                    case=case_id,
                    vuln_class=entry.vuln_class,
                    tool=entry.tool,
                    file=entry.file,
                    parameter=entry.parameter,
                    surface=entry.surface,
                )
            )

        labels_by_case[case_id] = labels

    return labels_by_case
