from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    model_serializer,
)


class VulnClass(str, Enum):
    COMMAND_INJECTION = "command_injection"
    PATH_TRAVERSAL = "path_traversal"
    SSRF = "ssrf"


# Superficie MCP donde se confirma un hallazgo. `None` = tool (el caso de
# siempre): por compatibilidad, un hallazgo de tool no lleva el campo en
# ninguna salida; solo los de `prompt` o `resource` lo declaran.
Surface = Literal["prompt", "resource"]


class Label(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    case: str
    vuln_class: VulnClass = Field(alias="class")
    tool: str
    file: str
    parameter: str
    surface: Surface | None = None


class ReproductionCall(BaseModel):
    """Una llamada tal cual se ejecutó durante la validación: nombre de tool
    y argumentos exactos, sin reconstruirla a partir de texto."""

    model_config = ConfigDict(extra="forbid")

    tool: str
    arguments: dict[str, Any]
    surface: Surface | None = None

    @model_serializer(mode="wrap")
    def _omit_surface_for_tools(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        data = handler(self)
        if data.get("surface") is None:
            data.pop("surface", None)
        return data


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case: str
    rule_id: str
    vuln_class: VulnClass
    tool: str
    severity: str
    message: str
    evidence: str | None = None
    validated: bool = False
    parameter: str | None = None
    technique: str | None = None
    payload: str | None = None
    reproduction: list[ReproductionCall] | None = None
    surface: Surface | None = None
