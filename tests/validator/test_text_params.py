"""Qué parámetros de una tool se consideran de texto (y por tanto se atacan):
con esquemas reales generados por FastMCP, incluidos los opcionales."""

import asyncio
import json
from enum import Enum
from typing import Annotated, Literal, Optional, Union

import pytest
from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel, Field

from lynceus_sec.validator import cmdi, ptrav, ssrf
from lynceus_sec.validator.common import (
    base_arguments,
    is_text_schema,
    neutral_value,
    string_params,
)


class Color(Enum):
    RED = "red"
    BLUE = "blue"


class Options(BaseModel):
    depth: int = 1


def tool_function(
    required_text: str,
    optional_text: Optional[str] = None,  # noqa: UP045 - la forma antigua también genera anyOf
    pipe_text: str | None = None,
    union_text: Union[str, int] = "a",  # noqa: UP007
    annotated_text: Annotated[str, Field(min_length=1)] = "z",
    literal_text: Literal["x", "y"] = "x",
    enum_text: Color = Color.RED,
    optional_enum: Color | None = None,
    list_of_text: list[str] | None = None,
    optional_number: int | None = None,
    number: int = 3,
    flag: bool = False,
    options: Options | None = None,
) -> str:
    """Una tool con todas las formas habituales de parámetro."""
    return ""


@pytest.fixture(scope="module")
def tool():
    async def build():
        server = FastMCP("schemas")
        server.add_tool(tool_function, name="probe")
        [listed] = await server.list_tools()
        return {"name": listed.name, "input_schema": listed.inputSchema}

    return asyncio.run(build())


def test_fastmcp_really_publishes_the_optional_forms_this_is_about(tool):
    properties = tool["input_schema"]["properties"]
    assert "type" not in properties["optional_text"] and "anyOf" in properties["optional_text"]
    assert properties["required_text"]["type"] == "string"


def test_optional_and_equivalent_text_parameters_are_attacked(tool):
    attacked = string_params(tool)
    for name in ("required_text", "optional_text", "pipe_text", "union_text", "annotated_text"):
        assert name in attacked, name


def test_enums_arrays_numbers_and_objects_are_not_new_targets(tool):
    attacked = string_params(tool)
    for name in ("enum_text", "optional_enum", "list_of_text", "optional_number", "number", "flag", "options"):
        assert name not in attacked, name


def test_an_inline_string_enum_keeps_being_attacked_as_before(tool):
    # `Literal["x", "y"]` se publica como {"enum": [...], "type": "string"}: así se ha atacado siempre.
    assert tool["input_schema"]["properties"]["literal_text"].get("type") == "string"
    assert "literal_text" in string_params(tool)


# -- formas escritas a mano -----------------------------------------------------------------

@pytest.mark.parametrize(
    "schema, expected",
    [
        ({"type": "string"}, True),
        ({"type": ["string", "null"]}, True),
        ({"type": ["null", "string"]}, True),
        ({"type": ["integer", "null"]}, False),
        ({"anyOf": [{"type": "string"}, {"type": "null"}]}, True),
        ({"oneOf": [{"type": "integer"}, {"type": "string"}]}, True),
        ({"anyOf": [{"type": "integer"}, {"type": "null"}]}, False),
        ({"anyOf": [{"type": "string", "enum": ["a"]}, {"type": "null"}]}, False),
        ({"anyOf": [{"const": "a"}, {"type": "null"}]}, False),
        ({"type": ["string", "null"], "enum": ["a", None]}, False),
        ({"type": "array", "items": {"type": "string"}}, False),
        ({"anyOf": [{"type": "array", "items": {"type": "string"}}, {"type": "null"}]}, False),
        ({"allOf": [{"type": "string"}], "default": "x"}, True),
        ({"allOf": [{"type": "string"}, {"minLength": 2}]}, False),
        ({"type": "integer"}, False),
        ({}, False),
        ("no es un esquema", False),
    ],
)
def test_text_schema_forms(schema, expected):
    assert is_text_schema(schema, {}) is expected


def test_refs_to_text_are_followed_but_refs_to_enums_and_objects_are_not():
    root = {
        "$defs": {
            "Name": {"type": "string", "title": "Name"},
            "Mode": {"type": "string", "enum": ["a", "b"]},
            "Box": {"type": "object"},
            "Loop": {"$ref": "#/$defs/Loop"},
            "Deep": {"anyOf": [{"$ref": "#/$defs/Name"}, {"type": "null"}]},
        },
        "definitions": {"Legacy": {"type": "string"}},
    }
    assert is_text_schema({"$ref": "#/$defs/Name"}, root)
    assert is_text_schema({"$ref": "#/$defs/Deep"}, root)
    assert is_text_schema({"anyOf": [{"$ref": "#/$defs/Name"}, {"type": "null"}]}, root)
    assert is_text_schema({"$ref": "#/definitions/Legacy"}, root)
    assert not is_text_schema({"$ref": "#/$defs/Mode"}, root)
    assert not is_text_schema({"$ref": "#/$defs/Box"}, root)
    assert not is_text_schema({"$ref": "#/$defs/Loop"}, root)  # ciclo: termina y no lo da por texto
    assert not is_text_schema({"$ref": "#/$defs/Missing"}, root)
    assert not is_text_schema({"$ref": "https://example.com/schema.json"}, root)  # nunca se sigue una URL
    assert not is_text_schema({"$ref": "#/$defs/Name"}, {})  # sin raíz no se puede resolver


def test_a_ref_parameter_through_string_params():
    tool = {
        "name": "t",
        "input_schema": {
            "type": "object",
            "properties": {"who": {"$ref": "#/$defs/Name"}, "mode": {"$ref": "#/$defs/Mode"}},
            "required": ["who", "mode"],
            "$defs": {"Name": {"type": "string"}, "Mode": {"type": "string", "enum": ["a"]}},
        },
    }
    assert string_params(tool) == ["who"]


# -- el valor neutro sigue siendo válido ----------------------------------------------------

def test_neutral_values_validate_against_the_real_schema(tool):
    """Con un parámetro de texto cualquiera como objetivo, el resto de la llamada
    (valores neutros, también los de los textos opcionales) valida contra el
    esquema. Se excluye `literal_text`, un `enum` en línea: su neutro `"lynceus"` no
    es un miembro del enum, como ya ocurría antes (no es una forma nueva)."""
    jsonschema = pytest.importorskip("jsonschema")
    schema = tool["input_schema"]
    new_forms = ["required_text", "optional_text", "pipe_text", "union_text", "annotated_text"]
    for skip in new_forms:
        arguments = base_arguments(tool, skip=skip)
        for name in new_forms:
            if name != skip:
                arguments[name] = neutral_value(schema["properties"][name], schema)
        arguments[skip] = "lynceus"
        jsonschema.validate(arguments, schema)


@pytest.mark.parametrize(
    "schema",
    [
        {"anyOf": [{"type": "string"}, {"type": "null"}]},
        {"type": ["string", "null"]},
        {"oneOf": [{"type": "integer"}, {"type": "string"}]},
    ],
)
def test_neutral_value_of_required_text_forms_is_a_string_valid_for_the_schema(schema):
    jsonschema = pytest.importorskip("jsonschema")
    value = neutral_value(schema, {})
    assert value == "lynceus"
    jsonschema.validate(value, schema)


def test_neutral_value_of_a_non_text_type_list_does_not_crash_and_is_valid():
    jsonschema = pytest.importorskip("jsonschema")
    schema = {"type": ["integer", "null"]}
    value = neutral_value(schema, {})  # antes: TypeError (lista no hashable)
    assert value == 0
    jsonschema.validate(value, schema)


def test_required_optional_text_gets_a_text_neutral_in_base_arguments():
    tool = {"name": "t", "input_schema": {"type": "object", "properties": {
        "a": {"anyOf": [{"type": "string"}, {"type": "null"}]}, "b": {"type": "string"}}, "required": ["a", "b"]}}
    assert base_arguments(tool, skip="b") == {"a": "lynceus"}


# -- los intentos de cada clase usan los parámetros nuevos ---------------------------------

def test_every_class_builds_attempts_for_the_optional_text_parameters(tool):
    tools = [tool]
    expected = {"required_text", "optional_text", "pipe_text", "union_text", "annotated_text", "literal_text"}
    for attempts in (cmdi.build_attempts(tools), ptrav.build_attempts(tools), ssrf.build_attempts(tools, "r", "10.0.0.2")):
        assert {attempt["parameter"] for attempt in attempts} == expected
    writers = {a["parameter"] for a in ptrav.build_write_attempts(tools)}
    assert {"optional_text", "pipe_text"} <= writers


def test_ptrav_write_arguments_give_other_optional_text_parameters_the_neutral_text(tool):
    attempt = next(
        a for a in ptrav.build_write_attempts([tool])
        if a["parameter"] == "required_text" and a["content_parameter"] == "optional_text"
    )
    arguments = attempt["arguments"]
    assert arguments["optional_text"] == attempt["write_token"]
    assert arguments["pipe_text"] == ptrav._NEUTRAL_WRITE_TEXT_DEFAULT  # texto neutro, nunca el token
    assert "enum_text" not in arguments or arguments["enum_text"] != attempt["write_token"]


def test_all_attempt_arguments_stay_json_serializable_and_text_params_get_text(tool):
    for attempt in cmdi.build_attempts([tool]):
        json.dumps(attempt["arguments"])
        assert isinstance(attempt["arguments"][attempt["parameter"]], str)
