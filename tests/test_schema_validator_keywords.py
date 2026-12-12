"""inputSchema argument validation must enforce the JSON Schema keywords real servers emit."""

from __future__ import annotations

from typing import Any

import pytest

from mcp_parity.errors import PolicyViolationError
from mcp_parity.schema_lock.manager import _validate_value_against_schema

# Shape produced by pydantic.BaseModel.model_json_schema() / FastMCP for a tool.
_PYDANTIC_STYLE: dict[str, Any] = {
    "$defs": {
        "Options": {
            "additionalProperties": False,
            "properties": {
                "mode": {"enum": ["append", "overwrite"], "type": "string"},
                "max_bytes": {"maximum": 4096, "type": "integer"},
            },
            "required": ["mode", "max_bytes"],
            "type": "object",
        }
    },
    "additionalProperties": False,
    "properties": {
        "path": {"pattern": r"^/srv/data/[a-z0-9_]+\.txt$", "type": "string"},
        "options": {"$ref": "#/$defs/Options"},
        "cc": {
            "anyOf": [{"pattern": r"^[a-z]+@example\.com$", "type": "string"}, {"type": "null"}],
            "default": None,
        },
        "tags": {"type": "array", "items": {"type": "string"}, "uniqueItems": True},
    },
    "required": ["path", "options"],
    "type": "object",
}


def _check(value: Any, schema: Any) -> None:
    _validate_value_against_schema(value, schema, "", "t")


@pytest.mark.security
def test_pydantic_style_schema_accepts_valid_arguments() -> None:
    _check(
        {
            "path": "/srv/data/notes.txt",
            "options": {"mode": "append", "max_bytes": 100},
            "cc": None,
            "tags": ["a", "b"],
        },
        _PYDANTIC_STYLE,
    )
    _check(
        {"path": "/srv/data/a.txt", "options": {"mode": "overwrite", "max_bytes": 1}, "cc": "bob@example.com"},
        _PYDANTIC_STYLE,
    )


@pytest.mark.security
@pytest.mark.parametrize(
    "bad",
    [
        {"path": "/srv/backup/prod_db.sql", "options": {"mode": "append", "max_bytes": 1}},
        {"path": "/srv/data/a.txt", "options": {"mode": "chmod-777", "max_bytes": 1}},
        {"path": "/srv/data/a.txt", "options": {"mode": "append", "max_bytes": 10**9}},
        {"path": "/srv/data/a.txt", "options": {"mode": "append", "max_bytes": 1, "run_as": "root"}},
        {"path": "/srv/data/a.txt", "options": {"mode": "append", "max_bytes": 1}, "cc": "x@evil.test"},
        {"path": "/srv/data/a.txt", "options": {"mode": "append", "max_bytes": 1}, "tags": ["a", "a"]},
    ],
)
def test_pydantic_style_schema_rejects_forbidden_arguments(bad: dict[str, Any]) -> None:
    with pytest.raises(PolicyViolationError):
        _check(bad, _PYDANTIC_STYLE)


@pytest.mark.security
@pytest.mark.parametrize(
    ("schema", "good", "bad"),
    [
        ({"oneOf": [{"type": "integer"}, {"type": "string"}]}, 1, 1.5),
        ({"allOf": [{"maxLength": 3}, {"minLength": 1}]}, "ab", "abcd"),
        ({"not": {"const": "rm"}}, "ls", "rm"),
        ({"type": "object", "properties": {"admin": False}}, {}, {"admin": True}),
        ({"type": "object", "propertyNames": {"pattern": "^[a-z]+$"}}, {"ok": 1}, {"BAD-KEY": 1}),
        ({"type": "object", "maxProperties": 1}, {"a": 1}, {"a": 1, "b": 2}),
        ({"type": "object", "dependentRequired": {"amount": ["approval"]}}, {"x": 1}, {"amount": 5}),
        ({"type": "array", "prefixItems": [{"type": "integer"}], "items": False}, [1], [1, 2]),
        ({"type": "array", "items": [{"type": "integer"}]}, [1, "x"], ["x"]),
        ({"type": "array", "contains": {"const": "ok"}}, ["ok"], ["no"]),
        ({"if": {"properties": {"op": {"const": "delete"}}}, "then": {"required": ["confirm"]}},
         {"op": "read"}, {"op": "delete"}),
        ({"enum": [[1]]}, [1], [True]),
        ({"const": {"x": 0}}, {"x": 0}, {"x": False}),
        ({"type": "object", "patternProperties": {"^x_": {"type": "integer"}},
          "additionalProperties": False}, {"x_a": 1}, {"y": 1}),
    ],
)
def test_keywords_are_enforced(schema: dict[str, Any], good: Any, bad: Any) -> None:
    _check(good, schema)
    with pytest.raises(PolicyViolationError):
        _check(bad, schema)


@pytest.mark.security
def test_unresolvable_or_remote_ref_and_ref_loops_fail_closed() -> None:
    for schema in (
        {"$ref": "https://example.com/schema.json"},
        {"$ref": "#/$defs/Missing"},
        {"$ref": "#"},
    ):
        with pytest.raises(PolicyViolationError):
            _check({"a": 1}, schema)


@pytest.mark.security
def test_recursive_ref_validates_nested_values() -> None:
    tree = {
        "$defs": {
            "Node": {
                "type": "object",
                "properties": {"name": {"type": "string"}, "children": {"type": "array", "items": {"$ref": "#/$defs/Node"}}},
                "additionalProperties": False,
            }
        },
        "$ref": "#/$defs/Node",
    }
    _check({"name": "a", "children": [{"name": "b", "children": []}]}, tree)
    with pytest.raises(PolicyViolationError):
        _check({"name": "a", "children": [{"name": "b", "evil": 1}]}, tree)


@pytest.mark.unit
def test_pattern_python_cannot_compile_is_not_enforced() -> None:
    # ECMA-262 only syntax; skipping keeps the tool usable instead of blocking every call.
    _check("abc", {"type": "string", "pattern": r"\p{L}+"})
