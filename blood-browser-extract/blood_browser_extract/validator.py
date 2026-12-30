"""Lightweight stdlib JSON schema validator for extracted records."""

from __future__ import annotations

from typing import Any

_TYPE_CHECKERS: dict[str, tuple[type, ...]] = {
    "string": (str,),
    "str": (str,),
    "int": (int,),
    "float": (float,),
    "number": (int, float),
    "bool": (bool,),
    "list": (list,),
    "dict": (dict,),
}


def _matches_type(val: Any, type_name: str) -> bool:
    t = type_name.strip().lower()
    if t == "int":
        return isinstance(val, int) and not isinstance(val, bool)
    if t == "number":
        return isinstance(val, (int, float)) and not isinstance(val, bool)
    expected = _TYPE_CHECKERS.get(t)
    if expected is None:
        return True
    return isinstance(val, expected)


def validate_data(data: Any, schema: dict[str, Any] | None) -> dict[str, Any]:
    """Validate extracted data against a schema contract.

    Supported schema keys:
      - required: list[str]
      - types: dict[str, str]  (string|int|float|number|bool|list|dict)
      - min_items: dict[str, int]  (for list or dict fields)
      - non_empty: list[str]  (string fields must be non-empty after strip)
    """
    if not schema:
        return {"valid": True, "errors": []}

    errors: list[dict[str, Any]] = []
    if not isinstance(data, dict):
        return {
            "valid": False,
            "errors": [{"field": "$", "rule": "type", "message": f"Expected dict payload, got {type(data).__name__}."}],
        }

    for key in schema.get("required") or []:
        if key not in data or data[key] is None:
            errors.append({"field": key, "rule": "required", "message": f"Missing required field {key!r}."})

    for key, type_name in (schema.get("types") or {}).items():
        if key in data and data[key] is not None:
            if not _matches_type(data[key], str(type_name)):
                errors.append(
                    {
                        "field": key,
                        "rule": "type",
                        "message": f"Field {key!r} expected type {type_name!r}, got {type(data[key]).__name__}.",
                    }
                )

    for key in schema.get("non_empty") or []:
        val = data.get(key)
        if not isinstance(val, str) or not val.strip():
            errors.append(
                {
                    "field": key,
                    "rule": "non_empty",
                    "message": f"Field {key!r} must be a non-empty string.",
                }
            )

    for key, minimum in (schema.get("min_items") or {}).items():
        val = data.get(key)
        if isinstance(val, (list, dict)):
            if len(val) < int(minimum):
                errors.append(
                    {
                        "field": key,
                        "rule": "min_items",
                        "message": f"Field {key!r} has {len(val)} items; minimum required is {int(minimum)}.",
                    }
                )
        else:
            errors.append(
                {
                    "field": key,
                    "rule": "min_items",
                    "message": f"Field {key!r} must be a list or dict to satisfy min_items={int(minimum)}.",
                }
            )

    return {"valid": len(errors) == 0, "errors": errors}
