"""Strict JSON object parsing and byte-preserving edits of object member paths."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from copy import deepcopy
from dataclasses import dataclass
from math import isfinite

from sheba.types import ConflictOrDeniedError

type _Span = tuple[int, int]
type _Edit = tuple[int, int, str]

_WHITESPACE = re.compile(r"[ \t\r\n]*")
_INDENT = re.compile(r"[ \t]*")
_LINE_BREAK = re.compile(r"\r\n|[\r\n]")
_SURROGATE = re.compile(r"[\ud800-\udfff]")
_INVALID_ESCAPE = re.compile(r"~(?![01])")
_ARRAY_INDEX = re.compile(r"0|[1-9][0-9]*")
_SCALAR_DECODER = json.JSONDecoder()


@dataclass(frozen=True, slots=True, repr=False)
class JsonNode:
    """A parsed value with half-open character offsets into the document text."""

    span: _Span
    value: object


@dataclass(frozen=True, slots=True, repr=False)
class JsonMember:
    key_span: _Span
    colon_pos: int
    value: JsonNode

    @property
    def value_span(self) -> _Span:
        return self.value.span

    @property
    def member_span(self) -> _Span:
        return self.key_span[0], self.value_span[1]


@dataclass(frozen=True, slots=True, repr=False)
class JsonObject(JsonNode):
    value: dict[str, object]
    members: dict[str, JsonMember]


@dataclass(frozen=True, slots=True, repr=False)
class JsonArray(JsonNode):
    value: list[object]
    items: tuple[JsonNode, ...]


@dataclass(frozen=True, slots=True, repr=False)
class JsonDocument:
    text: str
    root: JsonObject

    @property
    def value(self) -> dict[str, object]:
        return self.root.value

    def get_pointer(self, pointer: str) -> tuple[bool, object]:
        return json_pointer_get(self.value, pointer)


def _invalid_target() -> ConflictOrDeniedError:
    return ConflictOrDeniedError("invalid JSON object target", code="invalid_json_target")


def _invalid_update() -> ConflictOrDeniedError:
    return ConflictOrDeniedError("invalid JSON pointer update", code="invalid_json_update")


def parse_json_pointer(pointer: str) -> tuple[str, ...]:
    """Decode a non-root RFC 6901 pointer into reference tokens."""
    if (
        not isinstance(pointer, str)
        or not pointer.startswith("/")
        or _INVALID_ESCAPE.search(pointer)
        or _SURROGATE.search(pointer)
    ):
        raise ConflictOrDeniedError("invalid RFC 6901 JSON pointer", code="invalid_json_pointer")
    return tuple(token.replace("~1", "/").replace("~0", "~") for token in pointer[1:].split("/"))


def _get_path(
    value: object, path: tuple[str, ...], *, allow_arrays: bool = False
) -> tuple[bool, object]:
    for key in path:
        if isinstance(value, dict) and key in value:
            value = value[key]
        elif allow_arrays and isinstance(value, list):
            # Bound the conversion before calling int on an untrusted token.
            if len(key) > len(str(len(value))) or _ARRAY_INDEX.fullmatch(key) is None:
                return False, None
            index = int(key)
            if index >= len(value):
                return False, None
            value = value[index]
        else:
            return False, None
    return True, value


def json_pointer_get(value: object, pointer: str) -> tuple[bool, object]:
    """Look up a pointer through JSON objects and arrays, distinguishing null from absence."""
    return _get_path(value, parse_json_pointer(pointer), allow_arrays=True)


class _Parser:
    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0

    def parse(self) -> JsonNode:
        root = self._value()
        self._skip_whitespace()
        if self.pos != len(self.text):
            raise _invalid_target()
        return root

    def _skip_whitespace(self) -> None:
        self.pos = _WHITESPACE.match(self.text, self.pos).end()

    def _take(self, token: str) -> bool:
        if self.text.startswith(token, self.pos):
            self.pos += len(token)
            return True
        return False

    def _expect(self, token: str) -> None:
        if not self._take(token):
            raise _invalid_target()

    def _last_item(self, close: str) -> bool:
        self._skip_whitespace()
        if self._take(close):
            return True
        self._expect(",")
        self._skip_whitespace()
        return False

    def _string(self) -> str:
        if not self.text.startswith('"', self.pos):
            raise _invalid_target()
        value, self.pos = _SCALAR_DECODER.raw_decode(self.text, self.pos)
        if _SURROGATE.search(value):
            raise _invalid_target()
        return value

    def _value(self) -> JsonNode:
        self._skip_whitespace()
        start = self.pos
        if self._take("{"):
            return self._object(start)
        if self._take("["):
            return self._array(start)
        if self.text.startswith('"', start):
            value = self._string()
        else:
            value, self.pos = _SCALAR_DECODER.raw_decode(self.text, start)
            if isinstance(value, float) and not isfinite(value):
                raise _invalid_target()
        return JsonNode((start, self.pos), value)

    def _object(self, start: int) -> JsonObject:
        self._skip_whitespace()
        members: dict[str, JsonMember] = {}
        values: dict[str, object] = {}
        if not self._take("}"):
            while True:
                key_start = self.pos
                name = self._string()
                key_span = (key_start, self.pos)
                if name in members:
                    raise _invalid_target()
                self._skip_whitespace()
                colon_pos = self.pos
                self._expect(":")
                node = self._value()
                members[name] = JsonMember(key_span, colon_pos, node)
                values[name] = node.value
                if self._last_item("}"):
                    break
        return JsonObject((start, self.pos), values, members)

    def _array(self, start: int) -> JsonArray:
        self._skip_whitespace()
        items: list[JsonNode] = []
        if not self._take("]"):
            while True:
                items.append(self._value())
                if self._last_item("]"):
                    break
        return JsonArray((start, self.pos), [item.value for item in items], tuple(items))


def parse_json_object(raw_bytes: bytes) -> JsonDocument:
    """Parse a UTF-8 object and keep every token's location for editing."""
    try:
        text = raw_bytes.decode("utf-8")
        root = _Parser(text).parse()
    except (ValueError, RecursionError):
        raise _invalid_target() from None
    if not isinstance(root, JsonObject):
        raise _invalid_target()
    return JsonDocument(text, root)


def _dump(value: object, *, indent: int | None = None) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, indent=indent)


def _normalize_update(value: object) -> object:
    try:
        return _Parser(_dump(value)).parse().value
    except ConflictOrDeniedError:
        raise _invalid_update() from None


def _same_json_value(left: object, right: object) -> bool:
    if type(left) is not type(right):
        # Both int and float represent JSON numbers. Booleans have their own type.
        return type(left) in (int, float) and type(right) in (int, float) and left == right
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            _same_json_value(value, right[key]) for key, value in left.items()
        )
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _same_json_value(a, b) for a, b in zip(left, right, strict=True)
        )
    return left == right


def _expected_object(
    current: dict[str, object], updates: dict[tuple[str, ...], object]
) -> dict[str, object]:
    expected = deepcopy(current)
    for path, value in updates.items():
        original: object = current
        parent = expected
        for key in path[:-1]:
            if isinstance(original, dict) and key in original:
                original = original[key]
                if not isinstance(original, dict):
                    raise ConflictOrDeniedError(
                        "JSON pointer traverses a non-object target", code="invalid_json_target"
                    )
            else:
                original = None
            child = parent.setdefault(key, {})
            if not isinstance(child, dict):
                raise _invalid_update()
            parent = child
        parent[path[-1]] = deepcopy(value)

    # An ancestor update and a descendant update must agree on the resulting object.
    for path, value in updates.items():
        exists, actual = _get_path(expected, path)
        if not exists or not _same_json_value(actual, value):
            raise _invalid_update()
    return expected


def _line_indent(text: str, offset: int) -> tuple[str, bool]:
    line_start = text.rfind("\n", 0, offset) + 1
    line_start = max(line_start, text.rfind("\r", line_start, offset) + 1)
    indent = _INDENT.match(text, line_start)
    return indent[0], indent.end() == offset


def _member_indent(text: str, obj: JsonObject) -> str:
    for member in reversed(obj.members.values()):
        indent, on_own_line = _line_indent(text, member.key_span[0])
        if on_own_line:
            return indent
    indent, on_own_line = _line_indent(text, obj.span[1] - 1)
    if not on_own_line:
        indent, _ = _line_indent(text, obj.span[0])
    return indent + "  "


def _insert_members(text: str, obj: JsonObject, additions: dict[str, object]) -> _Edit:
    opening, end = obj.span
    members = reversed(obj.members.values())
    last = next(members, None)
    offset = last.value_span[1] if last else opening + 1
    colon = text[last.key_span[1] : last.value_span[0]] if last else ": "
    if _LINE_BREAK.search(colon):
        colon = ": "
    rendered = [f"{_dump(key)}{colon}{_dump(value)}" for key, value in additions.items()]

    # Insert before the existing closing whitespace so it remains in place at the end.
    newline = _LINE_BREAK.search(text, offset, end - 1) or _LINE_BREAK.search(
        text, opening + 1, offset
    )
    if newline:
        prefix = newline[0] + _member_indent(text, obj)
        separator = "," + prefix
        if last:
            prefix = separator
    elif last:
        previous = next(members, None)
        if previous:
            separator = text[previous.value_span[1] : last.key_span[0]]
        else:
            separator = ", " if colon != ":" or last.key_span[0] > opening + 1 else ","
        prefix = separator
    else:
        prefix = text[opening + 1 : end - 1]
        separator = ", "
    return offset, offset, prefix + separator.join(rendered)


def _object_edits(
    text: str,
    obj: JsonObject,
    expected: dict[str, object],
    updates: dict[tuple[str, ...], object],
    path: tuple[str, ...] = (),
) -> Iterator[_Edit]:
    additions: dict[str, object] = {}
    for key, value in expected.items():
        member = obj.members.get(key)
        member_path = (*path, key)
        if member is None:
            additions[key] = value
        elif member_path in updates:
            if not _same_json_value(member.value.value, value):
                yield (*member.value_span, _dump(value))
        elif isinstance(member.value, JsonObject) and isinstance(value, dict):
            yield from _object_edits(text, member.value, value, updates, member_path)
    if additions:
        yield _insert_members(text, obj, additions)


def _edit_text(
    doc: JsonDocument, expected: dict[str, object], updates: dict[tuple[str, ...], object]
) -> str:
    fragments = []
    offset = 0
    for start, end, replacement in sorted(_object_edits(doc.text, doc.root, expected, updates)):
        fragments.extend((doc.text[offset:start], replacement))
        offset = end
    fragments.append(doc.text[offset:])
    return "".join(fragments)


def apply_pointer_updates(raw_bytes: bytes | None, updates: dict[str, object]) -> bytes:
    """Apply object-member updates and verify the result before returning bytes."""
    doc = parse_json_object(raw_bytes) if raw_bytes is not None else None
    try:
        desired = {
            parse_json_pointer(pointer): _normalize_update(value)
            for pointer, value in updates.items()
        }
        expected = _expected_object(doc.value if doc is not None else {}, desired)
        text = (
            _edit_text(doc, expected, desired)
            if doc is not None
            else _dump(expected, indent=2) + "\n"
        )
        edited = text.encode("utf-8")
        if not _same_json_value(parse_json_object(edited).value, expected):
            raise ConflictOrDeniedError("JSON edit verification failed", code="json_edit_mismatch")
    except (TypeError, ValueError, RecursionError):
        raise _invalid_update() from None
    return edited
