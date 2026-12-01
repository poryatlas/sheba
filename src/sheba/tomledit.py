"""Edit the grant and clone identity tables in a private host.toml."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import NamedTuple

from sheba.safeio import atomic_write_bytes, ensure_private_dir, safe_read_bytes
from sheba.types import HEX32_RE, InvalidInputError

_SECTIONS = {"grants", "clone_identities"}
_COORDINATES = re.compile(r"line ([0-9]+), column ([0-9]+)\)?\Z")
_HSPACE = re.compile(r"[ \t]*")
_BARE_KEY = re.compile(r"[A-Za-z0-9_-]+")
_STATEMENT_TOKEN = re.compile(r"[\"'#=\[\]{}]|\r?\n")
_STRING_TOKEN = {'"': re.compile(r'\\[\s\S]|"+'), "'": re.compile(r"'+")}
_BLANK_TAIL = re.compile(r"(?:\A|\n)[ \t]*\r?\n\Z")
_SURROGATE = re.compile(r"[\ud800-\udfff]")
_INVALID_LITERAL = re.compile(r"['\x00-\x08\x0a-\x1f\x7f]")
_LITERAL_ARRAY = re.compile(r"\[(?:[ \t\r\n]|#[^\n]*\n)*'")
_BASIC_ESCAPES = str.maketrans(
    {
        **{chr(code): f"\\u{code:04x}" for code in (*range(32), 127)},
        "\b": "\\b",
        "\t": "\\t",
        "\n": "\\n",
        "\f": "\\f",
        "\r": "\\r",
        '"': '\\"',
        "\\": "\\\\",
    }
)


def _toml_parse_error(line: int | str = 1, column: int | str = 1) -> InvalidInputError:
    return InvalidInputError(f"local.line.{line}.column.{column}", code="toml_parse_error")


def decode_host_toml_bytes(raw_bytes: bytes) -> str:
    """Decode host.toml as UTF-8 with a redacted error for invalid bytes."""
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise _toml_parse_error() from None


def parse_toml_redacted(text: str, *, redact_coords_only: bool = True) -> dict[str, object]:
    """Parse TOML with coordinate-only syntax errors for either value of the keyword."""
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        line = getattr(exc, "lineno", None)
        column = getattr(exc, "colno", None)
        if line is None or column is None:
            match = _COORDINATES.search(str(exc))
            if match:
                line, column = match.groups()
            else:
                # Older tomllib versions omit coordinates at the end of the document.
                line = text.count("\n") + 1
                column = len(text) - text.rfind("\n")
        raise _toml_parse_error(line, column) from None
    except (ValueError, RecursionError):
        raise _toml_parse_error() from None


class _Statement(NamedTuple):
    start: int
    code_start: int
    equals: int | None
    code_end: int
    end: int
    inner_trivia: list[str]


def _unsupported_layout() -> InvalidInputError:
    return InvalidInputError(
        "unsupported host.toml table layout", code="tomledit_unsupported_layout"
    )


def _line_end(text: str, start: int) -> int:
    newline = text.find("\n", start)
    return len(text) if newline == -1 else newline + 1


def _standalone_comment(text: str, start: int, end: int) -> str:
    line_start = text.rfind("\n", 0, start) + 1
    indent_end = _HSPACE.match(text, line_start).end()
    return text[line_start:indent_end] + text[start:end]


def _string_end(text: str, start: int) -> int:
    quote = text[start]
    width = 3 if text.startswith(quote * 3, start) else 1
    for token in _STRING_TOKEN[quote].finditer(text, start + width):
        if token[0][0] == quote and len(token[0]) >= width:
            return token.end()
    raise _unsupported_layout()


def _scan_statement(text: str, start: int, code_start: int) -> _Statement:
    # tomllib has already validated the syntax. Track only the tokens that affect spans.
    depth = 0
    equals = None
    inner_trivia = []
    cursor = code_start
    code_end = len(text)
    while match := _STATEMENT_TOKEN.search(text, cursor):
        token = match[0]
        cursor = match.end()
        if token in ('"', "'"):
            cursor = _string_end(text, match.start())
        elif token in "[{":
            depth += 1
        elif token in "]}":
            depth -= 1
        elif token == "=":
            if depth == 0 and equals is None:
                equals = match.start()
        elif depth == 0:
            code_end = match.start()
            break
        elif token == "#":
            cursor = _line_end(text, match.start())
            inner_trivia.append(_standalone_comment(text, match.start(), cursor))
        else:
            line_start = text.rfind("\n", 0, match.start()) + 1
            if not text[line_start : match.start()].strip(" \t"):
                inner_trivia.append(text[line_start:cursor])

    while code_end > code_start and text[code_end - 1] in " \t":
        code_end -= 1
    return _Statement(start, code_start, equals, code_end, _line_end(text, code_end), inner_trivia)


def _table_spans(text: str, paths: set[tuple[str, ...]]) -> dict[tuple[str, ...], list[_Statement]]:
    tables = {}
    active = None
    start = 0
    while start < len(text):
        code_start = _HSPACE.match(text, start).end()
        if code_start == len(text) or text[code_start] in "#\r\n":
            start = _line_end(text, code_start)
            continue
        stmt = _scan_statement(text, start, code_start)
        start = stmt.end
        if stmt.equals is not None:
            if active is not None:
                active.append(stmt)
            continue

        active = None
        if text.startswith("[[", stmt.code_start):
            continue
        # An isolated ordinary header parses to a chain of single-key dictionaries.
        node: object = parse_toml_redacted(text[stmt.code_start : stmt.code_end])
        names = []
        while isinstance(node, dict) and node:
            name, node = next(iter(node.items()))
            names.append(name)
        path = tuple(names)
        if path in paths:
            active = [stmt]
            tables[path] = active
    return tables


def _field_name(text: str, stmt: _Statement) -> str:
    assert stmt.equals is not None
    name, value = next(
        iter(parse_toml_redacted(text[stmt.code_start : stmt.equals + 1] + "0").items())
    )
    if isinstance(value, dict):
        raise _unsupported_layout()
    return name


def _format_toml_value(value: object, *, prefer_literal: bool = False) -> str:
    if type(value) is str and not _SURROGATE.search(value):
        if prefer_literal and not _INVALID_LITERAL.search(value):
            return f"'{value}'"
        return '"' + value.translate(_BASIC_ESCAPES) + '"'
    if type(value) is bool:
        return "true" if value else "false"
    if type(value) is int:
        try:
            return str(value)
        except ValueError:
            raise InvalidInputError(
                "TOML integer exceeds encoder limits", code="tomledit_invalid_value"
            ) from None
    if type(value) is list and all(type(item) is str for item in value):
        items = (_format_toml_value(item, prefer_literal=prefer_literal) for item in value)
        return "[" + ", ".join(items) + "]"
    raise InvalidInputError("unsupported TOML field value", code="tomledit_invalid_value")


def _format_field(name: str, value: object) -> str:
    key = name if _BARE_KEY.fullmatch(name) else _format_toml_value(name)
    return f"{key} = {_format_toml_value(value)}"


def _same_value(actual: object, expected: object) -> bool:
    # A dotted path can be deeper than Python's recursion limit.
    pending = [(actual, expected)]
    while pending:
        actual, expected = pending.pop()
        if type(actual) is not type(expected):
            return False
        if isinstance(actual, dict):
            if actual.keys() != expected.keys():
                return False
            pending.extend((value, expected[key]) for key, value in actual.items())
        elif isinstance(actual, list):
            if len(actual) != len(expected):
                return False
            pending.extend(zip(actual, expected, strict=True))
        elif isinstance(actual, float):
            if actual.hex() != expected.hex():
                return False
        elif actual != expected:
            return False
    return True


def _keep_comments(text: str, stmt: _Statement) -> str:
    trivia = "".join(stmt.inner_trivia)
    comment_start = _HSPACE.match(text, stmt.code_end).end()
    if text.startswith("#", comment_start):
        trivia += _standalone_comment(text, comment_start, stmt.end)
    return trivia


def _replace_value(text: str, stmt: _Statement, value: object) -> str:
    assert stmt.equals is not None
    start = _HSPACE.match(text, stmt.equals + 1).end()
    prefer_literal = text.startswith("'", start) or _LITERAL_ARRAY.match(text, start) is not None
    encoded = _format_toml_value(value, prefer_literal=prefer_literal)
    return (
        "".join(stmt.inner_trivia)
        + text[stmt.start : start]
        + encoded
        + text[stmt.code_end : stmt.end]
    )


def _rewrite_table(
    text: str,
    table: list[_Statement],
    old_fields: dict[str, object],
    fields: dict[str, object] | None,
    newline: str,
) -> str:
    header, *assignments = table
    statements = {_field_name(text, stmt): stmt for stmt in assignments}
    if statements.keys() != old_fields.keys():
        # A nested table can contribute values outside this header's body.
        raise _unsupported_layout()

    pieces = [
        text[header.start : header.end] if fields is not None else _keep_comments(text, header)
    ]
    cursor = header.end
    for name, stmt in statements.items():
        pieces.append(text[cursor : stmt.start])
        if fields is None or name not in fields:
            pieces.append(_keep_comments(text, stmt))
        elif _same_value(old_fields[name], fields[name]):
            pieces.append(text[stmt.start : stmt.end])
        else:
            pieces.append(_replace_value(text, stmt, fields[name]))
        cursor = stmt.end

    updated = "".join(pieces)
    if fields is not None:
        missing = [
            _format_field(name, value) for name, value in fields.items() if name not in statements
        ]
        if missing:
            if not updated.endswith("\n"):
                updated += newline
            updated += newline.join(missing)
            if text[cursor - 1] == "\n":
                updated += newline
    return updated


def _apply_edits(
    text: str,
    changes: dict[tuple[str, str], dict[str, object] | None],
    *,
    keep_empty_parent: bool = False,
) -> str:
    before = parse_toml_redacted(text) if text else {}
    if not changes:
        return text

    # Copy only the parent dictionaries we mutate. Untouched subtrees are read-only.
    parents: dict[str, dict[str, object]] = {}
    for section, key in changes:
        if section not in _SECTIONS or not isinstance(key, str) or not HEX32_RE.fullmatch(key):
            raise InvalidInputError(
                "invalid host.toml table target", code="tomledit_invalid_target"
            )
        if section not in parents:
            current = before.get(section, {})
            if not isinstance(current, dict):
                raise _unsupported_layout()
            parents[section] = current.copy()

    paths: set[tuple[str, ...]] = set(changes)
    paths.update((section,) for section in parents)
    tables = _table_spans(text, paths)
    newline = "\r\n" if "\r\n" in text else "\n"
    patches: list[tuple[int, int, str]] = []
    appended: list[str] = []
    for (section, key), fields in sorted(changes.items()):
        parent = parents[section]
        if key in parent:
            table = tables.get((section, key))
            old_fields = parent[key]
            if table is None or not isinstance(old_fields, dict):
                raise _unsupported_layout()
            replacement = _rewrite_table(text, table, old_fields, fields, newline)
            patches.append((table[0].start, table[-1].end, replacement))
        elif fields is not None:
            lines = [f'[{section}."{key}"]']
            lines.extend(_format_field(name, value) for name, value in fields.items())
            appended.append(newline.join(lines))

        if fields is None:
            parent.pop(key, None)
        else:
            parent[key] = fields.copy()

    expected = before.copy()
    for section, parent in parents.items():
        parent_table = tables.get((section,))
        if not parent and before.get(section) and not (keep_empty_parent and parent_table):
            del expected[section]
            if parent_table:
                header = parent_table[0]
                patches.append((header.start, header.end, _keep_comments(text, header)))
        elif parent or section in before:
            expected[section] = parent

    cursor = 0
    pieces = []
    for start, end, replacement in sorted(patches):
        pieces.extend((text[cursor:start], replacement))
        cursor = end
    pieces.append(text[cursor:])
    new_text = "".join(pieces)
    if appended:
        if new_text and not new_text.endswith("\n"):
            new_text += newline
        if new_text and not _BLANK_TAIL.search(new_text):
            new_text += newline
        new_text += (newline * 2).join(appended)
        if not text or text.endswith("\n"):
            new_text += newline

    if not _same_value(parse_toml_redacted(new_text), expected):
        raise InvalidInputError(
            "host.toml semantic diff verification failed", code="tomledit_semantic_mismatch"
        )
    return new_text


def upsert_table_fields(text: str, section: str, key: str, fields: dict[str, object]) -> str:
    """Replace a table's fields in place or append a table if absent."""
    return _apply_edits(text, {(section, key): fields})


def remove_table(text: str, section: str, key: str) -> str:
    """Remove only the selected table's header and assignments, retaining its comments."""
    return _apply_edits(text, {(section, key): None}, keep_empty_parent=True)


def apply_host_toml_edits(
    text: str,
    *,
    set_tables: dict[tuple[str, str], dict[str, object]] | None = None,
    remove_tables: list[tuple[str, str]] | None = None,
) -> str:
    """Apply edits in path order, with upserts taking precedence over removals."""
    changes: dict[tuple[str, str], dict[str, object] | None] = {
        target: None for target in remove_tables or ()
    }
    changes.update(set_tables or {})
    return _apply_edits(text, changes)


def commit_host_toml_edits(
    config_dir: str | Path,
    *,
    set_tables: dict[tuple[str, str], dict[str, object]] | None = None,
    remove_tables: list[tuple[str, str]] | None = None,
    create_if_missing: bool = True,
) -> bool:
    """Verify and atomically publish edits. Grant callers serialize with state.lock."""
    ensure_private_dir(config_dir)
    try:
        old_bytes, _ = safe_read_bytes(
            config_dir,
            "host.toml",
            require_owner=True,
            required_mode=0o600,
            require_root_mode=0o700,
        )
    except FileNotFoundError:
        if not create_if_missing:
            raise
        old_bytes = b"schema_version = 1\n"

    text = decode_host_toml_bytes(old_bytes)
    new_bytes = apply_host_toml_edits(
        text, set_tables=set_tables, remove_tables=remove_tables
    ).encode("utf-8")
    if new_bytes == old_bytes:
        return False
    atomic_write_bytes(config_dir, "host.toml", new_bytes, mode=0o600)
    return True
