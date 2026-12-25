"""Edit grant tables and selected TOML fields by source span."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import NamedTuple

from sheba.safeio import atomic_write_bytes, ensure_private_dir, parse_native_toml, safe_read_bytes
from sheba.types import HEX32_RE, CloneGrant, ConflictOrDeniedError, HostId, InvalidInputError

_SECTIONS = {"grants", "clone_identities"}
_MISSING = object()
_COORDINATES = re.compile(r"line ([0-9]+), column ([0-9]+)\)?\Z")
_HSPACE = re.compile(r"[ \t]*")
_INLINE_TRIVIA = re.compile(r"(?:[ \t\r\n]+|#[^\n]*)*")
_BARE_KEY = re.compile(r"[A-Za-z0-9_-]+")
_STATEMENT_TOKEN = re.compile(r"[\"'#=,\[\]{}]|\r?\n")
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


class _LocatedStatement(NamedTuple):
    path: tuple[str, ...]
    scope: tuple[str, ...]
    span: _Statement


type _Patch = tuple[int, int, str]
# Dotted keys contribute branches. An empty branch marks a complete assignment.
type _InlineKeys = dict[str, _InlineKeys]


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


def _scan_statement(text: str, start: int, code_start: int, *, inline: bool = False) -> _Statement:
    # tomllib has already validated the syntax. Track only the tokens that affect spans.
    depth = 0
    equals = None
    inner_trivia = []
    cursor = code_start
    code_end = len(text)
    while match := _STATEMENT_TOKEN.search(text, cursor):
        token = match[0]
        cursor = match.end()
        if inline and depth == 0 and token in ",}":
            code_end = match.start()
            break
        if token in ('"', "'"):
            cursor = _string_end(text, match.start())
        elif token in "[{":
            depth += 1
        elif token in "]}":
            depth -= 1
        elif token == "=":
            if depth == 0 and equals is None:
                equals = match.start()
        elif token == ",":
            continue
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

    end = _INLINE_TRIVIA.match(text, code_end).end() if inline else _line_end(text, code_end)
    while code_end > code_start and text[code_end - 1] in " \t":
        code_end -= 1
    return _Statement(start, code_start, equals, code_end, end, inner_trivia)


def _statement_path(
    text: str,
    stmt: _Statement,
    parse: Callable[[str], dict[str, object]] = parse_toml_redacted,
) -> tuple[str, ...]:
    if stmt.equals is None:
        source = text[stmt.code_start : stmt.code_end]
    else:
        source = text[stmt.code_start : stmt.equals + 1] + "0"
    # Isolated headers and keys parse to chains of single-key dictionaries.
    node: object = parse(source)
    names = []
    while isinstance(node, dict) and node:
        name, node = next(iter(node.items()))
        names.append(name)
    return tuple(names)


def _section_spans(
    text: str,
    paths: set[tuple[str, ...]],
    parse: Callable[[str], dict[str, object]] = parse_toml_redacted,
) -> dict[tuple[str, ...], list[_LocatedStatement]]:
    spans: dict[tuple[str, ...], list[_LocatedStatement]] = {}
    scope: tuple[str, ...] = ()
    start = 0
    while start < len(text):
        code_start = _HSPACE.match(text, start).end()
        if code_start == len(text) or text[code_start] in "#\r\n":
            start = _line_end(text, code_start)
            continue
        stmt = _scan_statement(text, start, code_start)
        start = stmt.end
        if stmt.equals is None:
            scope = path = _statement_path(text, stmt, parse)
        elif not scope or scope[:2] in paths:
            path = scope + _statement_path(text, stmt, parse)
        else:
            continue
        if path[:2] in paths:
            spans.setdefault(path[:2], []).append(_LocatedStatement(path, scope, stmt))
    return spans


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


def _format_key(name: str) -> str:
    return name if _BARE_KEY.fullmatch(name) else _format_toml_value(name)


def _format_field(name: str, value: object) -> str:
    return f"{_format_key(name)} = {_format_toml_value(value)}"


def _format_inline_value(value: object) -> str:
    if isinstance(value, dict):
        body = ", ".join(
            f"{_format_key(name)} = {_format_inline_value(field)}" for name, field in value.items()
        )
        return f"{{ {body} }}" if body else "{}"
    return _format_toml_value(value)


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


def _value_start(text: str, stmt: _Statement) -> int:
    assert stmt.equals is not None
    return _HSPACE.match(text, stmt.equals + 1).end()


def _format_replacement_value(text: str, start: int, value: object) -> str:
    if isinstance(value, dict):
        return _format_inline_value(value)
    prefer_literal = text.startswith("'", start) or _LITERAL_ARRAY.match(text, start) is not None
    return _format_toml_value(value, prefer_literal=prefer_literal)


def _inline_entries(text: str, start: int) -> Iterator[tuple[tuple[str, ...], _Statement]]:
    start += 1
    while True:
        code_start = _INLINE_TRIVIA.match(text, start).end()
        if text[code_start] == "}":
            return
        stmt = _scan_statement(text, start, code_start, inline=True)
        yield _statement_path(text, stmt), stmt
        if text[stmt.end] == "}":
            return
        start = stmt.end + 1


def _value_at_path(table: dict[str, object], path: tuple[str, ...]) -> object:
    value: object = table
    for name in path:
        if not isinstance(value, dict):
            return _MISSING
        value = value.get(name, _MISSING)
    return value


def _missing_inline_entries(
    before: dict[str, object], fields: dict[str, object], provided: _InlineKeys, prefix: str = ""
) -> Iterator[str]:
    for name, value in fields.items():
        old = before.get(name, _MISSING)
        descendants = provided.get(name)
        if old is value or descendants == {}:
            continue
        key = prefix + _format_key(name)
        if descendants:
            # An existing dotted assignment still supplies some of this table's fields.
            assert isinstance(old, dict) and isinstance(value, dict)
            yield from _missing_inline_entries(old, value, descendants, key + ".")
        else:
            yield f"{key} = {_format_inline_value(value)}"


def _render_inline_table(
    text: str,
    opening: int,
    closing: int,
    entries: list[tuple[_Statement, str | None]],
    missing: list[str],
) -> str:
    last = entries[-1][0] if entries else None
    trailing_comma = last is not None and text[last.end] == ","
    tail_start = last.end + int(trailing_comma) if last is not None else opening + 1
    closing_line = text.rfind("\n", opening, closing) + 1
    multiline = closing_line > opening and not text[closing_line:closing].strip(" \t")
    if multiline:
        insert_at = closing_line
    elif last is not None and not trailing_comma:
        insert_at = last.code_end
    else:
        insert_at = tail_start

    last_kept = max((i for i, (_, code) in enumerate(entries) if code is not None), default=-1)
    pieces = ["{"]
    for i, (stmt, code) in enumerate(entries):
        leading = text[stmt.start : stmt.code_start]
        trailing = text[stmt.code_end : min(stmt.end, insert_at)]
        if code is None:
            # Discard spacing attached to a removed entry, keeping standalone trivia.
            if i == 0 or leading.strip(" \t"):
                pieces.append(leading)
            if trailing.strip(" \t"):
                pieces.append(trailing)
            continue

        pieces.extend((leading, code))
        needs_comma = i < last_kept or bool(missing) or trailing_comma
        if text[stmt.end] == ",":
            pieces.extend((trailing, "," if needs_comma else ""))
        else:
            pieces.extend(("," if needs_comma else "", trailing))

    pieces.append(text[tail_start:insert_at])
    if missing:
        suffix = "," if trailing_comma else ""
        if multiline:
            indent = text[closing_line:closing] + "  "
            newline = "\r\n" if text[closing_line - 2 : closing_line] == "\r\n" else "\n"
            pieces.extend((indent, ("," + newline + indent).join(missing), suffix, newline))
        else:
            pieces.extend((" ", ", ".join(missing), suffix))
            if not entries and insert_at == closing:
                pieces.append(" ")
    pieces.append(text[insert_at : closing + 1])
    return "".join(pieces)


def _rewrite_inline_table(
    text: str,
    table: _Statement,
    before: dict[str, object],
    fields: dict[str, object],
) -> tuple[str, list[str]]:
    opening = _value_start(text, table)
    if text[opening] != "{":
        raise _unsupported_layout()
    entries: list[tuple[_Statement, str | None]] = []
    trivia: list[str] = []
    provided: _InlineKeys = {}
    for path, stmt in _inline_entries(text, opening):
        value = _value_at_path(fields, path)
        if value is _MISSING:
            entries.append((stmt, None))
            trivia.extend(stmt.inner_trivia)
            continue

        node = provided
        for name in path:
            node = node.setdefault(name, {})
        old = _value_at_path(before, path)
        if old is value or _same_value(old, value):
            entries.append((stmt, text[stmt.code_start : stmt.code_end]))
            continue
        start = _value_start(text, stmt)
        if isinstance(old, dict) and isinstance(value, dict):
            encoded, comments = _rewrite_inline_table(text, stmt, old, value)
            trivia.extend(comments)
        else:
            encoded = _format_replacement_value(text, start, value)
            trivia.extend(stmt.inner_trivia)
        entries.append((stmt, text[stmt.code_start : start] + encoded))

    missing = list(_missing_inline_entries(before, fields, provided))
    return _render_inline_table(text, opening, table.code_end - 1, entries, missing), trivia


def _inline_patch(
    text: str, stmt: _Statement, before: dict[str, object], fields: dict[str, object]
) -> _Patch:
    encoded, trivia = _rewrite_inline_table(text, stmt, before, fields)
    # Move comments in replaced expressions to a valid location above the assignment.
    trivia.extend(
        (text[stmt.start : _value_start(text, stmt)], encoded, text[stmt.code_end : stmt.end])
    )
    return stmt.start, stmt.end, "".join(trivia)


def _record_edits(
    text: str,
    target: tuple[str, str],
    statements: list[_LocatedStatement],
    before: dict[str, object],
    fields: dict[str, object] | None,
    newline: str,
    *,
    preserve_nested: bool = False,
) -> tuple[list[_Patch], str | None]:
    patches: list[_Patch] = []
    covered: set[str] = set()
    anchor = None
    for entry in statements:
        path, scope, stmt = entry
        if fields is None:
            patches.append((stmt.start, stmt.end, _keep_comments(text, stmt)))
        elif path == target:
            if stmt.equals is not None:
                if preserve_nested:
                    raise _unsupported_layout()
                return [_inline_patch(text, stmt, before, fields)], None
            anchor = entry
        else:
            if len(scope) <= len(target):
                anchor = entry
            name = path[-1]
            if stmt.equals is not None and len(path) == len(target) + 1 and name in fields:
                covered.add(name)
                if not _same_value(before[name], fields[name]):
                    start = _value_start(text, stmt)
                    replacement = "".join(stmt.inner_trivia) + text[stmt.start : start]
                    replacement += _format_replacement_value(text, start, fields[name])
                    replacement += text[stmt.code_end : stmt.end]
                    patches.append((stmt.start, stmt.end, replacement))
            elif preserve_nested and len(path) > len(target) + 1:
                parent_key = path[len(target)]
                if parent_key not in fields or not _same_value(
                    before[parent_key], fields[parent_key]
                ):
                    raise _unsupported_layout()
                covered.add(parent_key)
            elif preserve_nested and stmt.equals is None:
                if name not in fields or not _same_value(before[name], fields[name]):
                    raise _unsupported_layout()
                covered.add(name)
            else:
                patches.append((stmt.start, stmt.end, _keep_comments(text, stmt)))

    if fields is None:
        return patches, None
    if anchor is None or (not fields and anchor.scope != target):
        section, key = target
        block = [f'[{section}."{key}"]']
        block.extend(_format_field(name, value) for name, value in fields.items())
        return patches, newline.join(block)

    prefix = "".join(_format_key(name) + "." for name in target[len(anchor.scope) :])
    missing = [
        prefix + _format_field(name, value) for name, value in fields.items() if name not in covered
    ]
    if missing:
        end = anchor.span.end
        encoded = newline.join(missing)
        encoded = encoded + newline if text[end - 1] == "\n" else newline + encoded
        patches.append((end, end, encoded))
    return patches, None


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
    for (section, key), fields in changes.items():
        if section not in _SECTIONS or not isinstance(key, str) or not HEX32_RE.fullmatch(key):
            raise InvalidInputError(
                "invalid host.toml table target", code="tomledit_invalid_target"
            )
        if section not in parents:
            current = before.get(section, {})
            if not isinstance(current, dict):
                raise _unsupported_layout()
            parents[section] = current.copy()
        parent = parents[section]
        if key in parent and not isinstance(parent[key], dict):
            raise _unsupported_layout()
        if fields is None:
            parent.pop(key, None)
        else:
            parent[key] = fields.copy()

    paths: set[tuple[str, ...]] = set(changes)
    paths.update((section,) for section in parents)
    spans = _section_spans(text, paths)
    newline = "\r\n" if "\r\n" in text else "\n"
    patches: list[_Patch] = []
    inline_parents = set()
    expected = before.copy()
    for section, parent in parents.items():
        previous = before.get(section, {})
        parent_source = spans.get((section,))
        stmt = parent_source[0].span if parent_source else None
        inline = stmt is not None and stmt.equals is not None
        if inline:
            inline_parents.add(section)
        if not parent and previous and not (keep_empty_parent and stmt is not None):
            del expected[section]
            if stmt is not None:
                patches.append((stmt.start, stmt.end, _keep_comments(text, stmt)))
        elif parent or section in before:
            expected[section] = parent
            if inline:
                patches.append(_inline_patch(text, stmt, previous, parent))

    appended = []
    for target, fields in sorted(changes.items()):
        section, key = target
        if section not in inline_parents:
            edits, block = _record_edits(
                text,
                target,
                spans.get(target, []),
                before.get(section, {}).get(key, {}),
                fields,
                newline,
            )
            patches.extend(edits)
            if block is not None:
                appended.append(block)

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


def apply_toml_pointer_updates(raw: bytes | None, updates: dict[str, object]) -> bytes:
    """Apply scalar and MCP updates to native TOML spans and prove the resulting values."""
    from sheba.jsonedit import parse_json_pointer

    try:
        text = (raw or b"").decode("utf-8")
        bom = "\ufeff" if text.startswith("\ufeff") else ""
        text = text.removeprefix(bom)
        before = parse_native_toml(text)
        expected = before.copy()
        paths = {parse_json_pointer(pointer): value for pointer, value in updates.items()}
        server_changes = {}
        roots = {}
        for parts, value in sorted(paths.items()):
            if len(parts) == 1 and parts[0] != "mcp_servers":
                if isinstance(before.get(parts[0]), (dict, list)):
                    raise _unsupported_layout()
                roots[parts] = value
                expected[parts[0]] = value
                continue
            if len(parts) not in (2, 3) or parts[0] != "mcp_servers":
                raise _unsupported_layout()
            servers = before.get("mcp_servers", {})
            if not isinstance(servers, dict):
                raise _unsupported_layout()
            target = parts[:2]
            old = servers.get(parts[1], {})
            if not isinstance(old, dict):
                raise _unsupported_layout()
            if len(parts) == 2:
                if not isinstance(value, dict):
                    raise _unsupported_layout()
                server_changes[target] = value.copy()
            elif target in paths:
                raise _unsupported_layout()
            else:
                server_changes.setdefault(target, old.copy())[parts[2]] = value

        sections = {**roots, **server_changes}
        if server_changes:
            sections["mcp_servers",] = None
            expected["mcp_servers"] = servers | {
                name: value for (_, name), value in server_changes.items()
            }
        spans = _section_spans(text, set(sections), parse_native_toml)
        if server_changes and any(
            record.span.equals is not None for record in spans.get(("mcp_servers",), ())
        ):
            raise _unsupported_layout()
        newline = "\r\n" if "\r\n" in text else "\n"
        patches = []
        prepend = []
        for path, value in roots.items():
            if _same_value(before.get(path[0], _MISSING), value):
                continue
            found = spans.get(path, ())
            if not found:
                prepend.append(_format_field(path[0], value))
                continue
            [record] = found
            stmt = record.span
            start = _value_start(text, stmt)
            patches.append((start, stmt.code_end, _format_replacement_value(text, start, value)))

        append = []
        for target, fields in server_changes.items():
            old = servers.get(target[1], {})
            if target[1] in servers and _same_value(old, fields):
                continue
            edits, block = _record_edits(
                text, target, spans.get(target, []), old, fields, newline, preserve_nested=True
            )
            patches.extend(edits)
            if block is not None:
                append.append(block)

        pieces = [newline.join(prepend) + newline] if prepend else []
        cursor = 0
        for start, end, replacement in sorted(patches):
            if start < cursor:
                raise _unsupported_layout()
            pieces.extend((text[cursor:start], replacement))
            cursor = end
        pieces.append(text[cursor:])
        edited = "".join(pieces)
        if append:
            if edited and not edited.endswith("\n"):
                edited += newline
            if edited and not _BLANK_TAIL.search(edited):
                edited += newline
            edited += (newline * 2).join(append) + newline
        if not _same_value(parse_native_toml(edited), expected):
            raise _unsupported_layout()
        return (bom + edited).encode("utf-8")
    except (InvalidInputError, ValueError, TypeError, KeyError, RecursionError):
        raise ConflictOrDeniedError(
            "native TOML layout cannot be edited safely", code="unsupported_native_toml_layout"
        ) from None


def edit_project_model(raw: bytes | None, model: str, host: HostId | None) -> bytes:
    """Edit only the project selector, preserving unrelated bytes and TOML values."""
    try:
        text = "schema_version = 1\n" if raw is None else raw.decode("utf-8")
    except UnicodeDecodeError:
        raise InvalidInputError("invalid UTF-8 in sheba.toml") from None
    before = parse_toml_redacted(text)
    path = ("default_model",) if host is None else ("hosts", host.value, "default_model")
    if _same_value(_value_at_path(before, path), model):
        assert raw is not None
        return raw

    expected = before.copy()
    table = expected
    for name in path[:-1]:
        child = table.get(name, {})
        if not isinstance(child, dict):
            raise InvalidInputError("invalid project host selector layout")
        table[name] = child.copy()
        table = table[name]
    table[path[-1]] = model
    spans = _section_spans(text, {path[:1], path[:2], ("schema_version",)})
    statements = [*spans.get(path[:1], ())]
    if len(path) > 1:
        statements.extend(spans.get(path[:2], ()))
    newline = "\r\n" if "\r\n" in text else "\n"
    assignment = next(
        (record for record in statements if record.path == path and record.span.equals is not None),
        None,
    )
    inline = next(
        (
            record
            for record in statements
            if record.path == path[: len(record.path)]
            and len(record.path) < len(path)
            and record.span.equals is not None
        ),
        None,
    )
    if assignment is not None:
        stmt = assignment.span
        start, end = _value_start(text, stmt), stmt.code_end
        replacement = _format_replacement_value(text, start, model)
    elif inline is not None:
        start, end, replacement = _inline_patch(
            text,
            inline.span,
            _value_at_path(before, inline.path),
            _value_at_path(expected, inline.path),
        )
    else:
        # An existing host table or dotted declaration determines where its siblings belong.
        anchors = [record for record in statements if record.path[:2] == path[:2]]
        if host is None:
            anchors = spans.get(("schema_version",), [])
        if anchors:
            anchor = max(anchors, key=lambda record: record.span.end)
            start = end = anchor.span.end
            key = ".".join(map(_format_key, path[len(anchor.scope) :]))
            replacement = f"{key} = {_format_toml_value(model)}" + newline
        elif host is None:
            start = end = 0
            replacement = _format_field(path[-1], model) + newline
        else:
            start = end = len(text)
            replacement = newline + f"[hosts.{host}]" + newline
            replacement += _format_field(path[-1], model) + newline
        if start and text[start - 1] != "\n":
            replacement = newline + replacement

    edited = text[:start] + replacement + text[end:]
    if not _same_value(parse_toml_redacted(edited), expected):
        raise InvalidInputError("project TOML semantic diff verification failed")
    return edited.encode("utf-8")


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


def read_machine_grant(config_dir: Path, clone_id: str) -> CloneGrant | None:
    """Read the current Machine grant directly from verified local bytes."""
    from sheba.config import _grants

    try:
        raw, _ = safe_read_bytes(
            config_dir,
            "host.toml",
            require_owner=True,
            required_mode=0o600,
            require_root_mode=0o700,
        )
    except FileNotFoundError:
        return None
    return _grants(parse_toml_redacted(decode_host_toml_bytes(raw))).get(clone_id)


def commit_host_toml_edits(
    config_dir: str | Path,
    *,
    set_tables: dict[tuple[str, str], dict[str, object]] | None = None,
    remove_tables: list[tuple[str, str]] | None = None,
    create_if_missing: bool = True,
) -> bool:
    """Verify and atomically publish edits under the grant caller's coordination locks."""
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


def add_missing_toml_fields(raw: bytes | None, additions: dict[tuple[str, ...], object]) -> bytes:
    """Insert fields without replacing any existing semantic value."""
    text = decode_host_toml_bytes(raw or b"")
    bom = "\ufeff" if text.startswith("\ufeff") else ""
    text = text.removeprefix(bom)
    newline = "\r\n" if "\r\n" in text else "\n"
    conflict = ConflictOrDeniedError(
        "setup would change an existing TOML field", code="setup_field_conflict"
    )
    for path, value in sorted(additions.items()):
        before = parse_native_toml(text)
        existing = _value_at_path(before, path)
        if _same_value(existing, value):
            continue
        if not path or existing is not _MISSING:
            raise conflict
        node = before
        for key in path[:-1]:
            node = node.setdefault(key, {})
            if not isinstance(node, dict):
                raise conflict
        node[path[-1]] = value

        scope = ()
        scopes = {(): 0}
        anchor = None
        inline = None
        start = 0
        while start < len(text):
            code = _HSPACE.match(text, start).end()
            if code == len(text) or text[code] in "#\r\n":
                start = _line_end(text, code)
                continue
            stmt = _scan_statement(text, start, code)
            start = stmt.end
            parts = _statement_path(text, stmt, parse_native_toml)
            if stmt.equals is None:
                scope = parts
                scopes[scope] = stmt.end
            else:
                scopes[scope] = stmt.end
                full = scope + parts
                if path[: len(full)] == full:
                    inline = full, stmt
                elif (
                    len(scope) < len(path) - 1
                    and path[: len(scope)] == scope
                    and full[: len(path) - 1] == path[:-1]
                ):
                    anchor = scope

        if inline is not None:
            prefix, stmt = inline
            old = parse_native_toml(text)
            start, end, encoded = _inline_patch(
                text, stmt, _value_at_path(old, prefix), _value_at_path(before, prefix)
            )
        else:
            parent = path[:-1]
            location = parent if parent in scopes else anchor
            if location is not None:
                start = end = scopes[location]
                key = ".".join(map(_format_key, path[len(location) :]))
                encoded = f"{key} = {_format_inline_value(value)}{newline}"
            else:
                start = end = len(text)
                table = ".".join(map(_format_key, parent))
                field = f"{_format_key(path[-1])} = {_format_inline_value(value)}"
                encoded = f"{newline}[{table}]{newline}{field}{newline}"
            if start and text[start - 1] != "\n":
                encoded = newline + encoded
        edited = text[:start] + encoded + text[end:]
        try:
            verified = _same_value(parse_native_toml(edited), before)
        except (InvalidInputError, ValueError):
            raise conflict from None
        if not verified:
            raise conflict
        text = edited
    return (bom + text).encode("utf-8")
