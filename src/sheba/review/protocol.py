"""Review request and result wire formats and lexical validation."""

from __future__ import annotations

import json
import math
import posixpath
import re
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, fields, replace
from enum import StrEnum
from typing import Any, Never

from sheba import safeio
from sheba.types import (
    HEX64_RE,
    MAX_REVIEW_ANNOTATIONS,
    MAX_REVIEW_COMMENTS,
    REVIEW_SESSION_ID_RE,
    InvalidInputError,
    PathError,
    ReviewCommentAction,
    ReviewDiffMode,
    ReviewResultStatus,
    ReviewSeverity,
    ReviewSide,
    StateIOError,
)

__all__ = (
    "ReviewAnnotation",
    "ReviewComment",
    "ReviewDiffSpec",
    "ReviewFocus",
    "ReviewRequest",
    "ReviewResult",
    "make_closed_without_result",
    "normalize_review_relpath",
    "parse_annotations_json",
    "parse_focus_spec",
    "parse_review_request",
    "parse_review_request_json",
    "parse_review_result",
    "parse_review_result_json",
    "resolve_diff_selector",
    "serialize_review_request",
    "serialize_review_result",
    "validate_git_ref",
)

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_GIT_SHA = re.compile(r"[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?")
_PROSE_TOKEN = re.compile(r"[^\s'\"`()\[\]{}<>,;:=!?*~]+")
_PROSE_HEX_SECRET = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{40,}(?![0-9A-Fa-f])")


def _is_utf8_scalar_str(value: str) -> bool:
    try:
        value.encode("utf-8", "strict")
    except UnicodeEncodeError:
        return False
    return True


def _contains_prose_secret(value: str) -> bool:
    if safeio.contains_secret_component(value) or _PROSE_HEX_SECRET.search(value):
        return True
    for match in _PROSE_TOKEN.finditer(value):
        token = match[0].strip("._")
        if token and safeio.contains_secret_component(token):
            return True
    return False


def _require(condition: bool, message: str, *, for_result: bool = False) -> None:
    if condition:
        return
    if for_result:
        raise StateIOError(message, code="invalid_review_result")
    raise InvalidInputError(message, code="invalid_review_request")


def _check_header(version: int, session_id: str, *, for_result: bool = False) -> None:
    _require(
        type(version) is int and version == 1,
        "invalid review schema version",
        for_result=for_result,
    )
    _require(
        type(session_id) is str and REVIEW_SESSION_ID_RE.fullmatch(session_id) is not None,
        "invalid review session ID",
        for_result=for_result,
    )


def _check_span(start: int, end: int, *, for_result: bool = False) -> None:
    _require(
        type(start) is int and type(end) is int and 1 <= start <= end,
        "invalid review line span",
        for_result=for_result,
    )


def _check_text(
    value: str | None, field: str, *, required: bool = False, for_result: bool = False
) -> None:
    if value is None and not required:
        return
    _require(
        type(value) is str
        and (not required or bool(value))
        and _is_utf8_scalar_str(value)
        and not _contains_prose_secret(value),
        f"invalid review {field}",
        for_result=for_result,
    )


def normalize_review_relpath(raw: str, *, for_result: bool = False) -> str:
    """Return a normalized POSIX worktree-relative path using lexical checks."""
    message = "review path must be worktree-relative and free of protected or credential components"
    try:
        if (
            type(raw) is not str
            or not raw
            or not _is_utf8_scalar_str(raw)
            or raw.startswith("/")
            or _CONTROL.search(raw)
            or ".." in raw.split("/")
            or safeio.contains_secret_component(raw)
        ):
            raise ValueError
        path = posixpath.normpath(raw)
        if path == ".":
            raise ValueError
        # An absolute root keeps the shared guard independent of the process cwd.
        safeio.reject_protected_path("/", path)
        safeio.reject_secret_persisted_paths(path)
    except (InvalidInputError, PathError, ValueError):
        if for_result:
            raise StateIOError(message, code="invalid_review_result") from None
        raise InvalidInputError(message, code="invalid_review_path") from None
    return path


def _check_absolute_path(path: str) -> None:
    message = "review request requires a canonical, unprotected absolute path"
    _require(
        type(path) is str
        and _is_utf8_scalar_str(path)
        and path.startswith("/")
        and not path.startswith("//")
        and not _CONTROL.search(path)
        and posixpath.normpath(path) == path,
        message,
    )
    try:
        safeio.reject_protected_path(path)
    except PathError:
        raise InvalidInputError(message, code="invalid_review_request") from None


def validate_git_ref(ref: str) -> str:
    """Screen a commit-ish label before handing it to a Git verifier."""
    if (
        type(ref) is not str
        or not ref
        or not ref.strip()
        or not _is_utf8_scalar_str(ref)
        or ref.startswith("-")
        or _CONTROL.search(ref)
        or (
            _GIT_SHA.fullmatch(ref) is None
            and (
                safeio.contains_secret_component(ref)
                or any(safeio.contains_secret_component(part) for part in ref.split())
            )
        )
    ):
        raise InvalidInputError("invalid review Git ref", code="invalid_git_ref")
    return ref


@dataclass(frozen=True)
class ReviewDiffSpec:
    mode: ReviewDiffMode
    base_ref: str | None = None
    head_ref: str | None = None
    paths: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require(type(self.mode) is ReviewDiffMode, "invalid review diff mode")
        _require(type(self.paths) is tuple, "invalid review diff paths")
        if self.mode is ReviewDiffMode.RANGE:
            if self.base_ref is None or self.head_ref is None:
                raise InvalidInputError("range diff requires two refs", code="invalid_git_ref")
            validate_git_ref(self.base_ref)
            validate_git_ref(self.head_ref)
        else:
            _require(
                self.base_ref is None and self.head_ref is None,
                "review diff refs require range mode",
            )
            _require(
                bool(self.paths) == (self.mode is ReviewDiffMode.PATHS),
                "working tree diffs require no paths and path diffs require at least one",
            )
        paths = tuple(map(normalize_review_relpath, self.paths))
        _require(len(set(paths)) == len(paths), "duplicate normalized review paths")
        object.__setattr__(self, "paths", paths)


@dataclass(frozen=True)
class ReviewFocus:
    path: str
    line: int = 1
    col: int = 1

    def __post_init__(self) -> None:
        object.__setattr__(self, "path", normalize_review_relpath(self.path))
        _require(
            type(self.line) is int and type(self.col) is int and self.line >= 1 and self.col >= 1,
            "review cursor line and column must be positive integers",
        )


@dataclass(frozen=True)
class ReviewAnnotation:
    id: str
    path: str
    start_line: int
    end_line: int
    side: ReviewSide
    severity: ReviewSeverity
    title: str
    body: str
    suggestion: str | None

    def __post_init__(self) -> None:
        object.__setattr__(self, "path", normalize_review_relpath(self.path))
        _check_span(self.start_line, self.end_line)
        _require(
            type(self.side) is ReviewSide and type(self.severity) is ReviewSeverity,
            "invalid review annotation side or severity",
        )
        _check_text(self.id, "annotation ID", required=True)
        _require(not _CONTROL.search(self.id), "invalid review annotation ID")
        _check_text(self.title, "annotation title", required=True)
        _check_text(self.body, "annotation body", required=True)
        _check_text(self.suggestion, "annotation suggestion")


def _check_annotations(annotations: tuple[ReviewAnnotation, ...]) -> None:
    _require(
        type(annotations) is tuple
        and len(annotations) <= MAX_REVIEW_ANNOTATIONS
        and all(type(annotation) is ReviewAnnotation for annotation in annotations),
        "invalid review annotations",
    )
    _require(
        len({annotation.id for annotation in annotations}) == len(annotations),
        "duplicate review annotation ID",
    )


@dataclass(frozen=True)
class ReviewRequest:
    schema_version: int
    session_id: str
    repo_root: str
    worktree_path: str
    diff: ReviewDiffSpec
    focus: ReviewFocus | None
    annotations: tuple[ReviewAnnotation, ...]
    result_path: str

    def __post_init__(self) -> None:
        _check_header(self.schema_version, self.session_id)
        for path in (self.repo_root, self.worktree_path, self.result_path):
            _check_absolute_path(path)
        _require(
            posixpath.basename(self.result_path) == f"{self.session_id}.result.json",
            "review result path filename must match the session ID",
        )
        safeio.reject_secret_persisted_paths(self.repo_root, self.worktree_path, self.result_path)
        _require(type(self.diff) is ReviewDiffSpec, "invalid review request diff")
        _require(self.focus is None or type(self.focus) is ReviewFocus, "invalid review focus")
        _check_annotations(self.annotations)


@dataclass(frozen=True)
class ReviewComment:
    path: str
    start_line: int
    end_line: int
    side: ReviewSide
    body: str
    action: ReviewCommentAction

    def __post_init__(self) -> None:
        object.__setattr__(self, "path", normalize_review_relpath(self.path, for_result=True))
        _check_span(self.start_line, self.end_line, for_result=True)
        _require(
            type(self.side) is ReviewSide and type(self.action) is ReviewCommentAction,
            "invalid review comment side or action",
            for_result=True,
        )
        _check_text(self.body, "comment body", required=True, for_result=True)


@dataclass(frozen=True)
class ReviewResult:
    schema_version: int
    session_id: str
    status: ReviewResultStatus
    reason: str | None
    summary: str | None
    comments: tuple[ReviewComment, ...]

    def __post_init__(self) -> None:
        _check_header(self.schema_version, self.session_id, for_result=True)
        _require(
            type(self.status) is ReviewResultStatus, "invalid review result status", for_result=True
        )
        _require(
            self.status is ReviewResultStatus.CANCELLED or self.reason is None,
            "only cancelled reviews can include a reason",
            for_result=True,
        )
        _check_text(self.reason, "result reason", for_result=True)
        _check_text(self.summary, "result summary", for_result=True)
        _require(
            type(self.comments) is tuple
            and len(self.comments) <= MAX_REVIEW_COMMENTS
            and all(type(comment) is ReviewComment for comment in self.comments),
            "invalid review comments",
            for_result=True,
        )


@dataclass(frozen=True)
class ReviewTargetSpan:
    """A commentable range on one side of a verified diff, outside the v1 wire."""

    path: str
    start_line: int
    end_line: int
    side: ReviewSide

    def __post_init__(self) -> None:
        object.__setattr__(self, "path", normalize_review_relpath(self.path))
        _check_span(self.start_line, self.end_line)
        _require(type(self.side) is ReviewSide, "invalid review target side")


@dataclass(frozen=True)
class ReviewSnapshot:
    """Patch digest and anchors supplied by an authorized diff producer."""

    repo_root: str
    worktree_path: str
    worktree_identity: tuple[int, int]
    diff: ReviewDiffSpec
    change_digest: str
    spans: tuple[ReviewTargetSpan, ...]

    def __post_init__(self) -> None:
        _check_absolute_path(self.repo_root)
        _check_absolute_path(self.worktree_path)
        safeio.reject_secret_persisted_paths(self.repo_root, self.worktree_path)
        _require(
            type(self.worktree_identity) is tuple
            and len(self.worktree_identity) == 2
            and all(type(value) is int and value >= 0 for value in self.worktree_identity),
            "invalid review worktree identity",
        )
        _require(type(self.diff) is ReviewDiffSpec, "invalid review snapshot diff")
        if self.diff.mode is ReviewDiffMode.RANGE:
            _require(
                all(
                    _GIT_SHA.fullmatch(ref or "")
                    for ref in (self.diff.base_ref, self.diff.head_ref)
                ),
                "review snapshot requires immutable commit refs",
            )
        _require(
            type(self.change_digest) is str and HEX64_RE.fullmatch(self.change_digest) is not None,
            "invalid review change digest",
        )
        _require(
            type(self.spans) is tuple
            and all(type(span) is ReviewTargetSpan for span in self.spans),
            "invalid review target spans",
        )
        if self.diff.paths:
            _require(
                all(
                    any(
                        span.path == path or span.path.startswith(f"{path}/")
                        for path in self.diff.paths
                    )
                    for span in self.spans
                ),
                "review target is outside the selected diff paths",
            )
        spans = tuple(
            sorted(
                set(self.spans),
                key=lambda span: (span.path, span.side, span.start_line, span.end_line),
            )
        )
        object.__setattr__(self, "spans", spans)

    def contains(self, item: ReviewAnnotation | ReviewComment) -> bool:
        return any(
            span.path == item.path
            and span.side is item.side
            and span.start_line <= item.start_line <= item.end_line <= span.end_line
            for span in self.spans
        )


def full_review_feedback(result: ReviewResult, snapshot: ReviewSnapshot) -> ReviewResult:
    """Return human feedback only for anchored lines, with a payload-free cancellation."""
    if result.status is ReviewResultStatus.CANCELLED:
        return replace(result, summary=None, comments=())
    if any(not snapshot.contains(comment) for comment in result.comments):
        raise StateIOError(
            "review comment does not match a verified diff line", code="invalid_review_result"
        )
    return result


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if not _is_utf8_scalar_str(key) or key in result:
            raise ValueError("invalid or duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(_literal: str) -> Never:
    raise ValueError("non-finite JSON constant")


def _finite_float(literal: str) -> float:
    value = float(literal)
    if not math.isfinite(value):
        raise ValueError("non-finite JSON number")
    return value


def _load_json(raw_bytes: bytes) -> object:
    if type(raw_bytes) is not bytes or len(raw_bytes) > safeio.MAX_DATA_FILE_BYTES:
        raise ValueError("invalid JSON byte payload")
    return json.loads(
        raw_bytes.decode("utf-8", "strict"),
        object_pairs_hook=_unique_object,
        parse_constant=_reject_constant,
        parse_float=_finite_float,
    )


def _wire_object(value: object, entity: type[Any]) -> dict[str, Any]:
    if type(value) is not dict or value.keys() != {field.name for field in fields(entity)}:
        raise ValueError("invalid review object key set")
    return value.copy()


def _wire_array(value: object, *, limit: int | None = None) -> list[Any]:
    if type(value) is not list or (limit is not None and len(value) > limit):
        raise ValueError("invalid review array")
    return value


def _wire_enum[T: StrEnum](value: object, enum: type[T]) -> T:
    if type(value) is not str:
        raise ValueError("invalid review enum")
    return enum(value)


def _parse_diff(value: object) -> ReviewDiffSpec:
    data = _wire_object(value, ReviewDiffSpec)
    data["mode"] = _wire_enum(data["mode"], ReviewDiffMode)
    data["paths"] = tuple(_wire_array(data["paths"]))
    return ReviewDiffSpec(**data)


def _parse_annotations(value: object) -> tuple[ReviewAnnotation, ...]:
    annotations = []
    for item in _wire_array(value, limit=MAX_REVIEW_ANNOTATIONS):
        data = _wire_object(item, ReviewAnnotation)
        data["side"] = _wire_enum(data["side"], ReviewSide)
        data["severity"] = _wire_enum(data["severity"], ReviewSeverity)
        annotations.append(ReviewAnnotation(**data))
    return tuple(annotations)


def _parse_comment(value: object) -> ReviewComment:
    data = _wire_object(value, ReviewComment)
    data["side"] = _wire_enum(data["side"], ReviewSide)
    data["action"] = _wire_enum(data["action"], ReviewCommentAction)
    return ReviewComment(**data)


def parse_annotations_json(raw_bytes: bytes) -> tuple[ReviewAnnotation, ...]:
    """Decode and validate the standalone annotation array."""
    try:
        annotations = _parse_annotations(_load_json(raw_bytes))
        _check_annotations(annotations)
    except (ValueError, RecursionError, InvalidInputError, PathError):
        raise InvalidInputError(
            "invalid review annotations", code="invalid_review_annotations"
        ) from None
    return annotations


def parse_review_request(value: object) -> ReviewRequest:
    """Validate a decoded ReviewRequest v1 object."""
    try:
        data = _wire_object(value, ReviewRequest)
        data["diff"] = _parse_diff(data["diff"])
        if data["focus"] is not None:
            data["focus"] = ReviewFocus(**_wire_object(data["focus"], ReviewFocus))
        data["annotations"] = _parse_annotations(data["annotations"])
        return ReviewRequest(**data)
    except (ValueError, RecursionError, PathError):
        raise InvalidInputError("invalid review request", code="invalid_review_request") from None


def parse_review_request_json(raw_bytes: bytes) -> ReviewRequest:
    """Decode a strict UTF-8 JSON ReviewRequest v1."""
    try:
        value = _load_json(raw_bytes)
    except (ValueError, RecursionError):
        raise InvalidInputError(
            "invalid review request JSON", code="invalid_review_request"
        ) from None
    return parse_review_request(value)


def parse_review_result(value: object, *, expected_session_id: str | None = None) -> ReviewResult:
    """Validate a decoded ReviewResult v1 and bind it to a session when supplied."""
    try:
        data = _wire_object(value, ReviewResult)
        data["status"] = _wire_enum(data["status"], ReviewResultStatus)
        comments = _wire_array(data["comments"], limit=MAX_REVIEW_COMMENTS)
        data["comments"] = tuple(map(_parse_comment, comments))
        result = ReviewResult(**data)
    except (ValueError, RecursionError, InvalidInputError, PathError, StateIOError):
        raise StateIOError("invalid review result", code="invalid_review_result") from None
    _require(
        expected_session_id is None or result.session_id == expected_session_id,
        "review result session ID does not match the request",
        for_result=True,
    )
    return result


def parse_review_result_json(raw_bytes: bytes, *, expected_session_id: str) -> ReviewResult:
    """Decode a strict UTF-8 JSON ReviewResult v1 for the expected session."""
    _require(
        type(expected_session_id) is str, "invalid expected review session ID", for_result=True
    )
    try:
        value = _load_json(raw_bytes)
    except (ValueError, RecursionError):
        raise StateIOError("invalid review result JSON", code="invalid_review_result") from None
    return parse_review_result(value, expected_session_id=expected_session_id)


def _serialize(value: ReviewRequest | ReviewResult) -> bytes:
    return (
        json.dumps(
            asdict(value),
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
            ensure_ascii=False,
        )
        + "\n"
    ).encode("utf-8")


def serialize_review_request(req: ReviewRequest) -> bytes:
    encoded = _serialize(req)
    _require(
        len(encoded) <= safeio.MAX_DATA_FILE_BYTES,
        "serialized review request exceeds the size limit",
    )
    return encoded


def serialize_review_result(res: ReviewResult) -> bytes:
    return _serialize(res)


def make_closed_without_result(session_id: str) -> ReviewResult:
    return ReviewResult(
        1, session_id, ReviewResultStatus.CANCELLED, "closed_without_result", None, ()
    )


def _cursor_number(raw: str) -> int:
    try:
        value = int(raw) if raw.isascii() and raw.isdecimal() else 0
    except ValueError:
        value = 0
    if value < 1:
        raise InvalidInputError(
            "review cursor line and column must be positive integers", code="invalid_review_focus"
        )
    return value


def parse_focus_spec(raw: str, *, literal_exists: Callable[[str], bool]) -> ReviewFocus:
    """Parse a focus path, giving a literal-file match priority over cursor suffixes."""
    path = normalize_review_relpath(raw)
    if literal_exists(raw):
        return ReviewFocus(path)

    prefix, separator, last = raw.rpartition(":")
    if not separator:
        return ReviewFocus(path)
    number = _cursor_number(last)
    filename, separator, previous = prefix.rpartition(":")
    if separator and re.fullmatch(r"[+-]?[0-9]*", previous):
        return ReviewFocus(filename, _cursor_number(previous), number)
    return ReviewFocus(prefix, number)


def _group_ends_in_range(
    raw: str, literal_exists: Callable[[str], bool], verify_ref: Callable[[str], str]
) -> bool:
    normalize_review_relpath(raw)
    parts = re.split(r"(\.{2,})", raw)
    if (
        raw.startswith("./")
        or len(parts) != 3
        or parts[1] not in {"..", "..."}
        or not (parts[0] and parts[2])
        or literal_exists(raw)
    ):
        return False
    # A known endpoint makes this a range even if the other endpoint is a typo.
    for ref in (parts[0], parts[2]):
        try:
            verify_ref(validate_git_ref(ref))
        except InvalidInputError as exc:
            if exc.code != "invalid_git_ref":
                raise
        else:
            return True
    return False


def resolve_diff_selector(
    range_or_path: str | None,
    *,
    base_ref: str | None,
    head_ref: str | None,
    paths: Sequence[str],
    grouped_range_ends: Sequence[int] = (),
    literal_exists: Callable[[str], bool],
    resolve_merge_base: Callable[[str, str], str],
    verify_ref: Callable[[str], str],
) -> ReviewDiffSpec:
    """Resolve a selector via caller-provided lookups after lexical validation.

    Literal lookup receives the original spelling of the candidate path.
    Ref verification raises on unresolved refs. The spec retains the caller's
    ref labels, with the merge-base ref substituted for the base of a three-dot range.
    """
    if (base_ref is None) != (head_ref is None):
        raise InvalidInputError(
            "review requires both --base and --head", code="invalid_review_diff"
        )

    if range_or_path is None and grouped_range_ends:
        selected = None
        for index in grouped_range_ends:
            if not _group_ends_in_range(paths[index], literal_exists, verify_ref):
                continue
            if selected is not None:
                raise InvalidInputError(
                    "conflicting trailing review ranges", code="invalid_review_diff"
                )
            selected = index
        if selected is not None:
            range_or_path = paths[selected]
            paths = (*paths[:selected], *paths[selected + 1 :])

    use_merge_base = False
    if base_ref is not None:
        if range_or_path is not None:
            raise InvalidInputError(
                "review positional selector conflicts with --base and --head",
                code="invalid_review_diff",
            )
    elif range_or_path is None:
        mode = ReviewDiffMode.PATHS if paths else ReviewDiffMode.WORKING_TREE
        return ReviewDiffSpec(mode, paths=tuple(paths))
    else:
        path = normalize_review_relpath(range_or_path)
        if ".." not in range_or_path or literal_exists(range_or_path):
            return ReviewDiffSpec(ReviewDiffMode.PATHS, paths=(path, *paths))

        parts = re.split(r"(\.{2,})", range_or_path)
        if len(parts) != 3 or parts[1] not in {"..", "..."} or not (parts[0] and parts[2]):
            raise InvalidInputError("malformed review Git range", code="invalid_review_diff")
        base_ref, operator, head_ref = parts
        use_merge_base = operator == "..."

    assert base_ref is not None and head_ref is not None
    diff = ReviewDiffSpec(ReviewDiffMode.RANGE, base_ref, head_ref, tuple(paths))
    verify_ref(base_ref)
    verify_ref(head_ref)
    if use_merge_base:
        diff = replace(diff, base_ref=resolve_merge_base(base_ref, head_ref))
    return diff
