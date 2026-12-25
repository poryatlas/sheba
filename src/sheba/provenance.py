"""Redact provenance identifiers for inspection reports."""

import re

from sheba.safeio import contains_native_label_credential, redact_secret_path
from sheba.types import ProvenanceField

_HOST_LAUNCHER_PREFIXES = ("pi-", "codex-", "dsh-", "agy-", "sheba-")


def redact_identifier(value: str) -> str:
    if (
        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}", value)
        or "://" in value
        or re.match(r"[A-Za-z]:", value)
        or contains_native_label_credential(value)
    ):
        return "<redacted>"
    return value


def redact_launcher_label(name: str) -> str:
    """Redact credential-shaped launcher or entry labels, including host-prefixed forms."""
    from sheba.shim_state import redact_shim_name

    if redact_shim_name(name) != name or contains_native_label_credential(name):
        return "<redacted>"
    for segment in re.split(r"[./:@+?#&=;]", name):
        candidate = segment
        while candidate:
            lowered = candidate.lower()
            prefix = next(
                (item for item in _HOST_LAUNCHER_PREFIXES if lowered.startswith(item)), None
            )
            if prefix is None:
                break
            candidate = candidate[len(prefix) :]
            if candidate and (
                redact_shim_name(candidate) != candidate
                or contains_native_label_credential(candidate)
            ):
                return "<redacted>"
    return name


def redact_path(path: str) -> str:
    def component(match: re.Match[str]) -> str:
        label = match[0]
        if redact_launcher_label(label) != label or contains_native_label_credential(label):
            return "<redacted>"
        return label

    return re.sub(r"[^/\\]+", component, redact_secret_path(path))


def redact_report_identifier(value: str) -> str:
    return redact_launcher_label(redact_identifier(value))


def redact_scoped_label(label: str) -> str:
    _, separator, name = label.partition(":")
    if separator and redact_report_identifier(name) != name:
        return "<redacted>"
    return redact_report_identifier(label)


def redact_private_error_code(code: str) -> str:
    category, _, scope = code.partition(":")
    kind, separator, _ = scope.partition(":")
    if (
        category in {"grant_required", "grant_scope_missing", "reused_daemon_requires_public"}
        and separator
        and kind in {"instance", "profile", "plugin"}
    ):
        return f"{category}:{kind}:<redacted>"
    return code


def _redact_field_path(source_field: str | None) -> str | None:
    if source_field is None or source_field in {"--profile", "--model", "--instance", "--provider"}:
        return source_field
    first, sep, rest = source_field.partition(".")
    if sep:
        middle, last_sep, leaf = rest.rpartition(".")
        if (
            first in {"profiles", "skills", "mcps", "rules", "plugins", "clone_overrides"}
            and last_sep
        ):
            return f"{first}.{redact_report_identifier(middle)}.{redact_report_identifier(leaf)}"
        if first == "hosts" and ".instances." in rest:
            host_part, _, inst_rest = rest.partition(".instances.")
            inst_id, inst_sep, inst_leaf = inst_rest.rpartition(".")
            if inst_sep:
                return (
                    f"hosts.{redact_report_identifier(host_part)}.instances."
                    f"{redact_report_identifier(inst_id)}.{redact_report_identifier(inst_leaf)}"
                )
    return ".".join(redact_report_identifier(part) for part in source_field.split("."))


def provenance_source(field: ProvenanceField) -> dict[str, str | None]:
    return {
        "source_layer": field.source_layer.value,
        "source_label": redact_scoped_label(field.source_label),
        "source_field": _redact_field_path(field.source_field),
    }
