"""Sheba's command-line entry points."""

from __future__ import annotations

import errno
import os
import sys

TYPE_CHECKING = False
if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Mapping
    from typing import Literal, NoReturn

    from sheba.mux.base import MuxCleanupFailure
    from sheba.types import (
        EffectiveResolution,
        HostAdapterCapability,
        HostId,
        InvalidInputError,
        LoadedConfig,
        ModelSetResult,
        ResourceDeclaration,
        ResourceKind,
        ShebaError,
    )

_PROJECT_CONFIG = "sheba.toml"
_PROJECTION_CAPACITY_CODE = "projection_index_capacity_reached"
_PI_GUARDRAILS_SOURCE_GUIDANCE = (
    "Prepare the current Daily cache from the restored original Guardrails 0.24.2 source "
    "with `sheba bootstrap pi --profile daily --with-guardrails --guardrails-source <DIR>`."
)
_NATIVE_COMMANDS = {
    "claim": "record native settings baselines",
    "release": "release orphaned native settings baselines",
    "sync": "apply declared native settings",
    "recover": "reconcile a pending native settings write",
}
_EVIDENCE_REQUIRED = {"schema_version", "entry", "host", "session_id", "cwd", "provider", "model"}
_EVIDENCE_ALLOWED = _EVIDENCE_REQUIRED | {
    "explicit_cli_override",
    "trust_status",
    "capability_supported",
    "unmet_reason",
    "resources",
}
_RESOURCE_OBSERVATIONS = ("projected", "enumerated", "selected")
_RESOURCE_EVIDENCE_KEYS = {"kind", "id", *_RESOURCE_OBSERVATIONS}


def _invalid_arguments() -> InvalidInputError:
    from sheba.types import InvalidInputError

    return InvalidInputError("invalid command line arguments", code="invalid_arguments")


def _parse_args(argv: list[str]):
    import argparse

    from sheba.completion import SHELLS
    from sheba.hosts.base import NATIVE_TARGET_IDS
    from sheba.types import (
        SPLIT_SIZE_RANGE,
        HostId,
        MuxBackendId,
        MuxSplitDirection,
        ReviewTargetMode,
    )

    class _ArgumentParser(argparse.ArgumentParser):
        def error(self, _message: str) -> NoReturn:
            # Argparse's default messages can include arbitrary argv values.
            raise _invalid_arguments()

        def _print_message(self, message: str, file=None) -> None:
            if not message:
                return
            _write_text_checked(sys.stderr if file is None else file, message)

    class _SingletonOption(argparse.Action):
        def __call__(self, parser, namespace, values, option_string=None):
            seen = getattr(namespace, "_seen_singletons", set())
            if self.dest in seen:
                namespace._duplicate_singleton = True
            seen.add(self.dest)
            namespace._seen_singletons = seen
            setattr(namespace, self.dest, self.const if self.nargs == 0 else values)

    parser = _ArgumentParser(prog="sheba", allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser(
        "run",
        help="launch a configured host",
        allow_abbrev=False,
        add_help=False,
        usage="%(prog)s [pi|codex|agy] [--profile NAME] [--instance ID] [-- [HOST_ARG ...]]",
    )
    run.add_argument("host", nargs="?", type=HostId, choices=(HostId.PI, HostId.CODEX, HostId.AGY))
    run.add_argument("-h", "--help", action="store_true", help="show this help message and exit")
    run.add_argument("--profile", metavar="NAME", action=_SingletonOption)
    run.add_argument("--instance", metavar="ID", action=_SingletonOption)
    check = commands.add_parser(
        "check", aliases=["doctor"], help="inspect host configuration", allow_abbrev=False
    )
    check.add_argument("--host", choices=list(HostId), action=_SingletonOption)
    check.add_argument("--profile", metavar="NAME", action=_SingletonOption)
    check.add_argument("--model", metavar="NAME", action=_SingletonOption)
    check.add_argument("--preset", metavar="NAME", action=_SingletonOption)
    check.add_argument("--surface", metavar="SURFACE", action=_SingletonOption)
    check.add_argument("--instance", metavar="ID", action=_SingletonOption)
    check.add_argument("--entry", metavar="LABEL", action=_SingletonOption)
    check.add_argument("--evidence", metavar="-", action=_SingletonOption)
    check.add_argument("--cwd", "-C", metavar="DIR", action=_SingletonOption)
    check.add_argument("--json", action=_SingletonOption, nargs=0, const=True, default=False)
    preset = commands.add_parser("preset", help="manage a daily entry", allow_abbrev=False)
    operations = preset.add_subparsers(dest="operation", required=True)
    apply = operations.add_parser("apply", help="prepare or change an entry", allow_abbrev=False)
    remove = operations.add_parser("remove", help="disable and remove an entry", allow_abbrev=False)
    recover = operations.add_parser(
        "recover", help="reconcile an interrupted change", allow_abbrev=False
    )
    for command in (apply, remove, recover):
        command.add_argument("name", metavar="NAME")
        acceptance = command.add_mutually_exclusive_group()
        acceptance.add_argument(
            "--dry-run", action=_SingletonOption, nargs=0, const=True, default=False
        )
        acceptance.add_argument("--accept-plan", metavar="DIGEST", action=_SingletonOption)
        command.add_argument("--json", action=_SingletonOption, nargs=0, const=True, default=False)
    apply.add_argument("--revision", metavar="ID", action=_SingletonOption)
    apply.add_argument("--instance", metavar="ID", action=_SingletonOption)
    apply.add_argument("--source", metavar="DIR", action=_SingletonOption)
    apply.add_argument("--cwd", metavar="DIR", action=_SingletonOption)
    apply.add_argument("--approval", choices=("manual", "smart"), action=_SingletonOption)
    apply.add_argument("--review-model", metavar="ID", action=_SingletonOption)
    for command in (remove, recover):
        command.set_defaults(
            revision=None, instance=None, source=None, cwd=None, approval=None, review_model=None
        )
    init = commands.add_parser("init", help="create sheba.toml", allow_abbrev=False)
    grant = commands.add_parser("grant", help="manage a Git clone grant", allow_abbrev=False)
    grant_action = grant.add_mutually_exclusive_group()
    grant_action.add_argument("--scope", nargs="+", action="extend", metavar="ID")
    grant_action.add_argument("--revoke", action="store_true")
    export = commands.add_parser("export-bin", help="export host launchers", allow_abbrev=False)
    export.add_argument("--bin-dir", metavar="DIR")
    for flag in ("--dry-run", "--prune", "--force", "--include-unverified"):
        export.add_argument(flag, action="store_true")
    grant.add_argument("--cwd", "-C", metavar="DIR")
    init.add_argument("--cwd", metavar="DIR")
    for command in (init, grant, export):
        command.add_argument("--json", action="store_true")
    for name, help_text in _NATIVE_COMMANDS.items():
        command = commands.add_parser(name, help=help_text, allow_abbrev=False)
        command.add_argument("--host", choices=list(HostId))
        command.add_argument("--target", choices=NATIVE_TARGET_IDS)
        command.add_argument("--cwd", "-C", metavar="DIR")
        command.add_argument("--json", action="store_true")
        if name == "claim":
            command.add_argument("--accept-current", action="store_true")
        elif name == "sync":
            command.add_argument("--yes", action="store_true")
            command.add_argument("--profile", metavar="NAME")
            command.add_argument(
                "--prune-retired-tombstones",
                action="store_true",
                help="compact retired tombstones index-wide across all hosts and profiles. "
                "Restart old host processes first.",
            )

    native_import = commands.add_parser(
        "import", help="propose configuration from native settings", allow_abbrev=False
    )
    native_import.add_argument("--host", choices=list(HostId), type=HostId, action=_SingletonOption)
    import_mode = native_import.add_mutually_exclusive_group()
    import_mode.add_argument("--dry-run", action="store_true")
    import_mode.add_argument("--apply", action="store_true")
    bootstrap = commands.add_parser(
        "bootstrap", help="prepare Day-0 host launchers", allow_abbrev=False
    )
    bootstrap.add_argument(
        "host", nargs="?", type=HostId, choices=(HostId.PI, HostId.CODEX, HostId.AGY)
    )
    bootstrap.add_argument("--profile", choices=("clean", "daily"))
    bootstrap.add_argument("--instance", choices=("native", "managed"))
    bootstrap.add_argument("--instance-name", metavar="ID")
    bootstrap.add_argument("--model", metavar="ID")
    bootstrap.add_argument("--cwd", metavar="DIR")
    bootstrap.add_argument(
        "--with-guardrails",
        "--guardrails",
        dest="guardrails",
        nargs=0,
        const=True,
        default=False,
        action=_SingletonOption,
    )
    bootstrap.add_argument("--guardrails-source", metavar="DIR", action=_SingletonOption)
    bootstrap.add_argument(
        "--theme",
        choices=("lytmode", "mocha", "tide", "system"),
        action=_SingletonOption,
        help="initial dark terminal theme for managed Pi Daily",
    )
    bootstrap.add_argument("--dry-run", action="store_true")
    bootstrap.add_argument("--json", action="store_true")
    for command in (native_import, bootstrap):
        consent = command.add_mutually_exclusive_group()
        consent.add_argument("--yes", action="store_true")
        consent.add_argument("--accept-plan", metavar="DIGEST")
    native_import.add_argument("--json", action="store_true")
    model = commands.add_parser(
        "model", help="inspect models or edit project preferences", allow_abbrev=False
    )
    model_commands = model.add_subparsers(dest="model_command", required=True)
    for name in ("list", "status"):
        inspect = model_commands.add_parser(name, allow_abbrev=False)
        inspect.add_argument("--host", choices=list(HostId), type=HostId)
        inspect.add_argument("--cwd", metavar="DIR")
        inspect.add_argument("--json", action="store_true")
    model_set = model_commands.add_parser("set", allow_abbrev=False)
    model_set.add_argument("model")
    model_set.add_argument("--scope", choices=["project"], required=True)
    model_set.add_argument("--host", choices=list(HostId), type=HostId)
    model_set.add_argument("--cwd", metavar="DIR")
    model_set.add_argument("--json", action="store_true")
    mux = commands.add_parser("mux", help="use a terminal multiplexer", allow_abbrev=False)
    mux_commands = mux.add_subparsers(dest="mux_command", required=True)
    mux_status = mux_commands.add_parser("status", help="inspect the server", allow_abbrev=False)
    mux_open = mux_commands.add_parser("open", help="open a file in Neovim", allow_abbrev=False)
    mux_run = mux_commands.add_parser(
        "run",
        help="run a visible command",
        usage="%(prog)s [options] -- CMD [ARG ...]",
        allow_abbrev=False,
    )
    for command in (mux_status, mux_open, mux_run):
        command.add_argument("--backend", choices=list(MuxBackendId))
        command.add_argument("--cwd", "-C", metavar="DIR")
        command.add_argument("--json", action="store_true")
    for command in (mux_open, mux_run):
        mode = command.add_mutually_exclusive_group()
        mode.add_argument("--split", choices=list(MuxSplitDirection), type=MuxSplitDirection)
        mode.add_argument("--window", action="store_true")
        command.add_argument(
            "--size", type=int, choices=SPLIT_SIZE_RANGE, default=50, metavar="10..90"
        )
        command.add_argument("--title", metavar="TEXT")
        command.add_argument("--no-focus", action="store_true")
    mux_open.add_argument("file", metavar="FILE[:LINE[:COL]]")
    mux_run.add_argument("--wait", action="store_true")

    review = commands.add_parser("review", help="review a Git diff in Neovim", allow_abbrev=False)
    review.add_argument("range_or_path", nargs="?", metavar="RANGE_OR_PATH")
    review.add_argument("--base", metavar="REF")
    review.add_argument("--head", metavar="REF")
    review.add_argument("--path", action="append", nargs="+", metavar="RELPATH")
    review.add_argument("--focus", metavar="PATH[:LINE[:COL]]")
    review.add_argument("--annotations", metavar="FILE|-")
    review.add_argument("--target", choices=list(ReviewTargetMode), type=ReviewTargetMode)
    review.add_argument("--backend", choices=list(MuxBackendId))
    review.add_argument("--cwd", "-C", metavar="DIR")
    review.add_argument("--wait", action="store_true")
    review.add_argument("--json", action="store_true")

    completion = commands.add_parser(
        "completion", help="generate a static shell completion script", allow_abbrev=False
    )
    completion.add_argument("shell", choices=SHELLS)

    args = parser.parse_args(argv)
    if args.command in ("run", "check", "doctor"):
        from sheba.types import ID_RE

        if getattr(args, "_duplicate_singleton", False) or any(
            value is not None and not ID_RE.fullmatch(value)
            for value in (
                (args.profile, args.instance) if args.command == "run" else (args.instance,)
            )
        ):
            raise _invalid_arguments()
    if args.command == "run" and args.help:
        run.print_help()
        raise SystemExit(0)
    if args.command in ("import", "bootstrap"):
        if getattr(args, "_duplicate_singleton", False):
            raise _invalid_arguments()
        if args.dry_run and (args.yes or args.accept_plan is not None):
            raise _invalid_arguments()
        if args.accept_plan is not None:
            import re

            if not re.fullmatch(r"[0-9a-f]{64}", args.accept_plan):
                raise _invalid_arguments()
    if args.command == "import" and not (args.dry_run or args.apply):
        from sheba.types import InvalidInputError

        raise InvalidInputError(
            "sheba import requires --dry-run or --apply", code="import_mode_required"
        )
    if (
        args.command == "import"
        and args.apply
        and args.host not in (HostId.PI, HostId.CODEX, HostId.AGY)
    ):
        raise _invalid_arguments()
    if args.command == "bootstrap":
        from sheba.types import ID_RE

        if args.instance_name is not None and (
            args.instance == "native" or not ID_RE.fullmatch(args.instance_name)
        ):
            raise _invalid_arguments()
        if args.guardrails and (args.host not in (None, HostId.PI) or args.profile == "clean"):
            raise _invalid_arguments()
        if args.theme is not None and (
            args.host not in (None, HostId.PI)
            or args.profile == "clean"
            or args.instance == "native"
        ):
            raise _invalid_arguments()
        if args.guardrails_source is not None:
            if not args.guardrails or args.host not in (None, HostId.PI) or args.profile == "clean":
                raise _invalid_arguments()
            from sheba.pi_guardrails import validate_guardrails_source_arg

            validate_guardrails_source_arg(args.guardrails_source)
    if args.command == "preset" or getattr(args, "preset", None) is not None:
        _validate_preset_args(args)
    return args


def _validate_preset_args(args) -> None:
    from sheba.presets.store import digest, valid_id

    if getattr(args, "_duplicate_singleton", False):
        raise _invalid_arguments()
    if args.command != "preset":
        if not valid_id(args.preset) or any(
            value is not None
            for value in (args.host, args.profile, args.model, args.surface, args.instance)
        ):
            raise _invalid_arguments()
        return
    if (
        not valid_id(args.name)
        or any(
            value is not None and not valid_id(value)
            for value in (args.revision, args.instance, args.review_model)
        )
        or (args.accept_plan is not None and not digest(args.accept_plan))
        or (args.review_model is not None and args.approval != "smart")
        or args.source == ""
    ):
        raise _invalid_arguments()


def _cmd_run(args, host_args: list[str]) -> NoReturn:
    from sheba.shims import launch_host

    return launch_host(
        args.host,
        args.profile,
        host_args,
        _environment(),
        os.getcwd(),
        cli_instance_id=args.instance,
        public_selectors=True,
    )


def _cmd_launch(argv: list[str]) -> int:
    from sheba.types import ExitCode, HostId

    # Consume only leading shim options. Transport the remaining native argv intact.
    host = None
    options = {}
    index = 0
    while index < len(argv):
        option, equals, value = argv[index].partition("=")
        if option not in {"--host", "--profile", "--shim-dir"}:
            break
        index += 1
        if not equals:
            if index == len(argv):
                raise _invalid_arguments()
            value = argv[index]
            if value.startswith("-"):
                raise _invalid_arguments()
            index += 1
        if option == "--host":
            try:
                host = HostId(value)
            except ValueError:
                raise _invalid_arguments() from None
        else:
            options[option] = value
    if host is None:
        raise _invalid_arguments()
    if index < len(argv) and argv[index] == "--":
        index += 1

    from sheba.shims import launch_host

    launch_host(
        host,
        options.get("--profile"),
        argv[index:],
        _environment(),
        os.getcwd(),
        shim_dir=options.get("--shim-dir"),
    )
    return int(ExitCode.SUCCESS)


def _cmd_preset_launch(argv: list[str]) -> int:
    from sheba.presets.store import nonce, valid_id
    from sheba.types import ExitCode

    if (
        len(argv) < 5
        or argv[0] != "--name"
        or argv[2] != "--installation-id"
        or argv[4] != "--"
        or not valid_id(argv[1])
        or not nonce(argv[3])
    ):
        raise _invalid_arguments()

    from sheba.shims import launch_preset

    launch_preset(argv[1], argv[3], argv[5:], _environment(), os.getcwd())
    return int(ExitCode.SUCCESS)


def _resolve_cwd(cwd: str | None) -> str:
    from sheba.safeio import is_io_oserror, resolve_existing_dir
    from sheba.types import ExitCode, InvalidInputError, PathError

    if cwd is None:
        try:
            cwd = os.getcwd()
        except OSError as exc:
            if is_io_oserror(exc):
                raise PathError(
                    "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                ) from None
            raise InvalidInputError(
                "cwd must be an existing directory", code="invalid_cwd"
            ) from None
    return resolve_existing_dir(cwd)


def _resolve_mux_review_cwd(cwd: str | None) -> str:
    from sheba.safeio import reject_protected_path
    from sheba.types import InvalidInputError

    if cwd is not None:
        parts = cwd.split("/")
        # Check the raw components too, before abspath can remove them.
        reject_protected_path(cwd, *parts)
        if ".." in parts:
            raise InvalidInputError("cwd cannot contain a parent component", code="invalid_cwd")
    return _resolve_cwd(cwd)


def _environment() -> dict[str, str]:
    return dict(os.environ)


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate evidence key")
    return result


def _reject_constant(_value: str) -> None:
    raise ValueError("non-finite JSON constant")


def _is_valid_utf8_str(value: str) -> bool:
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return False
    return True


def _valid_evidence_label(value: object) -> bool:
    return isinstance(value, str) and "\0" not in value and _is_valid_utf8_str(value)


def _valid_resource_evidence(value: object) -> bool:
    from sheba.safeio import contains_secret_component
    from sheba.types import ID_RE, CapabilityState, ResourceKind

    return (
        isinstance(value, dict)
        and value.keys() == _RESOURCE_EVIDENCE_KEYS
        and isinstance(value["kind"], str)
        and value["kind"] in ResourceKind
        and isinstance(value["id"], str)
        and ID_RE.fullmatch(value["id"]) is not None
        and not contains_secret_component(value["id"])
        and all(
            isinstance(value[key], str) and value[key] in CapabilityState
            for key in _RESOURCE_OBSERVATIONS
        )
    )


def _is_nonblocking_stream(stream: object) -> bool:
    from sheba.safeio import is_nonblocking_stream

    return is_nonblocking_stream(stream)


def _read_evidence(source: str | None) -> dict | None:
    if source is None:
        return None
    from sheba.types import (
        VALID_TRUST_STATUSES,
        VALID_UNMET_REASONS,
        ExitCode,
        HostId,
        InvalidInputError,
        PathError,
    )

    if source != "-":
        raise InvalidInputError("unsupported evidence source", code="invalid_evidence")
    import json
    import stat

    from sheba.safeio import (
        is_io_oserror,
        path_from_utf8_surrogateescape,
        realpath_preserving_io,
    )

    raw_bytes: bytes | None = None
    raw_text: str | None = None
    if sys.stdin is None:
        raise PathError("failed to read evidence stream", exit_code=ExitCode.IO_OR_CORRUPT_STATE)
    try:
        stdin_buffer = getattr(sys.stdin, "buffer", None)
        if stdin_buffer is not None:
            if _is_nonblocking_stream(stdin_buffer):
                byte_chunks: list[bytes] = []
                while True:
                    chunk = stdin_buffer.read()
                    if chunk is None:
                        raise PathError(
                            "failed to read evidence stream",
                            exit_code=ExitCode.IO_OR_CORRUPT_STATE,
                        )
                    if not chunk:
                        break
                    byte_chunks.append(chunk)
                raw_bytes = b"".join(byte_chunks)
            else:
                raw_bytes = stdin_buffer.read()
        elif _is_nonblocking_stream(sys.stdin):
            text_chunks: list[str] = []
            while True:
                text_chunk = sys.stdin.read()
                if text_chunk is None:
                    raise PathError(
                        "failed to read evidence stream",
                        exit_code=ExitCode.IO_OR_CORRUPT_STATE,
                    )
                if not text_chunk:
                    break
                text_chunks.append(text_chunk)
            raw_text = "".join(text_chunks)
        else:
            raw_text = sys.stdin.read()
    except UnicodeDecodeError:
        raise InvalidInputError("invalid evidence UTF-8", code="invalid_evidence") from None
    except (OSError, ValueError):
        raise PathError(
            "failed to read evidence stream", exit_code=ExitCode.IO_OR_CORRUPT_STATE
        ) from None

    if raw_bytes is None and raw_text is None:
        raise PathError("failed to read evidence stream", exit_code=ExitCode.IO_OR_CORRUPT_STATE)

    if raw_bytes is not None:
        try:
            raw_text = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise InvalidInputError("invalid evidence UTF-8", code="invalid_evidence") from None
    assert raw_text is not None
    if not _is_valid_utf8_str(raw_text):
        raise InvalidInputError("invalid evidence UTF-8", code="invalid_evidence")

    try:
        evidence = json.loads(
            raw_text, object_pairs_hook=_unique_object, parse_constant=_reject_constant
        )
    except (ValueError, RecursionError):
        raise InvalidInputError("invalid evidence JSON", code="invalid_evidence") from None

    if not isinstance(evidence, dict) or not (
        _EVIDENCE_REQUIRED <= evidence.keys() <= _EVIDENCE_ALLOWED
    ):
        raise InvalidInputError("invalid evidence fields", code="invalid_evidence")

    session_id = evidence["session_id"]
    cwd = evidence["cwd"]
    provider = evidence["provider"]
    model = evidence["model"]
    trust = evidence.get("trust_status", "unknown")
    supported = evidence.get("capability_supported", True)
    reason = evidence.get("unmet_reason")
    resources = evidence.get("resources", [])
    if (
        type(evidence["schema_version"]) is not int
        or evidence["schema_version"] != 1
        or not isinstance(evidence["host"], str)
        or evidence["host"] not in HostId
        or not _valid_evidence_label(evidence["entry"])
        or not _valid_evidence_label(session_id)
        or len(session_id) == 0
        or not isinstance(cwd, str)
        or not cwd.startswith("/")
        or "\0" in cwd
        or not _is_valid_utf8_str(cwd)
        or any(
            value is not None and not _valid_evidence_label(value) for value in (provider, model)
        )
        or type(evidence.get("explicit_cli_override", False)) is not bool
        or not isinstance(trust, str)
        or trust not in VALID_TRUST_STATUSES
        or type(supported) is not bool
        or not isinstance(resources, list)
        or not all(_valid_resource_evidence(item) for item in resources)
        or (supported and "unmet_reason" in evidence)
        or (
            reason is not None
            and (not isinstance(reason, str) or reason not in VALID_UNMET_REASONS)
        )
    ):
        raise InvalidInputError("invalid evidence fields", code="invalid_evidence")

    fs_cwd = path_from_utf8_surrogateescape(cwd)
    try:
        try:
            info = os.stat(fs_cwd)
        except OSError as exc:
            if is_io_oserror(exc):
                raise PathError(
                    "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                ) from None
            # Unresolvable or non-traversable paths (e.g. gone/.., file/..) cannot match a cwd.
            evidence["cwd"] = None
            return evidence
        if not stat.S_ISDIR(info.st_mode):
            evidence["cwd"] = None
            return evidence
        evidence["cwd"] = realpath_preserving_io(fs_cwd, strict=True)
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        evidence["cwd"] = None
        return evidence
    except ValueError:
        raise InvalidInputError("invalid evidence fields", code="invalid_evidence") from None
    return evidence


def _runtime_readout(
    evidence: dict | None,
    *,
    entry: str,
    host: HostId,
    cwd: str,
    has_declared: bool,
    expected_provider: str | None,
    expected_model: str | None,
    visible_resources: set[tuple[ResourceKind, str]],
    redact_label: Callable[[str], str],
) -> tuple[dict[str, object], str | None]:
    from sheba.provenance import redact_launcher_label, redact_path
    from sheba.safeio import path_to_utf8_surrogateescape
    from sheba.types import CapabilityState

    blocker = None
    if evidence is not None and (evidence["entry"], evidence["host"], evidence["cwd"]) != (
        entry,
        host,
        cwd,
    ):
        blocker = "evidence_mismatch: entry, host, or cwd differs from the checked target"
        evidence = None

    readout = evidence or {}
    provider, model = readout.get("provider"), readout.get("model")
    missing = []
    if evidence is None:
        status = CapabilityState.UNVERIFIED
        missing = ["session_bound_host_readout"]
    elif not evidence.get("capability_supported", True):
        status = CapabilityState.UNMET
        blocker = evidence.get("unmet_reason")
    elif provider is None or model is None:
        status = CapabilityState.UNVERIFIED
        missing = [f"observed_{key}" for key in ("provider", "model") if evidence[key] is None]
    elif has_declared and (provider, model) != (expected_provider, expected_model):
        status = CapabilityState.FAILED
    else:
        status = CapabilityState.PASSED

    session_id = readout.get("session_id")
    observed_cwd = readout.get("cwd")
    return {
        "status": status,
        "evidence_received": evidence is not None,
        "session_id": redact_label(redact_launcher_label(session_id))
        if session_id is not None
        else None,
        "cwd": (
            redact_label(redact_path(path_to_utf8_surrogateescape(observed_cwd)))
            if observed_cwd is not None
            else None
        ),
        "provider": redact_label(redact_launcher_label(provider)) if provider is not None else None,
        "model": redact_label(redact_launcher_label(model)) if model is not None else None,
        "resources": [
            {**item, "id": redact_label(redact_launcher_label(item["id"]))}
            for item in readout.get("resources", [])
            if (item["kind"], item["id"]) in visible_resources
        ],
        "evidence_source": "stdin" if evidence is not None else None,
        "missing": missing,
        "candidate_causes": (
            ["trust_gate", "explicit_cli_override", "cwd_or_instance_mismatch"]
            if status is CapabilityState.UNVERIFIED
            else []
        ),
    }, blocker


def _declared_report(
    resolution: EffectiveResolution,
    config: LoadedConfig,
    visible_resources: set[tuple[ResourceKind, str]],
    redact_label: Callable[[str], str] = str,
) -> dict[str, object]:
    from sheba.policy import effective_visibility, resource_key_for_scope
    from sheba.provenance import provenance_source, redact_report_identifier, redact_scoped_label

    model, provider, grant = resolution.model, resolution.provider, resolution.grant
    visibility = effective_visibility(resolution, config)

    def scope_visible(scope: str) -> bool:
        key = resource_key_for_scope(scope, config)
        return key is None or key in visible_resources

    provenance = {}
    for index, (key, field) in enumerate(resolution.provenance.items(), start=1):
        resource_key = resource_key_for_scope(key, config)
        if resource_key is not None and resource_key not in visible_resources:
            continue
        value: object = field.value
        if isinstance(value, str):
            value = redact_label(redact_report_identifier(value))
        elif isinstance(value, (list, tuple)):
            value = [
                redact_label(redact_report_identifier(item)) if isinstance(item, str) else item
                for item in value
            ]
        label = redact_label(redact_scoped_label(key))
        source = provenance_source(field)
        if resource_key is None:
            source.pop("source_field")
        provenance[key if label == key else f"{label}:{index}"] = {
            "value": value,
            **source,
        }

    return {
        "provider": redact_report_identifier(provider.id) if provider is not None else None,
        "model": redact_report_identifier(model.id) if model is not None else None,
        "visibility": visibility.value if visibility is not None else None,
        "grant": (
            {
                "clone_id": grant.clone_id,
                "scopes": [
                    redact_label(redact_scoped_label(scope))
                    for scope in grant.scopes
                    if scope_visible(scope)
                ],
                "granted_at": grant.granted_at,
            }
            if grant is not None
            else None
        ),
        "plugins_enabled": [
            redact_label(redact_report_identifier(plugin.id))
            for plugin in resolution.plugins_enabled
        ],
        "plugins_disabled": [
            redact_label(redact_report_identifier(plugin.id))
            for plugin in resolution.plugins_disabled
        ],
        "provenance": provenance,
    }


def _resource_report(
    visible: tuple[ResourceDeclaration, ...],
    resolution: EffectiveResolution,
    capability: HostAdapterCapability,
    version: str | None,
    redact_label: Callable[[str], str],
    *,
    suppressed_keys: Collection[tuple[ResourceKind, str]] = (),
    component_blockers: dict[str, str] | None = None,
) -> dict[str, object]:
    from dataclasses import asdict

    from sheba.provenance import provenance_source, redact_path, redact_report_identifier
    from sheba.resources.collect import collect_rule, collect_skill, sum_footprints
    from sheba.types import (
        CapabilityState,
        HostId,
        McpResource,
        MissingBindingError,
        ResourceFootprint,
        RuleResource,
        SkillResource,
    )

    catalog, effective, footprints = [], [], []
    context = resolution.surface_context
    entry_mode = (
        (context.entry_mode or resolution.subcommand) if context is not None else "standalone"
    )
    active_keys = {
        (item.kind, item.id)
        for item in (
            *resolution.skills_enabled,
            *resolution.mcps_enabled,
            *resolution.rules_enabled,
        )
    }
    for item in sorted(visible, key=lambda item: (item.kind, item.id)):
        key = (item.kind, item.id)
        scope = f"{item.kind}:{item.id}"
        excluded = key in suppressed_keys
        active = key in active_keys and not excluded
        preference = resolution.provenance.get(scope)
        activation = provenance_source(preference) if active and preference is not None else None
        wire_footprint: dict[str, object] | None
        try:
            if excluded:
                wire_footprint = None
            elif isinstance(item, SkillResource):
                snapshot = collect_skill(item)
                amounts = ResourceFootprint(
                    skill_index_bytes=snapshot.skill_index_bytes,
                    skill_body_bytes=snapshot.skill_body_bytes,
                )
                wire_footprint = {
                    "skill_index_bytes": amounts.skill_index_bytes,
                    "skill_body_bytes": amounts.skill_body_bytes,
                    "license_files": [
                        redact_label(redact_path(path)) for path in snapshot.license_files
                    ],
                }
            elif isinstance(item, RuleResource):
                amounts = ResourceFootprint(rule_bytes=len(collect_rule(item)))
                wire_footprint = {"rule_bytes": amounts.rule_bytes}
            else:
                amounts = ResourceFootprint()
                wire_footprint = {"mcp_schema_bytes": amounts.mcp_schema_bytes}
        except FileNotFoundError:
            if active:
                raise MissingBindingError(
                    "selected resource asset is missing", code="missing_resource_asset"
                ) from None
            wire_footprint = None

        entry = {
            "kind": item.kind,
            "id": redact_label(redact_report_identifier(item.id)),
            "source_layer": item.source_layer,
            "visibility": item.visibility,
            "activation_source": activation,
            "footprint": wire_footprint,
        }
        catalog.append(
            entry
            | {
                "enabled_by_default": item.enabled_by_default,
                "hosts": list(item.hosts or tuple(HostId)),
                "host_eligible": not item.hosts or resolution.host in item.hosts,
                "active": active,
            }
        )
        if active:
            state = (
                capability.mcp_transport_state(version, entry_mode, item.transport)
                if isinstance(item, McpResource)
                else capability.resource_state(version, entry_mode, item.kind)
            )
            effective.append(entry | {"host_capability": state})
            footprints.append(amounts)
            if component_blockers is not None and state is not CapabilityState.PASSED:
                component_blockers[scope] = (
                    "resource_capability_unmet"
                    if state is CapabilityState.UNMET
                    else "resource_projection_unverified"
                )
    return {
        "catalog": catalog,
        "effective": effective,
        "effective_footprint": asdict(sum_footprints(footprints)),
    }


def _next_action_executable(env: dict[str, str]) -> tuple[str, bool]:
    """Return the executable token for next_action and whether its path was secret-shaped."""
    from sheba.safeio import (
        find_executable_in_path,
        is_executable_file,
        path_to_utf8_surrogateescape,
        redact_secret_path,
    )
    from sheba.shim_state import find_installed_sheba_bin, resolve_console_executable

    def _same_executable(left: str, right: str) -> bool:
        try:
            left_resolved = resolve_console_executable(left)
            right_resolved = resolve_console_executable(right)
            return (
                left_resolved is not None
                and left_resolved == right_resolved
                and os.path.samefile(left, right)
            )
        except OSError:
            return False

    raw_path = env.get("PATH", "")
    path_entry_is_abs: bool | None = None
    first_path_bin: str | None = None
    saw_relative = False
    for entry in raw_path.split(os.pathsep):
        if not os.path.isabs(entry):
            saw_relative = True
        directory = entry or "."
        candidate = os.path.join(directory, "sheba")
        if not is_executable_file(candidate):
            continue
        path_entry_is_abs = os.path.isabs(entry)
        first_path_bin = candidate
        break

    invoked = sys.argv[0] if sys.argv else ""
    invoked_is_sheba = bool(
        invoked and os.path.basename(invoked) == "sheba" and is_executable_file(invoked)
    )
    active_sheba = invoked if invoked_is_sheba else find_installed_sheba_bin(env)
    if (
        not saw_relative
        and path_entry_is_abs is True
        and first_path_bin is not None
        and not (active_sheba is not None and not _same_executable(active_sheba, first_path_bin))
    ):
        return "sheba", False

    resolved: str | None = None
    if active_sheba is not None:
        resolved = os.path.abspath(active_sheba)
    elif first_path_bin is not None:
        resolved = os.path.abspath(first_path_bin)
    elif (found := find_executable_in_path("sheba", raw_path)) is not None:
        resolved = os.path.abspath(found)

    if resolved is None:
        return "sheba", False
    canonical = path_to_utf8_surrogateescape(resolved)
    if redact_secret_path(canonical) != canonical:
        return "sheba", True
    return canonical, False


def _projected_generations(
    env: dict[str, str],
    resolution: EffectiveResolution,
    scope_dir: str,
    visible_keys: set[tuple[ResourceKind, str]],
) -> list[dict[str, object]]:
    from sheba.resources.projections import (
        authorized_projection_items,
        live_projection_complete_readonly,
        load_projection_index_readonly,
        worktree_key,
    )
    from sheba.safeio import redact_host_version, resolve_state_dir
    from sheba.types import ProjectionGenerationState, ProjectionNamespaceKind

    state_dir = resolve_state_dir(env)
    index = load_projection_index_readonly(state_dir)
    if index is None:
        return []
    scope_key = worktree_key(scope_dir)
    grant = resolution.grant
    grants = {grant.clone_id: grant} if grant is not None else {}
    return [
        {
            "generation": gen.generation,
            "state": gen.state,
            "namespace_kind": gen.namespace_kind,
            "host": gen.host,
            "host_version": redact_host_version(gen.host_version),
            "worktree_key": gen.worktree_key,
            "profile_key": gen.profile_key,
            "entry_mode": gen.entry_mode,
            "selection_digest": gen.selection_digest,
            "host_writable_native": gen.host_writable_native,
        }
        for gen in index.generations
        if gen.state is ProjectionGenerationState.LIVE
        and gen.host is resolution.host
        and (gen.namespace_kind is ProjectionNamespaceKind.PUBLIC or gen.worktree_key == scope_key)
        and authorized_projection_items(gen, grants) == gen.items
        and all((item.kind, item.id) in visible_keys for item in gen.items)
        and live_projection_complete_readonly(state_dir, gen)
    ]


def _verify_configured_mux_sockets_readonly(
    loaded_config: LoadedConfig | None, env: Mapping[str, str]
) -> None:
    if loaded_config is None or loaded_config.machine_config is None:
        return
    mux_cfg = loaded_config.machine_config.mux
    if mux_cfg is None:
        return
    from sheba.safeio import resolve_named_tmux_socket_path, verify_local_unix_socket
    from sheba.types import ExitCode, HostUnavailableError, InvalidInputError, PathError

    def _check_one(path: str, policy: Literal["rex", "tmux_named", "tmux_explicit"]) -> None:
        try:
            verify_local_unix_socket(path, policy=policy)
        except HostUnavailableError:
            # A stopped mux server is valid during `sheba check`/`sheba doctor`.
            return
        except PathError as exc:
            if exc.exit_code == ExitCode.INVALID_INPUT_OR_SECURITY:
                raise InvalidInputError(
                    "unsafe configured mux socket path", code="unsafe_mux_socket"
                ) from None
            raise

    if mux_cfg.rex is not None and mux_cfg.rex.socket is not None:
        _check_one(mux_cfg.rex.socket, "rex")
    if mux_cfg.tmux is not None:
        if mux_cfg.tmux.socket is not None:
            _check_one(mux_cfg.tmux.socket, "tmux_explicit")
        elif mux_cfg.tmux.socket_name is not None:
            named_path = resolve_named_tmux_socket_path(mux_cfg.tmux.socket_name, env, os.getcwd())
            _check_one(named_path, "tmux_named")


def _check(args) -> dict:
    import re
    from shlex import join, quote

    from sheba.hosts import get_adapter
    from sheba.inspection import (
        launch_preview_report,
        observe_host,
        resolve_check_inspection,
        surface_suppressed_resources,
    )
    from sheba.pi_daily import (
        PI_FOOTER_NERD_FONT_ENV,
        PiDailyPlan,
        verify_pi_daily_enhancement_capability,
    )
    from sheba.pi_guardrails import (
        GUARDRAILS_FORCED_LOADER_ENV_KEYS,
        guardrails_loader_env_matches,
    )
    from sheba.policy import unauthorized_host_plugins, visible_resources
    from sheba.provenance import (
        redact_launcher_label,
        redact_private_error_code,
        redact_report_identifier,
    )
    from sheba.provenance import (
        redact_path as redact_provenance_path,
    )
    from sheba.resources import bundled_skills
    from sheba.resources.projections import mcp_credential_requirement
    from sheba.safeio import (
        is_host_env_value_usable,
        path_to_utf8_surrogateescape,
        redact_env_var_name,
        redact_host_version,
        redact_secret_component,
        redact_secret_path,
        resolve_state_dir,
    )
    from sheba.shim_state import (
        find_looping_path,
        find_unsearchable_ancestor,
        inspect_shim_status_with_issue_readonly,
        inspect_sibling_shim_conflicts_with_state_readonly,
        inspect_unsearchable_recorded_shim_dirs_readonly,
    )
    from sheba.state import BaselineEvaluation, evaluate_baseline_readonly, load_ledger_readonly
    from sheba.types import (
        HOST_ENTRY_MODES,
        ID_RE,
        CapabilityState,
        ConflictOrDeniedError,
        HostId,
        HostUnavailableError,
        InvalidInputError,
        McpTransport,
        ResourceKind,
    )

    cwd = _resolve_cwd(args.cwd)
    if args.profile is not None and not ID_RE.fullmatch(args.profile):
        raise InvalidInputError("invalid profile name", code="invalid_profile")
    evidence = _read_evidence(args.evidence)

    env = _environment()
    loaded_config, resolution, worktree, parsed = resolve_check_inspection(
        cwd,
        env,
        host=HostId(args.host) if args.host is not None else None,
        profile=args.profile,
        model=args.model,
        instance=args.instance,
        surface=args.surface,
        validate_config=_verify_configured_mux_sockets_readonly,
    )
    worktree_root = worktree[0].worktree_root if worktree is not None else None
    host = resolution.host
    selected_profile = resolution.profile
    provider = resolution.provider
    model = resolution.model
    verified_worktree = (
        worktree_root if worktree is not None and worktree[0].reverse_gitdir_valid else None
    )
    if loaded_config is not None:
        visible = visible_resources(loaded_config, resolution, worktree_root=verified_worktree)
        visible_keys = {(item.kind, item.id) for item in visible}
        hidden_ids = {
            item.id
            for group in (loaded_config.skills, loaded_config.mcps, loaded_config.rules)
            for item in group.values()
        } - {item.id for item in visible}
    else:
        visible = tuple(bundled_skills().values())
        visible_keys = {(item.kind, item.id) for item in visible}
        hidden_ids = set()

    private_labels = set(hidden_ids)
    private_labels.update(
        plugin.id for plugin in unauthorized_host_plugins(loaded_config, resolution)
    )
    if loaded_config is not None:
        for profile in loaded_config.profiles.values():
            if redact_report_identifier(profile.name) != profile.name:
                private_labels.add(profile.name)
                if profile.name in profile.shim_name:
                    private_labels.add(profile.shim_name)
            if redact_launcher_label(profile.shim_name) != profile.shim_name:
                private_labels.add(profile.shim_name)

    def redact_label(label: str) -> str:
        if private_labels:
            label = re.sub(
                r"[A-Za-z0-9._-]+",
                lambda match: "<redacted>" if match[0] in private_labels else match[0],
                label,
            )
        return redact_secret_component(label)

    def redact_launcher(name: str) -> str:
        redacted = redact_launcher_label(name)
        if redacted != name:
            return redacted
        return redact_label(name)

    def redact_path(path: str) -> str:
        return redact_label(redact_provenance_path(path))

    declared = (
        _declared_report(resolution, loaded_config, visible_keys, redact_label)
        if loaded_config is not None
        else None
    )
    shim_entry = (
        selected_profile.shim_name if selected_profile is not None else f"sheba-{host.value}"
    )
    raw_entry = path_to_utf8_surrogateescape(args.entry) if args.entry is not None else None
    entry = raw_entry if raw_entry is not None else shim_entry
    adapter = get_adapter(host)
    capability = adapter.capability()
    filtered_env = {
        key: value for key, value in env.items() if key not in resolution.filtered_only_env
    }
    observation = observe_host(adapter, cwd, filtered_env, loaded_config, resolution, parsed=parsed)
    ledger = load_ledger_readonly(resolve_state_dir(env))
    target_relpath = observation.observed_target_relpath
    if target_relpath is None:
        target_relpath = next(iter(capability.write_targets), None)

    baseline = BaselineEvaluation(baseline_status="missing", drifted=False, has_pending=False)
    if not resolution.public_only and worktree is not None and target_relpath is not None:
        identity, git_dir = worktree
        baseline = evaluate_baseline_readonly(
            ledger,
            worktree_root=identity.worktree_root,
            git_dir=git_dir,
            relative_path=target_relpath,
            observed_fields=observation.observed_managed_fields,
            observed_exists=observation.observed_target_relpath is not None,
            observed_dev=observation.observed_target_dev,
            observed_ino=observation.observed_target_ino,
            observed_unreadable=observation.observed_target_unreadable,
        )

    effective_providers = {provider.id: provider} if provider is not None else {}
    native_providers = ()
    native_env_vars: tuple[tuple[str, bool], ...] = ()
    native_startup_env: tuple[tuple[str, str], ...] = ()
    native_extra_scrub: frozenset[str] = frozenset()
    native_readiness = None
    native_blockers = observation.blockers
    if (readiness_fn := getattr(adapter, "effective_native_readiness_readonly", None)) is not None:
        native_readiness = readiness_fn(cwd, filtered_env, loaded_config, resolution, parsed)
        native_providers = native_readiness.providers
        native_env_vars = native_readiness.native_env_vars
        native_startup_env = native_readiness.startup_env_updates
        native_extra_scrub = native_readiness.extra_scrub_vars
        native_blockers += native_readiness.blockers
    elif (
        effective_fn := getattr(adapter, "effective_native_providers_readonly", None)
    ) is not None:
        native_providers = effective_fn(cwd, env, loaded_config, resolution)
    for route in native_providers:
        effective_providers.setdefault(route.id, route)

    version = observation.host_binary_version
    suppressed_keys = surface_suppressed_resources(visible, loaded_config, resolution)
    component_blockers: dict[str, str] = {}
    resource_report = _resource_report(
        visible,
        resolution,
        capability,
        version,
        redact_label,
        suppressed_keys=suppressed_keys,
        component_blockers=component_blockers,
    )
    blockers = [
        redact_private_error_code(
            redact_label(redact_secret_path(path_to_utf8_surrogateescape(blocker)))
        )
        for blocker in native_blockers
    ]
    blockers.extend(
        decision.reason for decision in resolution.surface_decisions if decision.action == "blocked"
    )
    blockers.extend(component_blockers.values())
    if baseline.has_pending:
        blockers.append("unresolved_pending_transaction")
    runtime, evidence_blocker = _runtime_readout(
        evidence,
        entry=entry,
        host=host,
        cwd=cwd,
        has_declared=declared is not None,
        expected_provider=provider.id if provider is not None else None,
        expected_model=(resolution.remote_model_id or model.id) if model is not None else None,
        visible_resources=visible_keys - suppressed_keys,
        redact_label=redact_label,
    )
    if args.surface is not None or args.instance is not None:
        runtime["surface_verified"] = False
    if evidence_blocker is not None:
        blockers.append(evidence_blocker)
    if runtime["status"] is CapabilityState.FAILED:
        blockers.append("runtime_mismatch")
    if observation.host_binary_status == "missing":
        blockers.append("missing_host_binary")
    accepted_versions = capability.accepted_launch_versions
    if (
        host is HostId.CODEX
        and accepted_versions
        and observation.host_binary_status == "available"
        and observation.host_binary_version not in accepted_versions
    ):
        blockers.append("unsupported_codex_backend")

    provider_url_missing = any(
        route.protocol in ("openai-compatible", "anthropic-messages") and not route.base_url
        for route in effective_providers.values()
    )
    if provider_url_missing:
        blockers.append("missing_provider_url")

    scrubbed = resolution.env_vars_to_scrub | native_extra_scrub | resolution.filtered_only_env
    pi_injected_env_keys = GUARDRAILS_FORCED_LOADER_ENV_KEYS | {PI_FOOTER_NERD_FONT_ENV}
    injected_env_vars = {
        key for key, _ in native_startup_env if host is HostId.PI and key in pi_injected_env_keys
    }
    effective_env = dict(env)
    for key, value in native_startup_env:
        effective_env[key] = value
    for key in scrubbed:
        effective_env.pop(key, None)
    effective_env["SHEBA_SHIM_DEPTH"] = "1"
    pi_daily = native_readiness.pi_daily if native_readiness is not None else None
    is_pi_assistant = bool(host is HostId.PI and parsed.pi_assistant)
    pi_enhancement_blocker = None
    if is_pi_assistant and isinstance(pi_daily, PiDailyPlan) and pi_daily.has_enhancements:
        project_resources = (
            *resolution.skills_enabled,
            *resolution.mcps_enabled,
            *resolution.rules_enabled,
        )
        if project_resources:
            # Launch stops at the first capability failure in projection order.
            for resource in project_resources:
                pi_enhancement_blocker = component_blockers.get(f"{resource.kind}:{resource.id}")
                if pi_enhancement_blocker is not None:
                    break
        else:
            context = resolution.surface_context
            assert context is not None and context.entry_mode is not None
            try:
                verify_pi_daily_enhancement_capability(capability, version, context.entry_mode)
            except (ConflictOrDeniedError, HostUnavailableError) as exc:
                pi_enhancement_blocker = exc.code
                blockers.append(exc.code)
    if (
        host is HostId.PI
        and isinstance(pi_daily, PiDailyPlan)
        and pi_daily.guardrails
        and not guardrails_loader_env_matches(effective_env)
    ):
        component_blockers["pi.guardrails"] = "env_scrub_violation"
        blockers.append("env_scrub_violation")

    def _env_present(name: str) -> bool:
        if not name or name in scrubbed or name in injected_env_vars:
            return False
        return is_host_env_value_usable(host, effective_env.get(name))

    env_vars: dict[str, bool] = {}
    for route in effective_providers.values():
        env_var = route.env_var
        present = _env_present(env_var) if env_var else False
        if env_var:
            display_name = redact_env_var_name(env_var)
            env_vars[display_name] = env_vars.get(display_name, True) and present
        if route.auth_kind == "api-key" and (not env_var or not present):
            blockers.append(
                f"missing_env_var:{redact_env_var_name(env_var)}" if env_var else "missing_env_var"
            )
    required_names = {name for name, required in native_env_vars if required}
    required_names.update(
        route.env_var
        for route in effective_providers.values()
        if route.env_var and route.auth_kind == "api-key"
    )
    required_display = {redact_env_var_name(name) for name in required_names}
    candidate_display = set()
    for env_var, required in native_env_vars:
        if not env_var:
            continue
        present = _env_present(env_var)
        display_name = redact_env_var_name(env_var)
        env_vars[display_name] = env_vars.get(display_name, True) and present
        if env_var not in required_names:
            candidate_display.add(display_name)
        if required and not present:
            blockers.append(f"missing_env_var:{display_name}")

    if loaded_config is not None:
        for mcp in resolution.mcps_enabled:
            scope = f"mcp:{mcp.id}"
            if scope in component_blockers:
                continue
            required, name = mcp_credential_requirement(mcp, loaded_config)
            if not required:
                continue
            present = bool(
                name and name in env and name not in injected_env_vars and effective_env.get(name)
            )
            blocker = "missing_env_var"
            if name:
                display_name = redact_env_var_name(name)
                env_vars[display_name] = env_vars.get(display_name, True) and present
                required_display.add(display_name)
                blocker = f"missing_env_var:{display_name}"
            if not present:
                component_blockers[scope] = blocker
                blockers.append(blocker)
    launch_report = launch_preview_report(
        resolution,
        redact_label,
        component_blockers,
        pi_daily=pi_daily,
        is_pi_assistant=is_pi_assistant,
        pi_enhancement_blocker=pi_enhancement_blocker,
        blockers=blockers,
    )

    shim, shim_issue = inspect_shim_status_with_issue_readonly(
        env, loaded_config, host=host, profile=selected_profile
    )
    raw_shim_path = shim["path"]
    active_bin_dir = os.path.dirname(raw_shim_path)
    shim["path"] = redact_path(path_to_utf8_surrogateescape(raw_shim_path))
    extra_unsearchable_dirs = [
        item
        for item in inspect_unsearchable_recorded_shim_dirs_readonly(env, loaded_config)
        if not (shim["status"] == "conflict" and item.directory == active_bin_dir)
    ]
    if (
        shim["status"] == "conflict" or extra_unsearchable_dirs
    ) and "shim_conflict" not in blockers:
        blockers.append("shim_conflict")

    sheba_exe, sheba_exe_redacted = _next_action_executable(env)
    sheba_exe_redacted = sheba_exe_redacted or redact_label(sheba_exe) != sheba_exe
    evidence_action = False
    bin_dir_repair_mode: str | None = None
    bin_dir_unsafe = False
    shim_entry_issue: str | None = None
    repair_extra_unsearchable = False
    if baseline.has_pending:
        action = [sheba_exe, "recover"]
        description = "reconcile the pending native write transaction"
    elif (
        shim["status"] == "current"
        and not blockers
        and runtime["status"] is CapabilityState.UNVERIFIED
        and evidence is None
    ):
        action = [sheba_exe, "check"]
        evidence_action = True
        description = "verify runtime selection"
    elif shim["status"] == "conflict":
        repair_modes = {
            "bin_dir_mode": "0700",
            "bin_dir_special_mode": "00700",
            "bin_dir_writable": "go-w",
            "bin_dir_unwritable": "u+rwx",
            "bin_dir_custom_mode": "u+rwx,go-w",
        }
        if shim_issue in repair_modes:
            action = [sheba_exe, "export-bin"]
            bin_dir_repair_mode = repair_modes[shim_issue]
            description = "repair export directory permissions and generate host launcher shims"
        elif shim_issue == "bin_dir_unsafe":
            action = [sheba_exe, "export-bin"]
            bin_dir_unsafe = True
            description = "generate host launcher shims after replacing the unsafe export directory"
        elif shim_issue in ("shim_entry_dir", "shim_entry_unsafe"):
            action = [sheba_exe, "export-bin"]
            shim_entry_issue = shim_issue
            description = "generate host launcher shims"
        else:
            action = [sheba_exe, "export-bin", "--force"]
            description = "replace the conflicting host launcher shim"
    elif extra_unsearchable_dirs:
        action = [sheba_exe, "check"]
        repair_extra_unsearchable = True
        description = "re-verify host binary and launcher identity"
    elif host is not HostId.DSH and (
        loaded_config is None
        or (loaded_config.global_config is None and loaded_config.machine_config is None)
    ):
        action = [sheba_exe, "bootstrap", host.value]
        description = "prepare host configuration and launchers"
    elif shim["status"] in ("missing", "stale"):
        action = [sheba_exe, "export-bin"]
        description = "generate host launcher shims"
    else:
        action = [sheba_exe, "check", "--json"]
        description = "re-verify host configuration state"

    include_unverified = host is HostId.DSH
    if action[1] == "export-bin" and include_unverified:
        action.append("--include-unverified")
    sibling_conflicts: list[tuple[str, str | None]] = []
    sibling_conflicts_uninspectable = False
    if action[1] in ("export-bin", "bootstrap") and not bin_dir_unsafe:
        sibling_conflicts, sibling_conflicts_uninspectable = (
            inspect_sibling_shim_conflicts_with_state_readonly(
                env,
                loaded_config,
                exclude_name=None if bin_dir_repair_mode is not None else shim["name"],
                allow_repairable_mode=bin_dir_repair_mode is not None,
                include_unverified=include_unverified,
                include_starters=action[1] == "bootstrap",
            )
        )

    if action[1] == "bootstrap" and (sibling_conflicts or sibling_conflicts_uninspectable):
        action = [sheba_exe, "export-bin"]
        description = "generate host launcher shims"

    def _append_option(cmd: list[str], flag: str, value: str) -> None:
        if value.startswith("-"):
            cmd.append(f"{flag}={value}")
        else:
            cmd.extend((flag, value))

    if action[1] in ("check", "recover") and args.host is not None:
        _append_option(action, "--host", args.host)
    if action[1] == "check":
        if (
            args.profile is not None
            and redact_report_identifier(args.profile) == args.profile
            and redact_label(args.profile) == args.profile
        ):
            _append_option(action, "--profile", args.profile)
        if (
            args.model is not None
            and redact_report_identifier(args.model) == args.model
            and redact_label(args.model) == args.model
        ):
            _append_option(action, "--model", args.model)
        if raw_entry is not None and redact_launcher(raw_entry) == raw_entry:
            _append_option(action, "--entry", raw_entry)

    canonical_cwd = path_to_utf8_surrogateescape(cwd)
    display_cwd = redact_path(canonical_cwd)
    canonical_bin_dir = path_to_utf8_surrogateescape(os.path.dirname(raw_shim_path))
    bin_dir_redacted = redact_path(canonical_bin_dir) != canonical_bin_dir
    canonical_shim_path = path_to_utf8_surrogateescape(raw_shim_path)
    shim_path_redacted = redact_path(canonical_shim_path) != canonical_shim_path

    def _export_cmd_clause(*, include_chmod: bool = True) -> tuple[str, bool]:
        """Return (command_clause, repair_is_redacted) for export-bin guidance."""
        effective_chmod = bin_dir_repair_mode if include_chmod else None
        if display_cwd != canonical_cwd:
            safe_command = join(["sheba", *action[1:]]) if sheba_exe_redacted else join(action)
            return f"`{safe_command}` from the target working directory", True
        if args.cwd is not None:
            relative_env: list[str] = []
            redacted_override = sheba_exe_redacted or (
                effective_chmod is not None and bin_dir_redacted
            )
            export_action = list(action)
            configured_bin_dir = (
                loaded_config.machine_config.export_bin_dir
                if loaded_config is not None and loaded_config.machine_config is not None
                else None
            )
            if (
                not redacted_override
                and configured_bin_dir is not None
                and not os.path.isabs(configured_bin_dir)
            ):
                if bin_dir_redacted:
                    redacted_override = True
                else:
                    _append_option(export_action, "--bin-dir", canonical_bin_dir)
            for var in (
                "HOME",
                "SHEBA_HOST_CONFIG",
                "SHEBA_GLOBAL_CONFIG",
                "SHEBA_GLOBAL_DIR",
                "XDG_CONFIG_HOME",
                "XDG_STATE_HOME",
                "XDG_DATA_HOME",
            ):
                if redacted_override:
                    break
                raw_val = env.get(var)
                if raw_val and not os.path.isabs(raw_val):
                    abs_val = path_to_utf8_surrogateescape(os.path.abspath(raw_val))
                    if redact_path(abs_val) != abs_val:
                        redacted_override = True
                        break
                    relative_env.append(f"{var}={quote(abs_val)}")
            if redacted_override:
                safe_command = join(["sheba", *action[1:]])
                return (
                    f"`{safe_command}` from the target working directory "
                    f"with absolute configuration paths"
                ), True
            env_prefix = f"{' '.join(relative_env)} " if relative_env else ""
            repair_prefix = (
                f"command -p chmod {effective_chmod} {quote(canonical_bin_dir)} && "
                if effective_chmod is not None
                else ""
            )
            command = (
                f"(cd {quote(canonical_cwd)} && {repair_prefix}{env_prefix}{join(export_action)})"
            )
            return f"`{command}`", False
        if effective_chmod is not None:
            if bin_dir_redacted or sheba_exe_redacted:
                safe_command = join(["sheba", *action[1:]])
                return f"`{safe_command}`", True
            command = (
                f"command -p chmod {effective_chmod} {quote(canonical_bin_dir)} && {join(action)}"
            )
            return f"`{command}`", False
        safe_command = join(["sheba", *action[1:]]) if sheba_exe_redacted else join(action)
        return f"`{safe_command}`", sheba_exe_redacted

    obstructed_siblings = [
        redact_launcher(name)
        for name, kind in sibling_conflicts
        if kind in ("shim_entry_dir", "shim_entry_unsafe")
    ]
    edited_siblings = [
        redact_launcher(name)
        for name, kind in sibling_conflicts
        if kind not in ("shim_entry_dir", "shim_entry_unsafe")
    ]

    def _format_sibling_action(cmd_clause: str) -> str:
        obs_names = ", ".join(obstructed_siblings)
        edit_names = ", ".join(edited_siblings)
        if obstructed_siblings and edited_siblings:
            if "--force" in action:
                return (
                    f"Move aside obstructing sibling launcher {obs_names} "
                    f"(preserving any contents) and preserve or reconcile local edits in "
                    f"sibling launcher {edit_names} before running {cmd_clause} to {description}."
                )
            return (
                f"Move aside obstructing sibling launcher {obs_names} (preserving any contents) "
                f"and preserve or reconcile local edits in sibling launcher {edit_names} before "
                f"running {cmd_clause} (or pass --force after moving obstructing entries aside "
                f"to overwrite conflicting launchers)."
            )
        if obstructed_siblings:
            return (
                f"Sibling launcher {obs_names} has an obstructing non-file entry blocking "
                f"directory-wide export; move it aside (preserving any contents), then run "
                f"{cmd_clause} to {description}."
            )
        if "--force" in action:
            return (
                f"Sibling launcher {edit_names} also has local edits that a directory-wide forced "
                f"export will overwrite; preserve or reconcile its edits before running "
                f"{cmd_clause} to {description}."
            )
        return (
            f"Sibling launcher {edit_names} has a conflict blocking directory-wide export; "
            f"preserve or reconcile its edits before running {cmd_clause} "
            f"(or pass --force to overwrite conflicting launchers)."
        )

    def _recheck_cmd_clause() -> str:
        recheck = ["sheba" if sheba_exe_redacted else sheba_exe, "check"]
        if args.host is not None:
            _append_option(recheck, "--host", args.host)
        if (
            args.profile is not None
            and redact_report_identifier(args.profile) == args.profile
            and redact_label(args.profile) == args.profile
        ):
            _append_option(recheck, "--profile", args.profile)
        if (
            args.model is not None
            and redact_report_identifier(args.model) == args.model
            and redact_label(args.model) == args.model
        ):
            _append_option(recheck, "--model", args.model)
        if raw_entry is not None and redact_launcher(raw_entry) == raw_entry:
            _append_option(recheck, "--entry", raw_entry)
        if display_cwd != canonical_cwd:
            return f"`{join(recheck)}` from the target working directory"
        if args.cwd is not None:
            _append_option(recheck, "--cwd", canonical_cwd)
        return f"`{join(recheck)}`"

    if action[1] == "export-bin":
        cmd_clause, repair_redacted = _export_cmd_clause()
        obs_names = ", ".join(obstructed_siblings)
        edit_names = ", ".join(edited_siblings)
        if bin_dir_unsafe:
            active_loop = find_looping_path(active_bin_dir)
            active_ancestor = (
                None if active_loop is not None else find_unsearchable_ancestor(active_bin_dir)
            )
            if active_loop is not None:
                canon_loop = path_to_utf8_surrogateescape(active_loop)
                loop_redacted = redact_path(canon_loop) != canon_loop
                recheck_clause = _recheck_cmd_clause()
                if active_loop != active_bin_dir:
                    if not loop_redacted and not bin_dir_redacted:
                        next_action = (
                            f"Remove or replace the symlink-loop ancestor {canon_loop} "
                            f"(for export directory {canonical_bin_dir}), then run "
                            f"{recheck_clause} to inspect existing launchers before exporting."
                        )
                    else:
                        next_action = (
                            f"Remove or replace the symlink-loop ancestor of the export "
                            f"directory, then run {recheck_clause} to inspect existing "
                            f"launchers before exporting."
                        )
                elif not loop_redacted:
                    next_action = (
                        f"Remove or replace the symlink-loop export directory at {canon_loop}, "
                        f"then run {recheck_clause} to inspect existing launchers before exporting."
                    )
                else:
                    next_action = (
                        f"Remove or replace the symlink-loop export directory, then run "
                        f"{recheck_clause} to inspect existing launchers before exporting."
                    )
            elif active_ancestor is not None:
                anc_path, anc_mode = active_ancestor
                canon_anc = path_to_utf8_surrogateescape(anc_path)
                anc_redacted = redact_path(canon_anc) != canon_anc
                recheck_clause = _recheck_cmd_clause()
                if anc_mode and not anc_redacted and not bin_dir_redacted:
                    next_action = (
                        f"Restore search permission on ancestor directory {canon_anc} "
                        f"(for export directory {canonical_bin_dir}) with "
                        f"`command -p chmod {anc_mode} {quote(canon_anc)}`, then run "
                        f"{recheck_clause} to inspect existing launchers before exporting."
                    )
                else:
                    next_action = (
                        f"Restore search permission on an ancestor directory of the export "
                        f"directory, then run {recheck_clause} to inspect existing launchers "
                        f"before exporting."
                    )
            else:
                next_action = (
                    f"Replace or remove the unsafe export directory, then run {cmd_clause} "
                    f"to generate host launcher shims."
                )
        elif shim_entry_issue is not None:
            if shim_entry_issue == "shim_entry_dir":
                lead = (
                    "Move aside the obstructing launcher directory (preserving its contents)"
                    if shim_path_redacted
                    else f"Move aside the obstructing directory at {shim['path']} "
                    f"(preserving its contents)"
                )
            else:
                lead = (
                    "Move or remove the obstructing launcher entry"
                    if shim_path_redacted
                    else f"Move or remove the obstructing entry at {shim['path']}"
                )
            if obstructed_siblings and edited_siblings:
                next_action = (
                    f"{lead}, move aside obstructing sibling launcher {obs_names} "
                    f"(preserving any contents), and preserve or reconcile local edits in "
                    f"sibling launcher {edit_names} before running {cmd_clause} "
                    f"(or pass --force after moving obstructing entries aside to overwrite "
                    f"conflicting launchers)."
                )
            elif obstructed_siblings:
                next_action = (
                    f"{lead} and obstructing sibling launcher {obs_names} "
                    f"(preserving any contents), then run {cmd_clause} "
                    f"to generate host launcher shims."
                )
            elif edited_siblings:
                next_action = (
                    f"{lead}, and preserve or reconcile local edits in sibling launcher "
                    f"{edit_names} before running {cmd_clause} "
                    f"(or pass --force after moving the obstructing entry aside to overwrite "
                    f"conflicting launchers)."
                )
            else:
                next_action = f"{lead}, then run {cmd_clause} to generate host launcher shims."
        elif bin_dir_repair_mode is not None:
            if sibling_conflicts:
                export_only_clause, _ = _export_cmd_clause(include_chmod=False)
                perm_step = (
                    f"Fix the export directory permissions ({bin_dir_repair_mode})"
                    if bin_dir_redacted or repair_redacted
                    else f"Repair export directory permissions with "
                    f"`command -p chmod {bin_dir_repair_mode} {quote(canonical_bin_dir)}`"
                )
                if obstructed_siblings and edited_siblings:
                    next_action = (
                        f"{perm_step}, move aside obstructing launcher {obs_names} "
                        f"(preserving any contents), and preserve or reconcile local edits in "
                        f"{edit_names} before running {export_only_clause} "
                        f"(or pass --force after moving obstructing entries aside to overwrite "
                        f"conflicting launchers)."
                    )
                elif obstructed_siblings:
                    next_action = (
                        f"{perm_step} and move aside obstructing launcher {obs_names} "
                        f"(preserving any contents), then run {export_only_clause} "
                        f"to generate host launcher shims."
                    )
                else:
                    next_action = (
                        f"{perm_step} and preserve or reconcile local edits in {edit_names} "
                        f"before running {export_only_clause} "
                        f"(or pass --force to overwrite conflicting launchers)."
                    )
            elif sibling_conflicts_uninspectable:
                recheck_clause = _recheck_cmd_clause()
                perm_step = (
                    f"Fix the export directory permissions ({bin_dir_repair_mode})"
                    if bin_dir_redacted
                    else f"Repair export directory permissions with "
                    f"`command -p chmod {bin_dir_repair_mode} {quote(canonical_bin_dir)}`"
                )
                next_action = (
                    f"{perm_step}, then run {recheck_clause} "
                    f"to inspect existing launchers before exporting."
                )
            elif repair_redacted:
                next_action = (
                    f"Fix the export directory permissions ({bin_dir_repair_mode}), then run "
                    f"{cmd_clause} to generate host launcher shims."
                )
            else:
                next_action = f"Run {cmd_clause} to {description}."
        elif sibling_conflicts:
            next_action = _format_sibling_action(cmd_clause)
        else:
            next_action = f"Run {cmd_clause} to {description}."
    elif repair_extra_unsearchable:
        recheck_clause = _recheck_cmd_clause()
        dir_chmod_cmds: list[str] = []
        dir_chmod_redacted = False
        other_steps: list[str] = []
        for item in extra_unsearchable_dirs:
            canon_dir = path_to_utf8_surrogateescape(item.directory)
            canon_target = path_to_utf8_surrogateescape(item.target_path)
            dir_redacted = redact_path(canon_dir) != canon_dir
            target_redacted = redact_path(canon_target) != canon_target
            if item.kind == "dir_mode":
                if not item.repair_mode or target_redacted:
                    dir_chmod_redacted = True
                else:
                    dir_chmod_cmds.append(
                        f"command -p chmod {item.repair_mode} {quote(canon_target)}"
                    )
            elif item.kind == "ancestor_mode":
                if not item.repair_mode or dir_redacted or target_redacted:
                    other_steps.append(
                        "restore search permission on an ancestor directory of the "
                        "unsearchable recorded export directory"
                    )
                else:
                    other_steps.append(
                        f"restore search permission on ancestor directory {canon_target} "
                        f"(for recorded export directory {canon_dir}) with "
                        f"`command -p chmod {item.repair_mode} {quote(canon_target)}`"
                    )
            elif item.kind == "dir_loop":
                if item.target_path != item.directory:
                    if dir_redacted or target_redacted:
                        other_steps.append(
                            "remove or replace the symlink-loop ancestor of the recorded "
                            "export directory"
                        )
                    else:
                        other_steps.append(
                            f"remove or replace the symlink-loop ancestor {canon_target} "
                            f"(for recorded export directory {canon_dir})"
                        )
                elif target_redacted:
                    other_steps.append(
                        "remove or replace the symlink-loop recorded export directory"
                    )
                else:
                    other_steps.append(
                        f"remove or replace the symlink-loop recorded export directory "
                        f"at {canon_target}"
                    )
            elif item.kind == "entry_loop":
                if target_redacted:
                    other_steps.append(
                        "remove or replace the symlink-loop launcher in the recorded "
                        "export directory"
                    )
                else:
                    other_steps.append(
                        f"remove or replace the symlink-loop launcher at {canon_target}"
                    )
            elif item.kind == "entry_unreadable":
                if target_redacted:
                    other_steps.append(
                        "repair or replace the unreadable launcher in the recorded export directory"
                    )
                else:
                    other_steps.append(
                        f"repair or replace the unreadable recorded launcher at {canon_target}"
                    )
            else:
                if dir_redacted:
                    other_steps.append(
                        "fix permissions on the unsearchable recorded export directory"
                    )
                else:
                    other_steps.append(
                        f"fix permissions on the unsearchable recorded export directory {canon_dir}"
                    )
        steps: list[str] = []
        if dir_chmod_redacted:
            steps.append("fix permissions on the unsearchable recorded export directory")
        elif dir_chmod_cmds:
            chmod_joined = " && ".join(dir_chmod_cmds)
            steps.append(
                f"repair unsearchable recorded export directory permissions with `{chmod_joined}`"
            )
        steps.extend(other_steps)
        lead = "; ".join(steps)
        lead = lead[0].upper() + lead[1:] if lead else "Fix recorded export directory state"
        next_action = f"{lead}, then run {recheck_clause} to {description}."
    elif display_cwd != canonical_cwd:
        display_action = ["sheba", *action[1:]] if sheba_exe_redacted else action
        if evidence_action:
            display_action = [*display_action, "--evidence", "-"]
            next_action = (
                f"Supply redacted thread readout via `{join(display_action)}` "
                f"from the target working directory to {description}."
            )
        else:
            next_action = (
                f"Run `{join(display_action)}` from the target working directory to {description}."
            )
    else:
        display_action = ["sheba", *action[1:]] if sheba_exe_redacted else list(action)
        if args.cwd is not None:
            _append_option(display_action, "--cwd", canonical_cwd)
        if evidence_action:
            display_action.extend(("--evidence", "-"))
        command = join(display_action)
        if evidence_action:
            next_action = f"Supply redacted thread readout via `{command}` to {description}."
        else:
            next_action = f"Run `{command}` to {description}."

    if host is HostId.DSH and {
        "dsh_standalone_binary_unverified",
        "incompatible_dsh_wrapper",
        "missing_host_binary",
    }.intersection(blockers):
        next_action = (
            "Install a pinned standalone dsh binary and set [hosts.dsh].binary in host.toml. "
            + next_action
        )
    if host is HostId.AGY:
        if "agy_plugin_identity_collision" in blockers:
            next_action = (
                "Resolve conflicting toggles for the same AGY plugin identity. " + next_action
            )
        elif "agy_standalone_isolation_unverified" in blockers:
            next_action = (
                "Clear enabled and disabled AGY plugin selections to use standalone launch. "
                + next_action
            )
    if host is HostId.PI and "endpoint_lock_violation" in blockers:
        next_action = (
            "Check that the model's actual endpoint origin is in `allowed_origins`. "
            "If extensions are active, retry with `--profile clean` and `--no-extensions`, "
            "or disable the conflicting extension and re-check. " + next_action
        )
    elif host is HostId.PI and "pi_daily_asset_invalid" in blockers:
        next_action = (
            "Verify or reinstall the Sheba package so Pi Daily assets match pinned digests. "
            + next_action
        )
    elif host is HostId.PI and "pi_guardrails_unverified" in blockers:
        gr_info = (launch_report.get("pi") or {}).get("guardrails") or {}
        detail = gr_info.get("detail")
        if detail == "source_missing":
            next_action = (
                f"{_PI_GUARDRAILS_SOURCE_GUIDANCE} Earlier sealed copies stay in place. "
                f"{next_action}"
            )
        elif detail == "policy_override":
            next_action = (
                "Remove guardrails.json override files from agent or project .pi/extensions, "
                "or set guardrails = false. " + next_action
            )
        elif detail == "extension_conflict":
            next_action = (
                "Remove conflicting extensions, --no-extensions, or delegates, or set "
                "guardrails = false. " + next_action
            )
        elif detail == "host_mismatch":
            next_action = (
                "Use the pinned standalone Pi 1.10.0 binary or set guardrails = false. "
                + next_action
            )
        elif detail == "tree_invalid":
            next_action = (
                "Check the Guardrails storage location, parent `node_modules`, and sealed "
                "cache integrity. This blocker can indicate a path conflict, a dependency "
                "conflict, or a problem with the sealed cache. " + next_action
            )
        elif detail == "workspace_unknown":
            next_action = (
                "Launch from a verifiable workspace without unknown session resume, or set "
                "guardrails = false. " + next_action
            )
        else:
            next_action = (
                "Verify Guardrails qualification inputs for Pi Daily terminal-tui or set "
                "guardrails = false. " + next_action
            )
    if args.surface is not None or args.instance is not None:
        replay = ["sheba" if sheba_exe_redacted else sheba_exe, args.command, "--host", host.value]
        selected_options = {
            "--profile": args.profile,
            "--instance": args.instance,
            "--model": args.model,
            "--surface": launch_report["surface"],
            "--cwd": canonical_cwd,
        }
        for flag, value in selected_options.items():
            if value is not None:
                if (
                    not value.isprintable()
                    or redact_path(value) != value
                    or (flag != "--cwd" and redact_report_identifier(value) != value)
                ):
                    break
                _append_option(replay, flag, value)
        else:
            next_action += f"\nRepeat the launch preview with this command.\n{join(replay)}"
    display_shim_name = redact_launcher(shim["name"])
    shim = {**shim, "name": display_shim_name}
    return {
        "schema_version": 1,
        "host": host,
        "profile": redact_label(redact_report_identifier(selected_profile.name))
        if selected_profile is not None
        else None,
        "entry": display_shim_name if entry == shim_entry else redact_launcher(entry),
        "effective_cwd": display_cwd,
        "declared": declared,
        "resources": resource_report,
        "on_disk": {
            "provider": (
                redact_label(observation.provider) if observation.provider is not None else None
            ),
            "model": (redact_label(observation.model) if observation.model is not None else None),
            "source": redact_path(path_to_utf8_surrogateescape(observation.source))
            if observation.source is not None
            else None,
            "config_observe_status": observation.config_observe_status,
            "baseline_status": baseline.baseline_status,
            "drifted": baseline.drifted,
            "projected_generations": _projected_generations(
                env, resolution, worktree_root or cwd, visible_keys - suppressed_keys
            ),
            "affected_instances": [
                redact_path(path_to_utf8_surrogateescape(path))
                for path in observation.affected_instances
            ],
        },
        "readiness": {
            "launch": launch_report,
            "host_binary": {
                "status": observation.host_binary_status,
                "version": (
                    redact_host_version(observation.host_binary_version)
                    if observation.host_binary_version is not None
                    else None
                ),
            },
            "host_resource_capabilities": {
                mode: {
                    kind: capability.resource_state(version, mode, kind) for kind in ResourceKind
                }
                for mode in HOST_ENTRY_MODES[host]
            },
            "host_mcp_transport_capabilities": {
                mode: {
                    transport: capability.mcp_transport_state(version, mode, transport)
                    for transport in McpTransport
                }
                for mode in HOST_ENTRY_MODES[host]
            },
            "provider_url_missing": provider_url_missing,
            "env_vars": [
                {"name": redact_env_var_name(name), "present": present}
                for name, present in env_vars.items()
            ],
            "candidate_env_vars": [
                {"name": name, "present": present}
                for name, present in env_vars.items()
                if name in candidate_display - required_display
            ],
            "native_oauth": "unverified",
            "native_trust": {
                "verdict": observation.native_trust_verdict,
                "source": (
                    redact_path(path_to_utf8_surrogateescape(observation.native_trust_source))
                    if observation.native_trust_source is not None
                    else None
                ),
            },
            "host_managed_policy": {
                "status": observation.host_managed_policy_status,
                "source": (
                    redact_path(
                        path_to_utf8_surrogateescape(observation.host_managed_policy_source)
                    )
                    if observation.host_managed_policy_source is not None
                    else None
                ),
            },
        },
        "shim": shim,
        "runtime_observed": runtime,
        "blockers": list(dict.fromkeys(blockers)),
        "next_action": next_action,
    }


def _print_check(report: dict) -> None:
    on_disk, readiness, runtime = (
        report[key] for key in ("on_disk", "readiness", "runtime_observed")
    )
    print(f"{report['host']} diagnostics for {report['entry']!r} in {report['effective_cwd']!r}")
    declared = report["declared"]
    if declared is None:
        print("Declared configuration is absent.")
    else:
        print(f"Declared provider {declared['provider']!r}, model {declared['model']!r}")
    print(
        f"On-disk configuration {on_disk['config_observe_status']} "
        f"(provider {on_disk['provider']!r}, model {on_disk['model']!r}, "
        f"baseline {on_disk['baseline_status']})"
    )
    launch = readiness["launch"]
    print(f"Launch preview {launch['surface']} ({launch['instance_scope']})")
    if (pi_info := launch.get("pi")) is not None:
        tools = ",".join(pi_info["tools_add_planned"]) or "none"
        prompts = ",".join(pi_info["prompt_templates"]) or "none"
        footer = pi_info["footer"]
        footer_state = "on" if footer["planned"] else "off"
        nerd_suffix = " (nerd-font)" if footer["nerd_font"] else ""
        rules_state = "on" if pi_info["engineering_rules"] else "off"
        gr = pi_info["guardrails"]
        gr_state = "on" if gr["planned"] else "off"
        gr_extra = f"/{gr['materialization']}" if gr["requested"] else ""
        gr_detail = f":{gr['detail']}" if gr["detail"] else ""
        print(
            f"Pi daily loading={pi_info['resource_loading']} tools={tools} "
            f"rules={rules_state} prompts={prompts} footer={footer_state}{nerd_suffix} "
            f"guardrails={gr_state}{gr_extra}{gr_detail}"
        )
    if launch["approval_owner"] == "rpc-client":
        print("RPC approval belongs to the client. Sheba has not verified client approval.")
    for decision in launch["components"]:
        print(f"Component {decision['scope']} {decision['action']} ({decision['reason']})")
    binary = readiness["host_binary"]
    print(f"Host binary {binary['status']} (version {binary['version']!r})")
    if readiness["provider_url_missing"]:
        print("Provider URL is missing.")
    optional = (
        {item["name"]: item["present"] for item in readiness["candidate_env_vars"]}
        if report["host"] == "pi"
        else {}
    )
    for env_var in readiness["env_vars"]:
        if env_var["name"] in optional:
            continue
        status = "present" if env_var["present"] else "missing"
        print(f"Environment variable {env_var['name']} is {status}.")
    if missing := sum(not present for present in optional.values()):
        print(f"{missing} optional model credentials unavailable. Run sheba model list --host pi.")
    print(f"Native trust {readiness['native_trust']['verdict']}")
    print(f"Host-managed policy {readiness['host_managed_policy']['status']}")
    session = f", session {runtime['session_id']!r}" if runtime["session_id"] is not None else ""
    print(
        f"Runtime observed {runtime['status']} "
        f"(provider {runtime['provider']!r}, model {runtime['model']!r}{session})"
    )
    print(f"Launcher shim {report['shim']['name']} is {report['shim']['status']}.")
    if report["host"] == "codex":
        if launch["surface"] == "terminal-tui" and report["entry"] == "standalone":
            print(
                "Native Codex terminal tools include /statusline, /permissions, /diff and /review."
            )
        print(
            "Resuming a task can resend earlier skill content. After withdrawal, "
            "start a new task to exclude that history."
        )
    for blocker in report["blockers"]:
        print(f"Blocker {blocker}")
    print(report["next_action"])


def _preset_diagnostics(args, report: dict, cwd: str, evidence: dict | None) -> dict:
    from sheba.provenance import redact_launcher_label, redact_scoped_label
    from sheba.safeio import path_to_utf8_surrogateescape, redact_secret_path
    from sheba.types import CapabilityState, HostId

    preset = report["preset"]
    entry = args.preset if args.entry is None else path_to_utf8_surrogateescape(args.entry)
    runtime, blocker = _runtime_readout(
        evidence,
        entry=entry,
        host=HostId(report["host"]),
        cwd=cwd,
        has_declared=preset.get("provider") is not None and preset.get("model") is not None,
        expected_provider=preset.get("provider"),
        expected_model=preset.get("remote_model") or preset.get("model"),
        visible_resources={
            (item["kind"], item["id"]) for item in report["resources"].get("catalog", ())
        },
        redact_label=redact_scoped_label,
    )
    blockers = list(report["blockers"])
    if blocker is not None:
        blockers.append(blocker)
    if runtime["status"] is CapabilityState.FAILED:
        blockers.append("runtime_mismatch")
    return report | {
        "entry": redact_launcher_label(entry),
        "effective_cwd": redact_secret_path(path_to_utf8_surrogateescape(cwd)),
        "runtime_observed": runtime,
        "blockers": list(dict.fromkeys(blockers)),
    }


def _print_preset(report: dict) -> None:
    import json

    preset = report.get("preset") or {}
    if "entry" in report:
        print(f"{report['host']} preset {preset['id']!r} for {report['entry']!r}")
        print(f"Working directory {report['effective_cwd']!r}")
        print(f"Runtime observed {report['runtime_observed']['status']}")
    else:
        print(f"Preset {report['name']!r} {report['operation']} {report['status']}.")
    for key in ("revision", "instance", "provider", "model", "approval", "activation", "launch"):
        if (value := preset.get(key)) is not None:
            print(f"{key.replace('_', ' ').capitalize()} {value}")
    path = preset.get("path")
    if path is not None:
        label = "Launcher" if preset.get("launcher") == "verified" else "Proposed launcher"
        print(f"{label} {path}")
    for key in (
        "policy",
        "login",
        "discovery",
        "path_precedence",
        "affected_worktrees",
        "coverage",
        "candidates",
        "review_state",
        "reviewer",
        "consent",
        "usage",
        "comparison",
    ):
        if (value := preset.get(key, report.get(key))) is not None:
            print(f"{key.replace('_', ' ').capitalize()} {json.dumps(value, ensure_ascii=False)}")
    for component in preset.get("components", ()):
        details = [
            str(component[key])
            for key in ("version", "verification", "source", "path")
            if component.get(key) is not None
        ]
        if component.get("bytes") is not None:
            details.append(f"{component['bytes']} bytes")
        print(f"Component {component['role']} {' '.join(details)}".rstrip())
    for change in report.get("changes", ()):
        print(f"{change['action'].capitalize()} {change['target']}. {change['summary']}")
    for blocker in report.get("blockers", ()):
        print(f"Blocker {blocker}")
    if report.get("plan_digest") is not None:
        print(f"Plan digest {report['plan_digest']}")
    if report.get("next_action") is not None:
        print(report["next_action"])


def _cmd_preset(args) -> int:
    from sheba.presets.service import run_preset

    diagnostics = args.command != "preset"
    cwd = _resolve_cwd(args.cwd)
    evidence = _read_evidence(args.evidence) if diagnostics else None

    def confirm(message: str) -> bool:
        if (
            diagnostics
            or args.json
            or args.dry_run
            or args.accept_plan is not None
            or not sys.stdin
            or not sys.stdin.isatty()
            or not sys.stderr
            or not sys.stderr.isatty()
        ):
            return False
        _write_text_checked(sys.stderr, f"{message} [y/N] ")
        answer = sys.stdin.readline()
        return answer.endswith("\n") and answer.strip().casefold() in {"y", "yes"}

    report, status = run_preset(args, cwd, _environment(), confirm)
    if diagnostics:
        report = _preset_diagnostics(args, report, cwd, evidence)
    if args.json:
        import json

        _write_text_checked(sys.stdout, json.dumps(report) + "\n")
    else:
        _emit_stdout(lambda: _print_preset(report))
    return status


def _init(cwd: str | None) -> dict[str, object]:
    from sheba.git_identity import resolve_worktree_identity
    from sheba.safeio import (
        exclusive_create_bytes,
        path_to_utf8_surrogateescape,
        redact_secret_path,
    )

    cwd_real = _resolve_cwd(cwd)
    identity = resolve_worktree_identity(cwd_real)
    root = cwd_real if identity is None else identity.worktree_root
    created = exclusive_create_bytes(root, _PROJECT_CONFIG, b"schema_version = 1\n", mode=0o644)
    status = "preserved" if created is None else "created"
    return {
        "schema_version": 1,
        "status": status,
        "path": redact_secret_path(
            path_to_utf8_surrogateescape(os.path.join(root, _PROJECT_CONFIG))
        ),
    }


def _setup_command(args) -> int:
    import json

    from sheba.setup_plan import apply_setup_plan, plan_bootstrap, plan_import
    from sheba.types import ConflictOrDeniedError, ExitCode, ShebaError

    env = _environment()
    interactive = (
        not (args.json or args.dry_run or args.yes or args.accept_plan)
        and sys.stdin.isatty()
        and sys.stderr.isatty()
    )

    if args.command == "bootstrap":
        from sheba.bootstrap import BootstrapOptions, choose_bootstrap_options

        cwd = _resolve_cwd(args.cwd)
        options = BootstrapOptions(
            host=args.host,
            profile=args.profile,
            instance=args.instance,
            instance_name=args.instance_name,
            model=args.model,
            guardrails=args.guardrails,
            guardrails_source=args.guardrails_source,
            dry_run=args.dry_run,
            theme=args.theme,
        )
        if interactive:

            def ask(prompt: str) -> str:
                _write_text_checked(sys.stderr, prompt)
                answer = sys.stdin.readline()
                if not answer:
                    raise ConflictOrDeniedError(
                        "setup confirmation declined", code="setup_confirmation_declined"
                    )
                return answer.strip()

            options = choose_bootstrap_options(cwd, env, options, ask)

    def rebuild():
        if args.command == "import":
            return plan_import(env, host=args.host)
        return plan_bootstrap(cwd, env, options=options)

    plan = rebuild()
    code = plan.exit_code
    applied_report: dict[str, object] | None = None
    status = "blocked" if plan.blockers else "preview" if plan.changes else "unchanged"
    if not plan.blockers and not args.dry_run:
        if args.accept_plan is not None and args.accept_plan != plan.digest:
            plan.blockers.append("setup_plan_changed")
        elif plan.changes and not (args.yes or args.accept_plan):
            if not interactive:
                plan.blockers.append("setup_confirmation_required")
            else:
                _write_text_checked(
                    sys.stderr,
                    json.dumps(plan.report("preview"), indent=2) + "\nApply these changes? [y/N] ",
                )
                if sys.stdin.readline().strip().lower() not in {"y", "yes"}:
                    plan.blockers.append("setup_confirmation_declined")
        if plan.blockers:
            status, code = "blocked", ExitCode.CONFLICT_OR_DENIED
        elif plan.changes:
            try:
                applied_report = apply_setup_plan(plan, rebuild=rebuild, env=env)
                status = str(applied_report["status"])
            except ShebaError as exc:
                if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                    raise
                plan.blockers.append(exc.code)
                status, code = "blocked", exc.exit_code
    report = applied_report if applied_report is not None else plan.report(status)
    if args.command == "import":
        report = {
            **plan.details,
            "dry_run": args.dry_run,
            "plan": {
                k: v for k, v in report.items() if k not in plan.details or k == "schema_version"
            },
        }
    _emit_stdout(lambda: print(json.dumps(report, indent=None if args.json else 2)))
    return int(code)


def _import_native(args) -> int:
    from dataclasses import asdict

    from sheba.config import load_trusted_catalogs
    from sheba.hosts import get_adapter
    from sheba.hosts.import_config import run_import_hosts
    from sheba.types import ExitCode, HostId, ImportReport, InvalidInputError, ShebaError

    env = _environment()
    if args.host is not None:
        from sheba.setup_plan import plan_import

        plan = plan_import(env, host=args.host)
        hosts_data = plan.details.get("hosts", ())

        def emit_single() -> None:
            for proposal in hosts_data:
                status = (
                    "blocked"
                    if plan.blockers and proposal["status"] == "ok"
                    else proposal["status"]
                )
                print(f"{proposal['host']} import {status}")
                for diagnostic in proposal["diagnostics"]:
                    print(f"  {diagnostic['field']} {diagnostic['code']}")
                    if "hint" in diagnostic:
                        print(f"  {diagnostic['hint']}")
                for redaction in proposal["redactions"]:
                    placeholder = redaction.get("suggested_env_var")
                    suffix = f" ({placeholder})" if placeholder is not None else ""
                    print(f"  {redaction['field']} {redaction['reason']}{suffix}")
                if proposal["proposal_toml"] is not None:
                    for layer, snippet in proposal["proposal_toml"].items():
                        print(f"  Proposed {layer} TOML")
                        print(snippet, end="")
            diagnostic_codes = {
                item["code"] for proposal in hosts_data for item in proposal["diagnostics"]
            }
            for blocker in plan.blockers:
                if blocker not in diagnostic_codes:
                    print(f"  {blocker}")
            if plan.blockers and plan.next_action:
                print(f"  {plan.next_action}")

        _emit_stdout(emit_single)
        return int(plan.exit_code)
    try:
        config, _ = load_trusted_catalogs(env)
    except ShebaError as exc:
        if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
            raise
        raise InvalidInputError(exc.message, code=exc.code) from None
    machine = config.machine_config if config is not None else None
    global_config = config.global_config if config is not None else None
    hosts = run_import_hosts(
        tuple(get_adapter(host) for host in HostId),
        env,
        machine,
        global_config,
    )
    exit_code = max(proposal.exit_code for proposal in hosts)
    report = ImportReport(complete=exit_code == ExitCode.SUCCESS, hosts=hosts)

    def emit() -> None:
        if args.json:
            import json

            print(json.dumps(asdict(report)))
            return
        for proposal in report.hosts:
            print(f"{proposal.host} import {proposal.status}")
            for diagnostic in proposal.diagnostics:
                print(f"  {diagnostic['field']} {diagnostic['code']}")
                if "hint" in diagnostic:
                    print(f"  {diagnostic['hint']}")
            for redaction in proposal.redactions:
                placeholder = redaction.get("suggested_env_var")
                suffix = f" ({placeholder})" if placeholder is not None else ""
                print(f"  {redaction['field']} {redaction['reason']}{suffix}")
            if proposal.proposal_toml is not None:
                for layer, snippet in proposal.proposal_toml.items():
                    print(f"  Proposed {layer} TOML")
                    print(snippet, end="")

    _emit_stdout(emit)
    return int(exit_code)


def _model_set(args) -> ModelSetResult:
    import stat
    from pathlib import Path

    from sheba import safeio
    from sheba.config import load_config, require_project_write_destination
    from sheba.git_identity import resolve_worktree_identity
    from sheba.policy import resolve_effective
    from sheba.provenance import provenance_source
    from sheba.tomledit import edit_project_model
    from sheba.types import (
        ID_RE,
        ConflictOrDeniedError,
        InvalidInputError,
        ModelSetResult,
        PathError,
        SourceLayer,
    )

    model, host = args.model, args.host
    if not ID_RE.fullmatch(model) or safeio.contains_native_label_credential(model):
        raise InvalidInputError("invalid model identifier", code="invalid_model")
    cwd, env = _resolve_cwd(args.cwd), _environment()
    identity = resolve_worktree_identity(cwd)
    if identity is None:
        raise ConflictOrDeniedError("model set requires a Git worktree", code="not_in_git_repo")
    if not identity.reverse_gitdir_valid:
        raise ConflictOrDeniedError("copied linked worktree", code="copied_linked_worktree")
    root = identity.worktree_root
    destination = Path(root) / _PROJECT_CONFIG
    require_project_write_destination(destination, env)

    def snapshot() -> tuple[bytes | None, tuple[int, int, int] | None]:
        try:
            raw, info = safeio.safe_read_bytes(root, _PROJECT_CONFIG)
        except FileNotFoundError:
            return None, None
        return raw, (info.st_dev, info.st_ino, info.st_mode)

    before = snapshot()
    candidate = edit_project_model(before[0], model, host)

    def preview() -> EffectiveResolution:
        return resolve_effective(
            load_config(cwd, env, worktree_root=root, project_bytes=candidate),
            effective_cwd=cwd,
            env=env,
            host=host,
            requested_project_model=model,
        )

    def changed() -> ConflictOrDeniedError:
        return ConflictOrDeniedError("project configuration changed", code="project_config_changed")

    def require_snapshot() -> None:
        require_project_write_destination(destination, env)
        try:
            current = snapshot()
        except PathError as exc:
            safeio.reraise_if_io_error(exc)
            raise changed() from None
        if current != before:
            raise changed()

    resolution = preview()
    status = "unchanged"
    if candidate != before[0]:
        with safeio.acquire_state_lock(safeio.resolve_state_dir(env)):
            try:
                current_identity = resolve_worktree_identity(cwd)
            except (InvalidInputError, PathError, FileNotFoundError, NotADirectoryError) as exc:
                safeio.reraise_if_io_error(exc)
                current_identity = None
            if current_identity != identity:
                raise ConflictOrDeniedError("worktree identity changed", code="worktree_changed")
            require_snapshot()
            resolution = preview()
            if before[1] is None:
                if (
                    safeio.exclusive_create_bytes(root, _PROJECT_CONFIG, candidate, mode=0o644)
                    is None
                ):
                    raise changed()
                status = "created"
            else:
                safeio.atomic_write_bytes(
                    root,
                    _PROJECT_CONFIG,
                    candidate,
                    mode=stat.S_IMODE(before[1][2]),
                    before_replace=require_snapshot,
                )
                status = "updated"
    key = f"hosts.{host}.default_model" if host is not None else "default_model"
    source = resolution.provenance["model"]
    assert resolution.model is not None and resolution.provider is not None
    return ModelSetResult(
        status=status,
        path=safeio.redact_secret_path(
            safeio.path_to_utf8_surrogateescape(os.path.join(root, _PROJECT_CONFIG))
        ),
        saved_declaration={"layer": SourceLayer.PROJECT.value, "key": key, "model": model},
        effective_next_launch={
            "host": resolution.host.value,
            "model": safeio.redact_secret_component(resolution.model.id),
            "provider": safeio.redact_secret_component(resolution.provider.id),
            **provenance_source(source),
        },
        shadowed=source.source_layer is not SourceLayer.PROJECT or source.source_field != key,
    )


def _print_model_set(report: dict) -> None:
    saved, effective = report["saved_declaration"], report["effective_next_launch"]
    print(f"{report['status'].capitalize()} {report['path']!r}")
    print(f"Saved {saved['layer']} {saved['key']} = {saved['model']!r}")
    print(
        f"Next launch for {effective['host']} selects model {effective['model']!r} "
        f"with provider {effective['provider']!r} from {effective['source_layer']} "
        f"{effective['source_field']} ({effective['source_label']})."
    )
    if report["shadowed"]:
        print("The saved declaration is shadowed.")


def _grant(args) -> dict[str, object]:
    from sheba.policy import _redact_scope, grant_clone, revoke_clone
    from sheba.resources.projections import projection_reconciliation_counts
    from sheba.safeio import path_to_utf8_surrogateescape, redact_secret_path

    cwd = _resolve_cwd(args.cwd)
    env = _environment()
    result = revoke_clone(cwd, env) if args.revoke else grant_clone(cwd, env, raw_scopes=args.scope)
    counts = projection_reconciliation_counts(result.reconciliation)
    payload = {
        "schema_version": 1,
        "status": result.status,
        "clone_id": result.clone_id,
        "common_dir_realpath": redact_secret_path(
            path_to_utf8_surrogateescape(result.common_dir_realpath)
        ),
        "scopes": [_redact_scope(scope) for scope in result.scopes],
        "granted_at": result.granted_at,
        "projections_reconciled": counts,
    }
    for key in ("preset_retirement", "projection_cleanup"):
        if (status := getattr(result, key, None)) is not None:
            payload[key] = status
    if args.revoke or counts["removed_generations"] or counts["rewritten_generations"]:
        payload["running_processes_note"] = (
            "Already-running host processes retain previously loaded context in memory "
            "until restarted."
        )
    return payload


def _print_projection_counts(counts: dict[str, int]) -> None:
    print(
        f"Projections reconciled. Removed {counts['removed_generations']} generations, "
        f"rewrote {counts['rewritten_generations']} generations, "
        f"removed {counts['removed_items']} items and pruned {counts['pruned_tombstones']} "
        "retired tombstones."
    )


def _discard_broken_stream(stream: object) -> None:
    from sheba.safeio import discard_broken_stream

    discard_broken_stream(stream)


def _write_bytes_checked(stream: object, data: bytes) -> None:
    from sheba.safeio import write_bytes_checked

    write_bytes_checked(stream, data)


def _write_text_checked(stream: object, text: str) -> None:
    from sheba.safeio import write_text_checked

    write_text_checked(stream, text)


def _flush_stdout() -> None:
    if sys.stdout is None:
        raise OSError(errno.EBADF, "stdout is unavailable")
    sys.stdout.flush()


def _emit_stdout(emit) -> None:
    from contextlib import redirect_stdout
    from io import StringIO

    captured = StringIO()
    with redirect_stdout(captured):
        emit()
    _write_text_checked(sys.stdout, captured.getvalue())


def _native_target(args) -> int:
    from sheba.state import claim_target, recover_target, release_target, sync_target
    from sheba.types import ID_RE, InvalidInputError

    cwd, env, host = _resolve_cwd(args.cwd), _environment(), args.host
    target = {"host": host, "target_id": args.target}
    if args.command == "claim":
        result = claim_target(cwd, env, **target, accept_current=args.accept_current)
    elif args.command == "release":
        result = release_target(cwd, env, **target)
    elif args.command == "sync":
        if args.profile is not None and not ID_RE.fullmatch(args.profile):
            raise InvalidInputError("invalid profile name", code="invalid_profile")
        result = sync_target(
            cwd,
            env,
            **target,
            yes=args.yes,
            profile=args.profile,
            prune_retired_tombstones=args.prune_retired_tombstones,
        )
    else:
        result = recover_target(cwd, env, **target)

    def _emit() -> None:
        if args.json:
            import json
            from dataclasses import asdict

            fields = asdict(result)
            if args.command != "sync":
                for field in ("projections_reconciled", "shared_resource_results"):
                    fields.pop(field)
                if not result.target_results:
                    fields.pop("target_results")
            print(json.dumps({"schema_version": 1, **fields}))
        elif result.status == "preview":
            print("Native settings are read-only for this host version and target.")
            print(*result.diff_lines, sep="\n")
            if result.guidance is not None:
                print(result.guidance)
        else:
            print(
                {
                    "claimed": "Recorded native settings baselines.",
                    "released": "Released orphaned native settings baselines.",
                    "noop": "No native settings changes to apply."
                    if args.command == "sync"
                    else "No pending native settings transaction.",
                    "committed": "Committed native settings transaction.",
                    "rolled_back": "Rolled back the pending native settings transaction.",
                    "projections_pruned": "Pruned obsolete projections.",
                }[result.status]
            )
        if not args.json and result.projections_reconciled is not None:
            _print_projection_counts(result.projections_reconciled)

    _emit_stdout(_emit)
    return int(result.exit_code)


def _print_mux_result(report: dict[str, object], summary: str | None, *, as_json: bool) -> None:
    if as_json:
        import json

        summary = json.dumps(report)
    if summary is not None:
        _write_text_checked(sys.stdout, summary + "\n")


def _print_mux_cleanup_warning(failure: MuxCleanupFailure, *, as_json: bool) -> None:
    if as_json:
        import json

        message = json.dumps({"warning": {"code": failure.value, "message": failure.message}})
    else:
        message = f"sheba: {failure.message}"
    _write_text_checked(sys.stderr, message + "\n")


def _cmd_mux(args, cmd_argv: list[str]) -> int:
    from sheba.config import load_config
    from sheba.git_identity import inspect_worktree_state_at_fd
    from sheba.mux import create_mux_adapter
    from sheba.mux.base import parse_open_target_spec, validate_mux_title
    from sheba.policy import authorize_cwd_for_mux_or_review, compute_unauthorized_env_names_for_cwd
    from sheba.safeio import (
        open_pinned_directory,
        redact_secret_path,
        reject_protected_path,
    )
    from sheba.types import (
        ExitCode,
        MuxSplitDirection,
        MuxTargetMode,
        ShebaError,
        VisibleRunStatus,
    )

    if args.mux_command != "status":
        validate_mux_title(args.title)
    cwd = _resolve_mux_review_cwd(args.cwd)
    reject_protected_path(cwd)
    env = _environment()

    # Hold one open O_DIRECTORY|O_NOFOLLOW fd across worktree inspection, authorization,
    # scrub computation, AND `_exec` startup handoff so neither an ABA swap nor inode reuse
    # after directory removal can pair the original grant with a replacement directory.
    with open_pinned_directory(cwd) as (pinned_cwd, cwd_fd):
        worktree_state = inspect_worktree_state_at_fd(cwd_fd, pinned_cwd.path)
        loaded_config = load_config(
            pinned_cwd.path,
            env,
            worktree_root=(
                worktree_state.identity.worktree_root
                if worktree_state.identity is not None
                else None
            ),
        )
        worktree = authorize_cwd_for_mux_or_review(
            pinned_cwd.path, loaded_config, require_git=False, worktree_state=worktree_state
        )
        machine = loaded_config.machine_config if loaded_config is not None else None

        target = None
        if args.mux_command == "open":
            authorized_root = worktree.worktree_root if worktree is not None else pinned_cwd.path
            target = parse_open_target_spec(args.file, authorized_root)

        scrub_env_names = tuple(
            sorted(
                compute_unauthorized_env_names_for_cwd(
                    pinned_cwd.path, loaded_config, worktree_state=worktree_state
                )
            )
        )

        adapter, source = create_mux_adapter(args.backend, machine, env)
        if args.mux_command == "status":
            status = adapter.status()
            report = status.to_public_dict()
            summary = (
                f"{report['backend']} server {report['server_instance']!r} "
                f"({len(status.sessions)} sessions, {len(status.panes)} panes)"
            )
            _print_mux_result(report, summary, as_json=args.json)
            return int(ExitCode.SUCCESS)

        target_mode = MuxTargetMode.WINDOW if args.window else MuxTargetMode.PANE
        target_options = {
            "target_mode": target_mode,
            "split": args.split or MuxSplitDirection.RIGHT,
            "size": args.size,
            "title": args.title,
            "focus": not args.no_focus,
            "env": env,
            "scrub_env_names": scrub_env_names,
        }
        report = {
            "schema_version": 1,
            "backend": adapter.backend.value,
            "selection_source": source.value,
            "target_mode": target_mode.value,
        }
        if target is not None:
            target_path, line, col = target
            pane = adapter.open_editor(
                target_path,
                line=line,
                col=col,
                cwd=pinned_cwd,
                **target_options,
            )
            file = redact_secret_path(os.fspath(target_path))
            report.update(file=file, line=line, col=col, pane_id=pane.to_dict(redact=True))
            summary = f"Opened {file!r} in a {adapter.backend} {target_mode}."
            _print_mux_result(report, summary, as_json=args.json)
            return int(ExitCode.SUCCESS)

        pane, outcome = adapter.run_visible(cmd_argv, pinned_cwd, wait=args.wait, **target_options)
    report.update(
        waited=args.wait,
        pane_id=pane.to_dict(redact=True) if pane is not None else None,
        outcome=outcome.to_public_dict() if outcome is not None else None,
    )
    if outcome is not None and outcome.cli_exit_code != ExitCode.SUCCESS:
        _print_mux_result(report, None, as_json=args.json)
        message = {
            VisibleRunStatus.SPAWN_FAILED: "could not start the command in the mux",
            VisibleRunStatus.CLOSED_EXTERNALLY: "mux pane closed before command completion",
            VisibleRunStatus.SERVER_DISCONNECTED: "mux server disconnected before completion",
            VisibleRunStatus.INDETERMINATE: "could not verify mux command completion",
        }[outcome.status]
        raise ShebaError(
            message,
            code=outcome.error_code or outcome.status.value,
            exit_code=outcome.cli_exit_code,
            hint=outcome.cleanup_failure.message if outcome.cleanup_failure is not None else None,
        )

    if outcome is None:
        summary = f"Started command in a {adapter.backend} {target_mode}."
    elif outcome.status is VisibleRunStatus.EXITED:
        summary = f"Command exited with status {outcome.exit_code}."
    else:
        summary = f"Command terminated by signal {outcome.signal}."
    _print_mux_result(report, summary, as_json=args.json)
    if outcome is not None and outcome.cleanup_failure is not None:
        _print_mux_cleanup_warning(outcome.cleanup_failure, as_json=args.json)
    return int(ExitCode.SUCCESS)


def _cmd_review(args) -> int:
    from sheba.review.bridge import DetachedReview, run_review
    from sheba.review.protocol import serialize_review_result
    from sheba.safeio import redact_secret_path
    from sheba.types import ExitCode

    paths: list[str] = []
    grouped_range_ends: list[int] = []
    for group in args.path or ():
        paths.extend(group)
        if len(group) > 1 and ".." in group[-1]:
            grouped_range_ends.append(len(paths) - 1)
    result = run_review(
        _resolve_mux_review_cwd(args.cwd),
        _environment(),
        range_or_path=args.range_or_path,
        base_ref=args.base,
        head_ref=args.head,
        paths=paths,
        grouped_range_ends=grouped_range_ends,
        focus=args.focus,
        annotations=args.annotations,
        cli_target=args.target,
        cli_backend=args.backend,
        wait=args.wait,
        as_json=args.json,
        report_cleanup_failure=lambda failure: _print_mux_cleanup_warning(
            failure, as_json=args.json
        ),
    )
    if isinstance(result, DetachedReview):
        request_path = redact_secret_path(result.request_path)
        result_path = redact_secret_path(result.result_path)
        report = {
            "schema_version": 1,
            "session_id": result.session_id,
            "target_mode": result.target_mode.value,
            "request_path": request_path,
            "result_path": result_path,
            "pane_id": result.pane_id.to_dict(redact=True),
        }
        summary = (
            f"Started review {result.session_id} "
            f"in a {result.pane_id.backend} {result.target_mode}.\n"
            f"Request file {request_path!r}\nResult file {result_path!r}"
        )
        _print_mux_result(report, summary, as_json=args.json)
    elif args.json:
        _write_bytes_checked(sys.stdout, serialize_review_result(result))
    else:
        status = (
            "closed without a result" if result.reason == "closed_without_result" else result.status
        )
        _write_text_checked(sys.stdout, f"Review {result.session_id} {status}.\n")
    return int(ExitCode.SUCCESS)


def _print_error(exc: ShebaError, as_json: bool) -> int:
    from sheba.provenance import redact_private_error_code
    from sheba.safeio import redact_secret_label, redact_secret_path
    from sheba.state import NativeSyncError, NativeTargetError
    from sheba.types import ExitCode, StateIOError

    code = redact_private_error_code(exc.code)
    message = redact_secret_path(redact_secret_label(exc.message))
    if exc.code == "copied_linked_worktree":
        message = (
            "copied or unregistered linked worktree. "
            "Register a valid Git worktree with `git worktree add` before retrying."
        )
    elif exc.hint is not None and code == exc.code:
        hint = redact_secret_path(redact_secret_label(exc.hint))
        message = f"{message}. {hint}"
    if as_json:
        import json

        report = {"error": {"code": code, "message": message}}
        if isinstance(exc, NativeSyncError):
            report.update(
                projections_reconciled=exc.result.projections_reconciled,
                target_results=exc.result.target_results,
                shared_resource_results=exc.result.shared_resource_results,
            )
        elif isinstance(exc, NativeTargetError):
            report.update(target_results=exc.result.target_results)
        payload = json.dumps(report)
    else:
        payload = f"sheba: {message}"
        if isinstance(exc, NativeSyncError):
            counts = exc.result.projections_reconciled
            payload += (
                f"\nProjection cleanup removed {counts['removed_generations']} generations, "
                f"rewrote {counts['rewritten_generations']} generations, "
                f"removed {counts['removed_items']} items and pruned "
                f"{counts['pruned_tombstones']} retired tombstones."
            )
    try:
        _write_text_checked(sys.stderr, payload + "\n")
    except StateIOError:
        return int(ExitCode.IO_OR_CORRUPT_STATE)
    return int(exc.exit_code)


def _print_run_error(exc: ShebaError) -> int:
    from sheba.provenance import redact_private_error_code, redact_scoped_label
    from sheba.types import ExitCode, StateIOError

    label = redact_private_error_code(exc.code)
    if label == exc.code:
        label = redact_scoped_label(label)
    if exc.code in {"ambiguous_launch_host", "unsupported_run_host"}:
        guidance = "Specify pi, codex or agy explicitly."
    elif exc.code == "invalid_arguments":
        guidance = "See sheba run --help."
    elif (
        exc.code == "pi_guardrails_unverified" and getattr(exc, "detail", None) == "source_missing"
    ):
        label += " (source_missing)"
        guidance = (
            f"{_PI_GUARDRAILS_SOURCE_GUIDANCE} "
            "Use `sheba check --host pi --profile daily --surface terminal-tui` or "
            "`sheba doctor --host pi --profile daily --surface terminal-tui` for diagnostics."
        )
    elif exc.code == _PROJECTION_CAPACITY_CODE:
        guidance = (
            "Close sessions using older resources. "
            "Review the native settings writes that sync may perform. If needed, run "
            "`sheba sync --host HOST [--profile PROFILE]` in the affected workspace "
            "to reconcile obsolete projections. If capacity is still exhausted, "
            "see `sheba sync --help` for retired tombstone cleanup requirements."
        )
    else:
        guidance = "Use sheba check or sheba doctor for diagnostics."
    try:
        _write_text_checked(sys.stderr, f"sheba: {label}. {guidance}\n")
    except StateIOError:
        return int(ExitCode.IO_OR_CORRUPT_STATE)
    return int(exc.exit_code)


def _print_output_error(*, as_json: bool) -> int:
    from sheba.types import StateIOError

    return _print_error(
        StateIOError("failed to write output stream", code="output_io_error"), as_json
    )


def main(argv: list[str] | None = None) -> int:
    """Parse and execute a Sheba command, returning its semantic exit code."""
    arguments = sys.argv[1:] if argv is None else argv
    if arguments and arguments[0] == "_exec":
        from sheba.mux.exec_helper import exec_entrypoint

        return exec_entrypoint(arguments[1:])
    if arguments and arguments[0] == "completion":
        from sheba.completion import try_completion

        status = try_completion(arguments)
        if status is not None:
            return status

    from sheba.types import ExitCode, ShebaError, StateIOError

    is_launch = arguments[:1] in (["_launch"], ["_preset-launch"])
    sheba_prefix = arguments[: arguments.index("--")] if "--" in arguments else arguments
    is_run = arguments[:1] == ["run"]
    errors_as_json = not (is_launch or is_run) and "--json" in sheba_prefix
    try:
        if is_launch:
            if arguments[0] == "_preset-launch":
                return _cmd_preset_launch(arguments[1:])
            return _cmd_launch(arguments[1:])
        is_mux_run = arguments[:2] == ["mux", "run"]
        args = _parse_args(sheba_prefix if is_mux_run or is_run else arguments)
        if is_run:
            return _cmd_run(args, arguments[len(sheba_prefix) + 1 :])
        if args.command == "preset" or getattr(args, "preset", None) is not None:
            return _cmd_preset(args)
        if args.command == "mux":
            cmd_argv = arguments[len(sheba_prefix) + 1 :] if is_mux_run else []
            if is_mux_run and not cmd_argv:
                raise _invalid_arguments()
            return _cmd_mux(args, cmd_argv)
        if args.command == "review":
            return _cmd_review(args)
        if args.command == "completion":
            from sheba.completion import emit_completion

            return emit_completion(args.shell)
        if args.command == "bootstrap" or (
            args.command == "import"
            and (args.apply or (args.dry_run and args.json and args.host is not None))
        ):
            return _setup_command(args)
        if args.command == "import":
            return _import_native(args)
        if args.command in _NATIVE_COMMANDS:
            return _native_target(args)
        if args.command == "export-bin":
            from dataclasses import asdict

            from sheba.safeio import path_to_utf8_surrogateescape, redact_secret_path
            from sheba.shim_state import redact_shim_name
            from sheba.shims import export_shims

            report = asdict(
                export_shims(
                    os.getcwd(),
                    _environment(),
                    bin_dir=args.bin_dir,
                    dry_run=args.dry_run,
                    prune=args.prune,
                    force=args.force,
                    include_unverified=args.include_unverified,
                )
            )
            format_path = path_to_utf8_surrogateescape if args.json else (lambda value: value)
            report["bin_dir"] = redact_secret_path(format_path(report["bin_dir"]))
            for entry in report["entries"]:
                entry["path"] = redact_secret_path(format_path(entry["path"]))
            if "pruned" in report:
                report["pruned"] = [redact_shim_name(name) for name in report["pruned"]]
        elif args.command == "init":
            report = _init(args.cwd)
        elif args.command == "grant":
            report = _grant(args)
        elif args.command == "model":
            from dataclasses import asdict

            if args.model_command == "set":
                report = asdict(_model_set(args))
            else:
                from sheba.model_catalog import inspect_models

                report = inspect_models(
                    _resolve_cwd(args.cwd),
                    _environment(),
                    host=args.host,
                    include_catalog=args.model_command == "list",
                ).as_report()
        else:
            report = _check(args)

        def _emit_report() -> None:
            if args.json:
                import json

                print(json.dumps(report))
            elif args.command == "export-bin":
                for entry in report["entries"]:
                    print(entry["path"])
            elif args.command == "init":
                print(f"{report['status'].capitalize()} {report['path']!r}")
            elif args.command == "grant":
                status = report["status"].replace("_", " ")
                print(f"Grant for {report['common_dir_realpath']!r} is {status}.")
                _print_projection_counts(report["projections_reconciled"])
                for field in ("preset_retirement", "projection_cleanup"):
                    if field in report:
                        print(f"{field.replace('_', ' ').capitalize()} {report[field]}.")
                if "running_processes_note" in report:
                    print(report["running_processes_note"])
            elif args.command == "model":
                if args.model_command == "set":
                    _print_model_set(report)
                else:
                    from sheba.model_catalog import print_model_report

                    print_model_report(report)
            else:
                _print_check(report)

        if not args.json and args.command == "export-bin":
            payload = b"".join(os.fsencode(entry["path"]) + b"\n" for entry in report["entries"])
            _write_bytes_checked(sys.stdout, payload)
        else:
            _emit_stdout(_emit_report)
    except ShebaError as exc:
        if is_run or (arguments[:1] == ["_launch"] and exc.code == _PROJECTION_CAPACITY_CODE):
            return _print_run_error(exc)
        return _print_error(exc, errors_as_json)
    except OSError:
        exc = StateIOError("filesystem operation failed", code="filesystem_error")
        return _print_run_error(exc) if is_run else _print_error(exc, errors_as_json)
    except SystemExit as exc:
        code = 0 if exc.code is None else int(exc.code)
        if code == 0:
            try:
                _flush_stdout()
            except (OSError, ValueError):
                _discard_broken_stream(sys.stdout)
                return _print_output_error(as_json=errors_as_json)
        return code

    return int(ExitCode.SUCCESS)
