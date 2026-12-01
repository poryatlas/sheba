"""Sheba's read-only diagnostics and project scaffolding commands."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, NoReturn

from sheba.git_identity import resolve_worktree_details, resolve_worktree_identity
from sheba.hosts import get_adapter
from sheba.safeio import atomic_write_bytes, safe_stat
from sheba.state import (
    BaselineEvaluation,
    evaluate_baseline_readonly,
    load_ledger_readonly,
    resolve_state_dir,
)
from sheba.types import (
    ID_RE,
    VALID_TRUST_STATUSES,
    VALID_UNMET_REASONS,
    CapabilityState,
    ExitCode,
    HostId,
    InvalidInputError,
    ShebaError,
    StateIOError,
)

_PROJECT_CONFIG = "sheba.toml"
_EVIDENCE_REQUIRED = {"schema_version", "entry", "host", "session_id", "cwd", "provider", "model"}
_EVIDENCE_ALLOWED = _EVIDENCE_REQUIRED | {
    "explicit_cli_override",
    "trust_status",
    "capability_supported",
    "unmet_reason",
}


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, _message: str) -> NoReturn:
        # Argparse's default messages can include arbitrary argv values.
        raise InvalidInputError("invalid command line arguments", code="invalid_arguments")


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = _ArgumentParser(prog="sheba", allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser(
        "check", aliases=["doctor"], help="inspect host configuration", allow_abbrev=False
    )
    check.add_argument("--host", choices=list(HostId), default=HostId.PI)
    check.add_argument("--profile", metavar="NAME")
    check.add_argument("--entry", metavar="LABEL")
    check.add_argument("--evidence", metavar="-")
    init = commands.add_parser("init", help="create sheba.toml", allow_abbrev=False)
    for command in (check, init):
        command.add_argument("--cwd", metavar="DIR")
        command.add_argument("--json", action="store_true")
    return parser.parse_args(argv)


def _resolve_cwd(cwd: str | None) -> str:
    try:
        path = os.getcwd() if cwd is None else cwd
        resolved = os.path.realpath(path, strict=True)
        if path and os.path.isdir(resolved):
            return resolved
    except (OSError, ValueError):
        pass
    raise InvalidInputError("cwd must be an existing directory", code="invalid_cwd")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate evidence key")
    return result


def _reject_constant(_value: str) -> NoReturn:
    raise ValueError("non-finite JSON constant")


def _read_evidence(source: str | None) -> dict[str, Any] | None:
    if source is None:
        return None
    if source != "-":
        raise InvalidInputError("unsupported evidence source", code="invalid_evidence")
    try:
        evidence = json.loads(
            sys.stdin.read(), object_pairs_hook=_unique_object, parse_constant=_reject_constant
        )
    except (OSError, ValueError, RecursionError):
        raise InvalidInputError("invalid evidence JSON", code="invalid_evidence") from None

    if not isinstance(evidence, dict) or not (
        _EVIDENCE_REQUIRED <= evidence.keys() <= _EVIDENCE_ALLOWED
    ):
        raise InvalidInputError("invalid evidence fields", code="invalid_evidence")

    cwd = evidence["cwd"]
    provider = evidence["provider"]
    model = evidence["model"]
    trust = evidence.get("trust_status", "unknown")
    supported = evidence.get("capability_supported", True)
    reason = evidence.get("unmet_reason")
    if (
        type(evidence["schema_version"]) is not int
        or evidence["schema_version"] != 1
        or evidence["host"] not in (HostId.PI, HostId.CODEX)
        or any(
            not isinstance(evidence[key], str) or not evidence[key]
            for key in ("entry", "session_id")
        )
        or not isinstance(cwd, str)
        or not cwd.startswith("/")
        or "\0" in cwd
        or (provider is not None and (not isinstance(provider, str) or not provider))
        or (model is not None and not isinstance(model, str))
        or type(evidence.get("explicit_cli_override", False)) is not bool
        or not isinstance(trust, str)
        or trust not in VALID_TRUST_STATUSES
        or type(supported) is not bool
        or (
            reason is not None
            and (supported or not isinstance(reason, str) or reason not in VALID_UNMET_REASONS)
        )
    ):
        raise InvalidInputError("invalid evidence fields", code="invalid_evidence")

    try:
        evidence["cwd"] = os.path.realpath(cwd)
    except (OSError, ValueError):
        raise InvalidInputError("invalid evidence fields", code="invalid_evidence") from None
    return evidence


def _runtime_readout(
    evidence: dict[str, Any] | None,
    *,
    entry: str,
    host: HostId,
    cwd: str,
    declared: dict[str, object] | None,
) -> tuple[dict[str, object], str | None]:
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
    elif declared is not None and (provider, model) != (declared["provider"], declared["model"]):
        status = CapabilityState.FAILED
    else:
        status = CapabilityState.PASSED

    return {
        "status": status,
        "evidence_received": evidence is not None,
        "session_id": readout.get("session_id"),
        "cwd": readout.get("cwd"),
        "provider": provider,
        "model": model,
        "evidence_source": "stdin" if evidence is not None else None,
        "missing": missing,
        "candidate_causes": (
            ["trust_gate", "explicit_cli_override", "cwd_or_instance_mismatch"]
            if status is CapabilityState.UNVERIFIED
            else []
        ),
    }, blocker


def _observe_shim(name: str, env: dict[str, str]) -> dict[str, str]:
    data_home = env.get("XDG_DATA_HOME") or os.path.join(env["HOME"], ".local", "share")
    bin_dir = Path(os.path.realpath(Path(data_home) / "sheba" / "bin"))
    path = bin_dir / name
    try:
        path.lstat()
    except (FileNotFoundError, NotADirectoryError):
        status = "missing"
    else:
        # The export manifest is needed to establish ownership of an existing entry.
        status = "conflict"
    return {"name": name, "path": str(path), "status": status}


def _check(args: argparse.Namespace) -> dict[str, Any]:
    cwd = _resolve_cwd(args.cwd)
    host = HostId(args.host)
    default_shim_name = f"sheba-{host}"
    entry = default_shim_name if args.entry is None else args.entry
    profile = args.profile
    if profile is not None and not ID_RE.fullmatch(profile):
        raise InvalidInputError("invalid profile name", code="invalid_profile")
    evidence = _read_evidence(args.evidence)

    env = dict(os.environ)
    if "HOME" not in env:
        env["HOME"] = str(Path.home())
    observation = get_adapter(host).observe_readonly(cwd, env, None)
    worktree = resolve_worktree_details(cwd)
    ledger = load_ledger_readonly(resolve_state_dir(env))
    target_relpath = observation.observed_target_relpath
    if target_relpath is None and host is HostId.PI:
        target_relpath = ".pi/settings.json"

    baseline = BaselineEvaluation(baseline_status="missing", drifted=False, has_pending=False)
    if worktree is not None and target_relpath is not None:
        identity, git_dir = worktree
        baseline = evaluate_baseline_readonly(
            ledger,
            worktree_root=identity.worktree_root,
            git_dir=git_dir,
            relative_path=target_relpath,
            observed_fields=observation.observed_managed_fields,
            observed_exists=observation.observed_target_relpath is not None,
        )

    declared = None
    blockers = list(observation.blockers)
    if baseline.has_pending:
        blockers.append("unresolved_pending_transaction")
    runtime, evidence_blocker = _runtime_readout(
        evidence, entry=entry, host=host, cwd=cwd, declared=declared
    )
    if evidence_blocker is not None:
        blockers.append(evidence_blocker)

    shim = _observe_shim(default_shim_name if profile is None else f"{host}-{profile}", env)
    if baseline.has_pending:
        next_action = "Run `sheba recover` to reconcile the pending native write transaction."
    elif declared is None and not os.path.lexists(Path(cwd) / _PROJECT_CONFIG):
        next_action = "Run `sheba init` to create a minimal public sheba.toml."
    elif shim["status"] == "missing":
        next_action = "Run `sheba export-bin` to generate host launcher shims."
    else:
        next_action = "Run `sheba check --json` to re-verify host configuration state."

    return {
        "schema_version": 1,
        "host": host,
        "profile": profile,
        "entry": entry,
        "effective_cwd": cwd,
        "declared": declared,
        "on_disk": {
            "provider": observation.provider,
            "model": observation.model,
            "source": observation.source,
            "config_observe_status": observation.config_observe_status,
            "baseline_status": baseline.baseline_status,
            "drifted": baseline.drifted,
            "affected_instances": list(observation.affected_instances),
        },
        "readiness": {
            "host_binary": {
                "status": observation.host_binary_status,
                "version": observation.host_binary_version,
            },
            "provider_url_missing": False,
            "env_vars": [],
            "native_oauth": "unverified",
            "native_trust": {
                "verdict": observation.native_trust_verdict,
                "source": observation.native_trust_source,
            },
            "host_managed_policy": {
                "status": observation.host_managed_policy_status,
                "source": observation.host_managed_policy_source,
            },
        },
        "shim": shim,
        "runtime_observed": runtime,
        "blockers": blockers,
        "next_action": next_action,
    }


def _print_check(report: dict[str, Any]) -> None:
    on_disk, readiness, runtime = (
        report[key] for key in ("on_disk", "readiness", "runtime_observed")
    )
    print(f"{report['host']} diagnostics for {report['entry']!r} in {report['effective_cwd']!r}")
    print("Declared configuration is absent.")
    print(
        f"On-disk configuration {on_disk['config_observe_status']} "
        f"(provider {on_disk['provider']!r}, model {on_disk['model']!r}, "
        f"baseline {on_disk['baseline_status']})"
    )
    binary = readiness["host_binary"]
    print(f"Host binary {binary['status']} (version {binary['version']!r})")
    print(f"Native trust {readiness['native_trust']['verdict']}")
    print(f"Host-managed policy {readiness['host_managed_policy']['status']}")
    print(
        f"Runtime observed {runtime['status']} "
        f"(provider {runtime['provider']!r}, model {runtime['model']!r})"
    )
    print(f"Launcher shim {report['shim']['name']} is {report['shim']['status']}.")
    for blocker in report["blockers"]:
        print(f"Blocker {blocker}")
    print(report["next_action"])


def _init(cwd: str | None) -> dict[str, Any]:
    cwd_real = _resolve_cwd(cwd)
    identity = resolve_worktree_identity(cwd_real)
    root = cwd_real if identity is None else identity.worktree_root
    status = "preserved"
    if safe_stat(root, _PROJECT_CONFIG) is None:
        atomic_write_bytes(root, _PROJECT_CONFIG, b"schema_version = 1\n", mode=0o644)
        status = "created"
    return {"schema_version": 1, "status": status, "path": str(Path(root) / _PROJECT_CONFIG)}


def _print_error(exc: ShebaError, as_json: bool) -> int:
    if as_json:
        print(json.dumps({"error": {"code": exc.code, "message": exc.message}}), file=sys.stderr)
    else:
        print(f"sheba: {exc.message}", file=sys.stderr)
    return int(exc.exit_code)


def main(argv: list[str] | None = None) -> int:
    """Parse and execute a Sheba command, returning its semantic exit code."""
    arguments = sys.argv[1:] if argv is None else argv
    try:
        args = _parse_args(arguments)
        report = _init(args.cwd) if args.command == "init" else _check(args)
    except ShebaError as exc:
        return _print_error(exc, "--json" in arguments)
    except OSError:
        exc = StateIOError("filesystem operation failed", code="filesystem_error")
        return _print_error(exc, "--json" in arguments)
    except SystemExit as exc:
        return int(exc.code)

    if args.json:
        print(json.dumps(report))
    elif args.command == "init":
        print(f"{report['status'].capitalize()} {report['path']!r}")
    else:
        _print_check(report)
    return int(ExitCode.SUCCESS)
