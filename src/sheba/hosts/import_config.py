"""Shared read-only discovery and sanitization for native import proposals."""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from itertools import count
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

from sheba import safeio
from sheba.config import _env_var, normalize_origin, validate_import_proposal
from sheba.hosts.base import AUTH_HEADERS
from sheba.policy import is_approved_cred_ref
from sheba.provenance import redact_path
from sheba.resources.registry import _asset_path
from sheba.shim_state import path_uses_denied_instance_root
from sheba.tomledit import _format_field, _format_key
from sheba.types import (
    ID_RE,
    ExitCode,
    GlobalConfig,
    HostId,
    ImportHostProposal,
    InvalidInputError,
    MachineConfig,
    McpTransport,
    ShebaError,
    SourceLayer,
    Visibility,
)

_ROOT_FIELDS = {
    HostId.PI: "agent_dir",
    HostId.CODEX: "codex_home",
    HostId.DSH: "root_dir",
    HostId.AGY: "root_dir",
}
_HOME_DEFAULTS = {
    HostId.PI: ".pi/agent",
    HostId.CODEX: ".codex",
    HostId.AGY: ".gemini",
}
_DENIED_SHELLS = frozenset(
    [
        "sh",
        "dash",
        "ash",
        "bash",
        "rbash",
        "zsh",
        "fish",
        "ksh",
        "mksh",
        "pdksh",
        "csh",
        "tcsh",
        "busybox",
        "cmd",
        "powershell",
        "pwsh",
        "nu",
        "nushell",
        "elvish",
        "xonsh",
        "ion",
    ]
)
_DENIED_WRAPPERS = frozenset(
    [
        "env",
        "sudo",
        "su",
        "doas",
        "nohup",
        "timeout",
        "stdbuf",
        "xargs",
        "nice",
        "ionice",
        "chroot",
        "exec",
        "python",
        "pypy",
        "node",
        "nodejs",
        "deno",
        "bun",
        "npx",
        "npm",
        "pnpm",
        "yarn",
        "uv",
        "uvx",
        "pipx",
        "ruby",
        "perl",
        "php",
        "lua",
        "awk",
        "gawk",
        "mawk",
        "nawk",
        "sed",
        "ssh",
        "docker",
        "podman",
        "nix",
    ]
)
_DENIED_MCP_COMMAND_BASENAMES = _DENIED_SHELLS | _DENIED_WRAPPERS
_COMMAND_VERSION = re.compile(r"[-_]?[0-9]+(?:\.[0-9]+)*$")
_MCP_BOOLEAN_FLAGS = frozenset(
    [
        "--readonly",
        "--read-only",
        "--stdio",
        "--quiet",
        "--verbose",
        "--debug",
        "--no-telemetry",
        "--disable-telemetry",
    ]
)
_MCP_OPTIONS = frozenset({"--mode", "--transport", "--log-level", "--format"})
_MCP_VALUES = frozenset(
    [
        "readonly",
        "read-only",
        "stdio",
        "streamable-http",
        "debug",
        "info",
        "warn",
        "warning",
        "error",
        "json",
        "text",
    ]
)
_NATIVE_SELECTOR = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,255}")
_CREDENTIAL_QUERY_KEYS = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "auth",
        "authorization",
        "bearer_token",
        "client_secret",
        "id_token",
        "key",
        "password",
        "refresh_token",
        "secret",
        "session_token",
        "token",
    }
)
_CREDENTIAL_KEY_PARTS = (
    "token",
    "api_key",
    "apikey",
    "secret",
    "password",
    "passwd",
    "auth",
    "credential",
)
_IMPORTED_PLACEHOLDER_RE = re.compile(r"\bIMPORTED_(?:PI|CODEX|DSH|AGY)_[0-9]+_TOKEN\b")


def _is_credential_key(key: str) -> bool:
    normalized = key.casefold().replace("-", "_")
    return (
        normalized in _CREDENTIAL_QUERY_KEYS
        or key.casefold() in AUTH_HEADERS
        or any(part in normalized for part in _CREDENTIAL_KEY_PARTS)
    )


def import_table(value: object) -> dict[str, object]:
    return value if isinstance(value, dict) else {}


def import_json(text: str) -> dict[str, object]:
    from sheba.jsonedit import parse_json_object

    return parse_json_object(text.encode("utf-8")).value


def _auth_header_values(value: object) -> Iterator[object]:
    for key, raw in sorted(import_table(value).items()):
        if key.casefold() in AUTH_HEADERS:
            if isinstance(raw, str) and raw[:7].casefold() == "bearer ":
                raw = raw[7:]
            yield raw


def first_auth_header(value: object) -> object:
    return next(_auth_header_values(value), None)


def _strings(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, field in value.items():
            yield from _strings(key)
            yield from _strings(field)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _strings(item)


def _render_tables(tables: Mapping[tuple[str, ...], Mapping[str, object]]) -> str:
    lines = ["schema_version = 1"]
    for path, fields in sorted(tables.items()):
        name = ".".join(map(_format_key, path))
        lines.extend(("", f"[{name}]"))
        lines.extend(_format_field(key, value) for key, value in fields.items())
    return "\n".join(lines) + "\n"


def _safe_selector(value: object) -> bool:
    return (
        isinstance(value, str)
        and _NATIVE_SELECTOR.fullmatch(value) is not None
        and "://" not in value
        and not safeio.contains_native_label_credential(value)
    )


def _literal_id(value: str) -> str:
    return re.sub(r"[^a-z0-9._-]", "-", value.lower())[:64]


def _safe_env(value: object) -> str | None:
    try:
        return _env_var(value)
    except InvalidInputError:
        return None


def _credential_reference(value: str) -> str | None:
    if is_approved_cred_ref(value):
        return value[1:].removeprefix("{").removesuffix("}")
    return None


def _safe_local_path(path: str, env: dict[str, str]) -> str:
    if redact_path(path) != path:
        raise InvalidInputError("unsafe native path")
    safeio.reject_protected_path(path)
    canonical = safeio.realpath_preserving_io(path)
    safeio.reject_protected_path(canonical)
    if (
        redact_path(canonical) != canonical
        or safeio.is_inside_any_git_worktree(path)
        or safeio.paths_overlap_projection_root((path,), env)
    ):
        raise InvalidInputError("unsafe native path")
    return canonical


def _safe_mcp_command(raw: object, env: dict[str, str]) -> str | None:
    if not isinstance(raw, str) or not raw.startswith("/"):
        return None
    try:
        path = _asset_path(raw, "command", SourceLayer.MACHINE)
        canonical = _safe_local_path(path, env)
        _asset_path(canonical, "command", SourceLayer.MACHINE)
        for candidate in (path, canonical):
            base = Path(candidate).name.lower().removesuffix(".exe")
            stem = _COMMAND_VERSION.sub("", base)
            if {base, stem} & _DENIED_MCP_COMMAND_BASENAMES:
                return None
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return path  # The explicit machine path may be installed later.
        if stat.S_ISLNK(info.st_mode):
            info = os.stat(path)
        return path if stat.S_ISREG(info.st_mode) else None
    except (ShebaError, OSError, ValueError) as exc:
        safeio.reraise_if_io_error(exc)
        return None


def _safe_mcp_args(raw: object) -> tuple[list[str], bool]:
    if not isinstance(raw, list):
        return [], True
    args = []
    omitted = False
    index = 0
    while index < len(raw):
        token = raw[index]
        if not isinstance(token, str):
            omitted = True
            index += 1
            continue
        following = raw[index + 1 : index + 2]
        has_value = bool(following) and (
            not isinstance(following[0], str) or not following[0].startswith("-")
        )
        option, equals, value = token.partition("=")
        if option in _MCP_OPTIONS and equals and value in _MCP_VALUES:
            args.append(token)
        elif token in _MCP_OPTIONS and has_value:
            if isinstance(following[0], str) and following[0] in _MCP_VALUES:
                args.extend((token, following[0]))
            else:
                omitted = True
            index += 1
        elif token in _MCP_BOOLEAN_FLAGS and not has_value:
            args.append(token)
        else:
            omitted = True
            if token.startswith("-") and has_value:
                index += 1
        index += 1
    return args, omitted


@dataclass(frozen=True)
class ImportWriteCandidate:
    layer: str
    section: str
    name: str
    fields: dict[str, object]


class ImportProposalBuilder:
    """Collect sanitized declarations with layer and reference decisions applied together."""

    def __init__(
        self,
        host: HostId,
        root: Path,
        env: dict[str, str],
        global_config: GlobalConfig | None,
    ) -> None:
        self.host = host
        self.root = root
        self.env = env
        self.trusted_public_providers = {
            name: provider
            for name, provider in (global_config or GlobalConfig()).providers.items()
            if provider.visibility is Visibility.PUBLIC
        }
        self.inline_credentials: set[str] = set()
        self.reserved_env_names = set(env)
        self.public: dict[tuple[str, ...], dict[str, object]] = {
            ("defaults",): {"host": host.value}
        }
        self.machine: dict[tuple[str, ...], dict[str, object]] = {}
        self.redactions: list[dict[str, str]] = []
        self.diagnostics: list[dict[str, str]] = []
        self.credential_index = 0
        self.reused_public_providers: set[str] = set()
        self.write_providers: dict[str, str] = {}
        self.write_candidates: list[ImportWriteCandidate] = []
        self.write_conflict = False

    def reserve_placeholders(
        self, documents: dict[str, dict[str, object]], machine_config: MachineConfig | None
    ) -> None:
        # Reserve every generated-namespace placeholder referenced in any inspected host
        # document or configured Machine binding so multi-host imports never collide.
        for text in _strings(documents):
            self.reserved_env_names.update(_IMPORTED_PLACEHOLDER_RE.findall(text))
        if machine_config is not None:
            for bindings in (machine_config.providers, machine_config.mcps, machine_config.mcp_env):
                self.reserved_env_names.update(
                    binding.env_var for binding in bindings.values() if binding.env_var is not None
                )

    def collect_credentials(self, values: Iterable[object]) -> None:
        for raw in values:
            if not isinstance(raw, str) or not (value := raw.strip()):
                continue
            if not is_approved_cred_ref(value):
                self.inline_credentials.add(value)
            scheme, _, payload = value.partition(" ")
            if (
                scheme.casefold() in {"bearer", "basic"}
                and (payload := payload.strip())
                and not is_approved_cred_ref(payload)
            ):
                self.inline_credentials.add(payload)

    def collect_endpoint_credentials(self, url: object) -> None:
        if not isinstance(url, str):
            return
        try:
            parts = urlsplit(url)
        except ValueError:
            return
        self.collect_credentials(
            unquote(value) for value in (parts.username, parts.password) if value is not None
        )
        self.collect_credentials(
            value
            for key, value in parse_qsl(parts.query)
            if key.casefold().replace("-", "_") in _CREDENTIAL_QUERY_KEYS
        )

    def collect_query_param_credentials(self, params: object) -> None:
        self.collect_credentials(
            value
            for key, value in import_table(params).items()
            if isinstance(key, str)
            and (
                _is_credential_key(key)
                or (isinstance(value, str) and safeio.contains_native_label_credential(value))
            )
        )

    def collect_mcp_credentials(self, servers: object) -> None:
        for raw in import_table(servers).values():
            spec = import_table(raw)
            self.collect_credentials(
                value
                for key, value in import_table(spec.get("env")).items()
                if isinstance(key, str)
                and (
                    _is_credential_key(key)
                    or (isinstance(value, str) and safeio.contains_native_label_credential(value))
                )
            )
            self.collect_query_param_credentials(spec.get("query_params"))
            for key in ("headers", "http_headers"):
                self.collect_credentials(_auth_header_values(spec.get(key)))
            for key in ("url", "serverUrl"):
                self.collect_endpoint_credentials(spec.get(key))

    def contains_inline_credential(self, value: str) -> bool:
        if not self.inline_credentials:
            return False
        decoded = unquote(value)
        return any(secret in value or secret in decoded for secret in self.inline_credentials)

    def redact(self, field: str, reason: str, **details: str) -> None:
        self.redactions.append({"field": field, "reason": reason, **details})

    def diagnostic(self, field: str, code: str, **details: str) -> None:
        self.diagnostics.append({"field": field, "code": code, **details})

    def entries(self, raw: object, field: str):
        for name, fields in sorted(import_table(raw).items()):
            if (
                not ID_RE.fullmatch(name)
                or safeio.contains_native_label_credential(name)
                or self.contains_inline_credential(name)
            ):
                self.redact(field, "omitted_unsafe_identifier")
            elif isinstance(fields, dict):
                yield name, fields

    def credential(
        self, field: str, *, inline: object = None, env_name: object = None
    ) -> str | None:
        if isinstance(inline, str) and inline.strip():
            if (reference := _credential_reference(inline)) is not None:
                env_name = reference
            else:
                self.collect_credentials((inline,))
                while True:
                    self.credential_index += 1
                    name = f"IMPORTED_{self.host.upper()}_{self.credential_index}_TOKEN"
                    if name not in self.reserved_env_names:
                        break
                self.redact(field, "inline_credential_redacted", suggested_env_var=name)
                return name
        if env_name is not None:
            name = _safe_env(env_name)
            if name is None or self.contains_inline_credential(name):
                self.redact(field, "omitted_unsafe_env_var")
                return None
            return name
        return None

    def _add_binding(
        self,
        section: str,
        name: str,
        fields: dict[str, object],
        *,
        public: bool = False,
    ) -> str:
        layer = self.public if public else self.machine
        original = name
        for suffix in count(2):
            path = (section, name)
            reserved = (
                section == "providers" and not public and name in self.trusted_public_providers
            )
            if not reserved and path not in self.machine and path not in self.public:
                layer[path] = fields
                return name
            if layer.get(path) == fields:
                return name
            ending = f"-{suffix}"
            name = original[: 64 - len(ending)] + ending
        raise AssertionError("unreachable")

    def provider(
        self,
        name: str,
        field: str,
        *,
        url: object = None,
        credential: str | None = None,
        protocol: str = "openai-compatible",
        auth_kind: str = "none",
        http_mcp: bool = False,
        verified_env: bool = False,
        verified_no_auth: bool = False,
    ) -> str | None:
        origin = None
        if url is not None:
            try:
                if (
                    not isinstance(url, str)
                    or safeio.contains_native_label_credential(url)
                    or safeio.contains_native_label_credential(unquote(url))
                    or self.contains_inline_credential(url)
                ):
                    raise InvalidInputError("unsafe endpoint")
                origin = normalize_origin(url)
                if self.contains_inline_credential(origin):
                    raise InvalidInputError("unsafe endpoint")
            except InvalidInputError:
                self.redact(field, "omitted_unsafe_endpoint")
                return None
        trusted = self.trusted_public_providers.get(name)
        if (
            origin is not None
            and (
                credential is None
                or (
                    verified_env
                    and trusted is not None
                    and trusted.auth_kind == "api-key"
                    and trusted.protocol == protocol
                )
            )
            and trusted is not None
            and trusted.base_url == url
            and (not trusted.hosts or self.host in trusted.hosts)
            and (not http_mcp or trusted.auth_kind in {"api-key", "none"})
        ):
            fields = {
                "protocol": trusted.protocol,
                "auth_kind": trusted.auth_kind,
                "base_url": trusted.base_url,
                "visibility": Visibility.PUBLIC.value,
            }
            if trusted.hosts:
                fields["hosts"] = [host.value for host in trusted.hosts]
            binding = self._add_binding("providers", name, fields, public=True)
            if trusted.protocol == protocol and (
                (verified_env and trusted.auth_kind == "api-key")
                or (verified_no_auth and trusted.auth_kind == "none")
            ):
                self.reused_public_providers.add(name)
                self.write_providers[binding] = "global"
                self.write_conflict |= binding != name
            return binding

        fields = {
            "protocol": protocol,
            "auth_kind": "api-key" if credential else auth_kind,
            "visibility": Visibility.GRANTED_PROJECTS.value,
            "hosts": [self.host.value],
        }
        if origin is not None:
            fields.update(base_url=url, allowed_origins=[origin])
            self.diagnostic(
                field,
                "unclassified_endpoint_defaulted_machine",
                hint="Review the endpoint before declaring it public in global/config.toml.",
            )
        if credential:
            fields["env_var"] = credential
        binding = self._add_binding("providers", name, fields)
        if origin is not None and verified_env and credential is not None:
            self.write_conflict |= binding != name
            self.write_providers[binding] = "machine"
            self.write_candidates.append(ImportWriteCandidate("machine", "providers", name, fields))
        elif not http_mcp:
            self.diagnostic(field, "import_binding_not_verified")
        return binding

    def model(
        self,
        remote_id: object,
        provider: str | None,
        field: str,
        *,
        default: bool = False,
        native: dict[str, object] | None = None,
    ) -> None:
        if remote_id is None:
            return
        if not _safe_selector(remote_id) or self.contains_inline_credential(remote_id):
            self.redact(field, "omitted_unsafe_model")
            return
        model_id = _literal_id(remote_id)
        if safeio.contains_native_label_credential(model_id) or self.contains_inline_credential(
            model_id
        ):
            self.redact(field, "omitted_unsafe_model")
            return
        if provider is None:
            self.diagnostic(field, "omitted_unbound_model")
            return
        public = ("providers", provider) in self.public
        visibility = Visibility.PUBLIC if public else Visibility.GRANTED_PROJECTS
        fields = {
            "remote_id": remote_id,
            "provider": provider,
            "visibility": visibility.value,
            "hosts": [self.host.value],
        }
        name = self._add_binding("models", model_id, fields, public=public)
        if provider in self.write_providers:
            layer_name = self.write_providers[provider]
            self.write_conflict |= name != model_id
            self.write_candidates.append(
                ImportWriteCandidate(layer_name, "models", model_id, fields)
            )
        layer = self.public if public else self.machine
        if default:
            layer.setdefault(("defaults",), {})["model"] = name
        if native:
            layer["models", name, "native", self.host.value] = native

    def plugin(self, ref: str, enabled: bool, field: str, *, name: str | None = None) -> None:
        name = name or _literal_id(ref)
        if not ID_RE.fullmatch(name) or any(
            safeio.contains_native_label_credential(value) or self.contains_inline_credential(value)
            for value in (name, ref)
        ):
            self.redact(field, "omitted_unsafe_plugin")
            return
        self._add_binding(
            "plugins",
            name,
            {
                "host": self.host.value,
                "native_ref": ref,
                "enabled_by_default": enabled,
                "visibility": Visibility.GRANTED_PROJECTS.value,
            },
        )

    def extension(self, raw: object) -> None:
        if not isinstance(raw, str) or not raw:
            return
        enabled = not raw.startswith("!")
        try:
            path = raw.removeprefix("!")
            if not path or "://" in path:
                raise InvalidInputError("unsafe extension path")
            safeio.reject_path_interpolation(path)
            path = os.path.abspath(self.root / _expand_home(path, self.env))
            _safe_local_path(path, self.env)
        except (ShebaError, OSError, ValueError) as exc:
            safeio.reraise_if_io_error(exc)
            self.redact("extensions", "omitted_unsafe_plugin")
            return
        self.plugin(path, enabled, "extensions", name=_literal_id(Path(path).stem))

    def mcp(self, name: str, field: str, spec: dict[str, object], *, url: object) -> None:
        if url is not None and "command" in spec:
            self.redact(field, "omitted_ambiguous_mcp_transport")
            return
        fields = {"visibility": Visibility.GRANTED_PROJECTS.value, "hosts": [self.host.value]}
        if type(spec.get("enabled")) is bool:
            fields["enabled_by_default"] = spec["enabled"]

        if url is not None:
            credential = self.credential(
                field + ".credential",
                inline=first_auth_header(spec.get("headers", spec.get("http_headers"))),
                env_name=spec.get("bearer_token_env_var"),
            )
            endpoint = self.provider(
                name, field + ".url", url=url, credential=credential, http_mcp=True
            )
            if endpoint is None:
                return
            fields.update(transport=McpTransport.STREAMABLE_HTTP.value, endpoint_ref=endpoint)
        else:
            command = _safe_mcp_command(spec.get("command"), self.env)
            if command is None or self.contains_inline_credential(command):
                self.redact(field, "omitted_unbound_mcp_command")
                self.diagnostic(
                    field,
                    "omitted_unbound_mcp_command",
                    hint="Declare a trusted absolute dedicated MCP executable in host.toml.",
                )
                return
            args, omitted = _safe_mcp_args(spec.get("args", []))
            if any(redact_path(arg) != arg or self.contains_inline_credential(arg) for arg in args):
                args, omitted = [], True
            if omitted:
                self.redact(field, "omitted_unverified_mcp_arg")
                self.diagnostic(
                    field,
                    "omitted_unverified_mcp_arg",
                    hint="Review omitted arguments and bind credentials via [mcp_env.*].",
                )
            fields.update(transport=McpTransport.STDIO.value, command=command, args=args)
            self._mcp_env(name, field, spec, fields)
        self._add_binding("mcps", name, fields)

    def _mcp_env(
        self, name: str, field: str, spec: dict[str, object], fields: dict[str, object]
    ) -> None:
        candidates = []
        env_vars = spec.get("env_vars")
        if isinstance(env_vars, list):
            candidates.extend(
                self.credential(field + ".env_vars", env_name=raw) for raw in env_vars
            )
        for destination, value in import_table(spec.get("env")).items():
            if not isinstance(value, str) or not value.strip():
                continue
            reference = _credential_reference(value)
            if reference is not None and reference != destination:
                self.diagnostic(
                    field + ".env",
                    "omitted_renamed_mcp_env_var",
                    hint="Configure renamed MCP environment mappings manually.",
                )
                continue
            env_name = self.credential(field + ".env", env_name=destination)
            if env_name is not None:
                candidates.append(env_name)
                if reference is None:
                    self.redact(
                        field + ".env", "inline_credential_redacted", suggested_env_var=env_name
                    )
        names = tuple(dict.fromkeys(item for item in candidates if item is not None))
        if names:
            ref = self._add_binding(
                "mcp_env",
                name,
                {
                    "env_var": names[0],
                    "visibility": Visibility.GRANTED_PROJECTS.value,
                    "hosts": [self.host.value],
                },
            )
            fields["env_ref"] = ref
        if len(names) > 1:
            self.redact(field, "omitted_additional_mcp_env_var")

    def proposal(self) -> ImportHostProposal:
        for path, fields in self.public.items():
            if path[0] != "providers":
                continue
            trusted = self.trusted_public_providers.get(path[1]) if len(path) == 2 else None
            if (
                trusted is None
                or trusted.base_url is None
                or fields.get("base_url") != trusted.base_url
            ):
                raise InvalidInputError(
                    "untrusted public provider in import proposal",
                    code="untrusted_public_import_provider",
                )
        if any(map(self.contains_inline_credential, _strings((self.public, self.machine)))):
            raise InvalidInputError(
                "inline credential in import proposal", code="unsafe_import_proposal"
            )
        for entry in (*self.redactions, *self.diagnostics):
            if self.contains_inline_credential(entry["field"]):
                entry["field"] = "<redacted>"
            if (env_name := entry.get("suggested_env_var")) is not None and (
                self.contains_inline_credential(env_name)
            ):
                del entry["suggested_env_var"]
        snippets = {"global": _render_tables(self.public), "machine": _render_tables(self.machine)}
        validate_import_proposal(snippets)
        return ImportHostProposal(
            self.host,
            "ok",
            snippets,
            tuple(self.redactions),
            tuple(self.diagnostics),
            ExitCode.SUCCESS,
        )


def _expand_home(path: str, env: dict[str, str]) -> str:
    if path == "~" or path.startswith("~/"):
        try:
            home = safeio.resolve_home_dir(env)
        except RuntimeError:
            home = ""
        if not home:
            raise InvalidInputError(
                "home directory unavailable", code="native_import_home_unavailable"
            )
        return os.path.join(home, path[2:])
    return path


def _check_directory(path: Path) -> os.stat_result | None:
    safeio.reject_protected_path(path)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        info = None
    if info is not None and not stat.S_ISDIR(info.st_mode):
        raise InvalidInputError("native import root must be a real directory")
    if safeio.is_inside_any_git_worktree(path):
        raise InvalidInputError(
            "native import root is inside a Git worktree", code="native_import_git_root"
        )
    safeio.reject_protected_path(safeio.realpath_preserving_io(path))
    return info


@dataclass
class PreparedImportHost:
    """Validated native documents and collected credentials awaiting proposal emission."""

    host: HostId
    builder: ImportProposalBuilder
    documents: dict[str, dict[str, object]]
    extract: Callable[[ImportProposalBuilder, dict[str, dict[str, object]]], None] | None
    selected: str | None
    root_field: str


def _import_error_proposal(host: HostId, field: str, exc: Exception) -> ImportHostProposal:
    if isinstance(exc, ShebaError):
        code = exc.exit_code
        diagnostic = (
            "native_import_io_error"
            if isinstance(exc, safeio.PathError) and code == ExitCode.IO_OR_CORRUPT_STATE
            else exc.code
        )
    elif isinstance(exc, OSError):
        code = (
            ExitCode.IO_OR_CORRUPT_STATE
            if safeio.is_io_oserror(exc)
            else ExitCode.INVALID_INPUT_OR_SECURITY
        )
        diagnostic = (
            "native_import_io_error"
            if code == ExitCode.IO_OR_CORRUPT_STATE
            else "unsafe_native_import_path"
        )
    elif isinstance(exc, RuntimeError):
        code = ExitCode.INVALID_INPUT_OR_SECURITY
        diagnostic = "unresolvable_home_directory"
    else:
        code = ExitCode.INVALID_INPUT_OR_SECURITY
        diagnostic = "invalid_native_import_config"
    if code != ExitCode.IO_OR_CORRUPT_STATE:
        code = ExitCode.INVALID_INPUT_OR_SECURITY
    return ImportHostProposal(
        host, "error", None, (), ({"field": field, "code": diagnostic},), code
    )


def prepare_import_host(
    host: HostId,
    env: dict[str, str],
    machine_config: MachineConfig | None,
    global_config: GlobalConfig | None = None,
    *,
    files: Mapping[str, Callable[[str], dict[str, object]]],
    collect: Callable[[ImportProposalBuilder, dict[str, dict[str, object]]], None] | None = None,
    extract: Callable[[ImportProposalBuilder, dict[str, dict[str, object]]], None] | None = None,
) -> ImportHostProposal | PreparedImportHost:
    """Gate all allowlisted directories, read documents once, and pre-collect credentials."""
    absent = ImportHostProposal(host, "absent", None, (), (), ExitCode.SUCCESS)
    root_field = _ROOT_FIELDS[host]
    settings = machine_config.hosts.get(host) if machine_config is not None else None
    configured = getattr(settings, root_field, None)
    env_name = safeio.native_root_env_var(host)
    ambient = env.get(env_name) if env_name is not None else None
    relative_default = _HOME_DEFAULTS.get(host)
    selected = configured or ambient
    if not selected and relative_default is None:
        return absent

    field = f"hosts.{host}.{root_field}"
    try:
        if selected:
            selected_path = safeio.reject_path_interpolation(selected)
            resolved_selected = (
                _expand_home(selected_path, env) if host is HostId.PI else selected_path
            )
        else:
            resolved_selected = _expand_home(f"~/{relative_default}", env)
        root = Path(os.path.abspath(resolved_selected))
        ambient_root = (
            (_expand_home(ambient, env) if host is HostId.PI else ambient) if ambient else None
        )
        paths = {rel: root / rel for rel in files}
        parents = dict.fromkeys(
            (
                root,
                *(
                    parent
                    for path in paths.values()
                    for parent in path.parents
                    if parent.is_relative_to(root)
                ),
            )
        )
        if safeio.paths_overlap_projection_root((ambient_root, *parents), env):
            raise InvalidInputError(
                "native import root overlaps a projection", code="native_import_projection_root"
            )
        excluded_roots = (
            tuple(
                instance.root_dir
                for host_settings in machine_config.hosts.values()
                for instance in host_settings.instances.values()
            )
            if machine_config is not None
            else ()
        )

        def require_unexcluded(paths: Iterable[Path | str]) -> None:
            if path_uses_denied_instance_root(paths, excluded_roots, check_overlap=True):
                raise InvalidInputError(
                    "native import root overlaps a configured instance",
                    code="native_import_instance_root",
                )

        require_unexcluded(parents)
        directory_stats = {parent: _check_directory(parent) for parent in parents}
        documents = {}
        for rel, path in paths.items():
            field = rel
            expected = directory_stats[path.parent]
            if expected is None:
                continue
            directory = safeio.realpath_preserving_io(path.parent)
            require_unexcluded((path.parent, directory))
            with safeio._redact_os_errors(), safeio._directory_fd(directory) as fd:
                current = _check_directory(path.parent)
                if current is None or not (
                    os.path.samestat(expected, current) and os.path.samestat(expected, os.fstat(fd))
                ):
                    raise InvalidInputError("native import directory changed")
                if safeio.paths_overlap_projection_root(
                    (ambient_root, path.parent, directory), env
                ):
                    raise InvalidInputError(
                        "native import root overlaps a projection",
                        code="native_import_projection_root",
                    )
                try:
                    raw, _ = safeio.safe_read_bytes_at(fd, path.name)
                except FileNotFoundError:
                    continue
            documents[rel] = files[rel](raw.decode("utf-8"))
        if not documents:
            return absent
        field = "proposal_toml"
        builder = ImportProposalBuilder(host, root, env, global_config)
        builder.reserve_placeholders(documents, machine_config)
        if collect is not None:
            collect(builder, documents)
        return PreparedImportHost(host, builder, documents, extract, selected, root_field)
    except (ShebaError, OSError, ValueError, RecursionError, RuntimeError) as exc:
        return _import_error_proposal(host, field, exc)


def finalize_import_host(prepared: PreparedImportHost) -> ImportHostProposal:
    """Emit and self-validate a prepared host proposal using shared credentials/reservations."""
    builder = prepared.builder
    try:
        if prepared.extract is not None:
            prepared.extract(builder, prepared.documents)
        if prepared.selected:
            canonical = safeio.realpath_preserving_io(builder.root)
            if any(
                redact_path(path) != path or builder.contains_inline_credential(path)
                for path in (str(builder.root), canonical)
            ):
                builder.redact(
                    f"hosts.{prepared.host}.{prepared.root_field}", "omitted_unsafe_root_override"
                )
            else:
                builder.machine["hosts", prepared.host.value] = {
                    prepared.root_field: str(builder.root)
                }
        return builder.proposal()
    except (ShebaError, OSError, ValueError, RecursionError, RuntimeError) as exc:
        return _import_error_proposal(prepared.host, "proposal_toml", exc)


def read_import_proposal(
    host: HostId,
    env: dict[str, str],
    machine_config: MachineConfig | None,
    global_config: GlobalConfig | None = None,
    *,
    files: Mapping[str, Callable[[str], dict[str, object]]],
    collect: Callable[[ImportProposalBuilder, dict[str, dict[str, object]]], None] | None = None,
    extract: Callable[[ImportProposalBuilder, dict[str, dict[str, object]]], None] | None = None,
) -> ImportHostProposal:
    """Gate all allowlisted directories before opening a native file."""
    prepared = prepare_import_host(
        host,
        env,
        machine_config,
        global_config,
        files=files,
        collect=collect,
        extract=extract,
    )
    if isinstance(prepared, ImportHostProposal):
        return prepared
    return finalize_import_host(prepared)


def run_import_hosts(
    adapters: Iterable[object],
    env: dict[str, str],
    machine_config: MachineConfig | None,
    global_config: GlobalConfig | None = None,
) -> tuple[ImportHostProposal, ...]:
    """Run multi-host dry-run import sharing cross-host credentials and placeholder reservations."""
    staged = [
        adapter.prepare_import_observations(env, machine_config, global_config)
        for adapter in adapters
    ]
    prepared_items = [item for item in staged if isinstance(item, PreparedImportHost)]
    if prepared_items:
        shared_credentials: set[str] = set().union(
            *(item.builder.inline_credentials for item in prepared_items)
        )
        shared_reserved: set[str] = set().union(
            *(item.builder.reserved_env_names for item in prepared_items)
        )
        for item in prepared_items:
            item.builder.inline_credentials.update(shared_credentials)
            item.builder.reserved_env_names.update(shared_reserved)
    return tuple(
        finalize_import_host(item) if isinstance(item, PreparedImportHost) else item
        for item in staged
    )
