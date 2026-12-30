"""Closed TOML configuration layers and Phase 1 preference resolution."""

from __future__ import annotations

import ipaddress
import os
import re
import tomllib
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass, replace
from functools import partial
from itertools import pairwise
from pathlib import Path, PureWindowsPath
from unicodedata import bidirectional, category, combining, normalize
from urllib.parse import unquote, urlsplit

from sheba.safeio import (
    _redact_os_errors,
    contains_secret_component,
    decode_toml_path,
    directories_overlap,
    is_io_oserror,
    is_protected_segment,
    normalize_local_unix_socket_path,
    paths_overlap_projection_root,
    realpath_preserving_io,
    reject_path_interpolation,
    safe_read_bytes,
    safe_read_text,
    safe_stat,
    sha256_bytes,
)
from sheba.surfaces import (
    GUARDRAILS_PACKAGE,
    PI_GUARDRAILS,
    guardrails_reference,
    invalid_component_surfaces,
    parse_surfaces,
)
from sheba.types import (
    BARE_EXEC_NAME_RE,
    CODEX_NATIVE_PROFILE_RE,
    ENV_VAR_RE,
    HEX32_RE,
    ID_RE,
    MUX_SESSION_NAME_RE,
    PLUGIN_ID_RE,
    RESERVED_DEFAULT_SHIM_NAMES,
    RESERVED_ENV_VAR_PREFIXES,
    RESERVED_ENV_VARS,
    REVIEW_CMD_RE,
    REVIEW_MODULE_RE,
    REX_TIMEOUT_RANGE,
    TMUX_SOCKET_NAME_RE,
    VALID_AUTH_KINDS,
    VALID_CODEX_REASONING_EFFORTS,
    VALID_PI_MAX_TOKENS_FIELDS,
    VALID_PI_THINKING_LEVELS,
    VALID_PROTOCOLS,
    VALID_REASONING_EFFORTS,
    VALID_SCOPE_PREFIXES,
    AgyModelNativeCompat,
    ArgPrecedence,
    CloneGrant,
    CloneIdentityRecord,
    CloneOverride,
    CodexModelNativeCompat,
    ConflictOrDeniedError,
    ExitCode,
    GlobalConfig,
    HostHostConfig,
    HostId,
    HostInstance,
    InvalidInputError,
    LoadedConfig,
    MachineConfig,
    McpEnvBinding,
    MissingBindingError,
    ModelBinding,
    ModelTemplate,
    MuxBackendId,
    MuxConfig,
    PathError,
    PiModelNativeCompat,
    PiProfileConfig,
    PiResourceLoading,
    PluginDeclaration,
    ProfileConfig,
    ProjectConfig,
    ProjectHostSelection,
    ProvenanceField,
    ProviderRoute,
    ResourceKind,
    ReviewHookMode,
    ReviewPluginConfig,
    ReviewTargetMode,
    RexBackendConfig,
    SharedResourceSelection,
    SourceLayer,
    Surface,
    TmuxBackendConfig,
    Visibility,
)

type TomlTable = dict[str, object]

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
AGY_EFFORTS = frozenset({"none", "low", "medium", "high", "xhigh", "max"})
AGY_MODES = frozenset({"accept-edits", "auto", "plan"})
AGY_MANAGED_PLUGIN_PREFIXES = ("sheba-skill-", "sheba-rule-")
_URL_USERINFO = re.compile(r"://[^/\s?#]*@")
_URL_AUTHORITY = re.compile(r"(?:\[([0-9a-fA-F:.]+)\]|([^:/@?#\\\[\]\s]+))(?::[0-9]+)?")
_URL_DOMAIN_LABEL = re.compile(r"[a-z0-9_-]+")
_IPV4_HEX_PART = re.compile(r"0x[0-9a-f]*")
_IDNA_DOTS = str.maketrans("。．｡", "...")
# UTS #46 (Unicode 17) ignored code points and exclusions beyond category and dot checks.
_IDNA_IGNORED = re.compile(
    r"[\u00ad\u034f\u115f-\u1160\u17b4-\u17b5\u180b-\u180f\u200b"
    r"\u2060-\u2064\u206a-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0"
    r"\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0100-\U000e01ef]"
)
_IDNA_EXCLUDED = re.compile(r"[\u2ff0-\u2fff\u31ef\ufe12\ufffc\ufffd]")
# Joining_Type ranges from Unicode 17.0.0 DerivedJoiningType.txt.
# https://www.unicode.org/Public/17.0.0/ucd/extracted/DerivedJoiningType.txt
# Copyright © 2025 Unicode, Inc. (Unicode License V3)
#
# Permission is hereby granted, free of charge, to any person obtaining a
# copy of data files and any associated documentation (the "Data Files") or
# software and any associated documentation (the "Software") to deal in the
# Data Files or Software without restriction, including without limitation
# the rights to use, copy, modify, merge, publish, distribute, and/or sell
# copies of the Data Files or Software, and to permit persons to whom the
# Data Files or Software are furnished to do so, provided that either (a)
# this copyright and permission notice appear with all copies of the Data
# Files or Software, or (b) this copyright and permission notice appear in
# associated Documentation.
#
# THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
# KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
# THIRD PARTY RIGHTS.
#
# IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
# BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
# OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
# WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
# ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
# FILES OR SOFTWARE.
#
# Except as contained in this notice, the name of a copyright holder shall
# not be used in advertising or otherwise to promote the sale, use or other
# dealings in these Data Files or Software without prior written
# authorization of the copyright holder.
_IDNA_JOINING_TYPES = re.compile(
    r"(?P<L>[\ua872\U00010acd\U00010ad7\U00010d00\U00010fcb])|"
    r"(?P<D>[\u0620\u0626\u0628\u062a-\u062e\u0633-\u063f\u0641-\u0647\u0649-\u064a"
    r"\u066e-\u066f\u0678-\u0687\u069a-\u06bf\u06c1-\u06c2\u06cc\u06ce\u06d0-\u06d1"
    r"\u06fa-\u06fc\u06ff\u0712-\u0714\u071a-\u071d\u071f-\u0727\u0729\u072b\u072d-\u072e"
    r"\u074e-\u0758\u075c-\u076a\u076d-\u0770\u0772\u0775-\u0777\u077a-\u077f\u07ca-\u07ea"
    r"\u0841-\u0845\u0848\u084a-\u0853\u0855\u0860\u0862-\u0865\u0868\u0886\u0889-\u088d\u088f"
    r"\u08a0-\u08a9\u08af-\u08b0\u08b3-\u08b8\u08ba-\u08c8\u1807\u1820-\u1878\u1887-\u18a8"
    r"\u18aa\ua840-\ua871\U00010ac0-\U00010ac4\U00010ad3-\U00010ad6\U00010ad8-\U00010adc"
    r"\U00010ade-\U00010ae0\U00010aeb-\U00010aee\U00010b80\U00010b82\U00010b86-\U00010b88"
    r"\U00010b8a-\U00010b8b\U00010b8d\U00010b90\U00010bad-\U00010bae\U00010d01-\U00010d21"
    r"\U00010d23\U00010ec3-\U00010ec4\U00010ec6-\U00010ec7\U00010f30-\U00010f32"
    r"\U00010f34-\U00010f44\U00010f51-\U00010f53\U00010f70-\U00010f73\U00010f76-\U00010f81"
    r"\U00010fb0\U00010fb2-\U00010fb3\U00010fb8\U00010fbb-\U00010fbc\U00010fbe-\U00010fbf"
    r"\U00010fc1\U00010fc4\U00010fca\U0001e900-\U0001e943])|"
    r"(?P<R>[\u0622-\u0625\u0627\u0629\u062f-\u0632\u0648\u0671-\u0673\u0675-\u0677"
    r"\u0688-\u0699\u06c0\u06c3-\u06cb\u06cd\u06cf\u06d2-\u06d3\u06d5\u06ee-\u06ef\u0710"
    r"\u0715-\u0719\u071e\u0728\u072a\u072c\u072f\u074d\u0759-\u075b\u076b-\u076c\u0771"
    r"\u0773-\u0774\u0778-\u0779\u0840\u0846-\u0847\u0849\u0854\u0856-\u0858\u0867"
    r"\u0869-\u086a\u0870-\u0882\u088e\u08aa-\u08ac\u08ae\u08b1-\u08b2\u08b9\U00010ac5"
    r"\U00010ac7\U00010ac9-\U00010aca\U00010ace-\U00010ad2\U00010add\U00010ae1\U00010ae4"
    r"\U00010aef\U00010b81\U00010b83-\U00010b85\U00010b89\U00010b8c\U00010b8e-\U00010b8f"
    r"\U00010b91\U00010ba9-\U00010bac\U00010d22\U00010ec2\U00010f33\U00010f54"
    r"\U00010f74-\U00010f75\U00010fb4-\U00010fb6\U00010fb9-\U00010fba\U00010fbd"
    r"\U00010fc2-\U00010fc3\U00010fc9])|"
    r"(?P<T>[\u00ad\u0300-\u036f\u0483-\u0489\u0591-\u05bd\u05bf\u05c1-\u05c2\u05c4-\u05c5"
    r"\u05c7\u0610-\u061a\u061c\u064b-\u065f\u0670\u06d6-\u06dc\u06df-\u06e4\u06e7-\u06e8"
    r"\u06ea-\u06ed\u070f\u0711\u0730-\u074a\u07a6-\u07b0\u07eb-\u07f3\u07fd\u0816-\u0819"
    r"\u081b-\u0823\u0825-\u0827\u0829-\u082d\u0859-\u085b\u0897-\u089f\u08ca-\u08e1"
    r"\u08e3-\u0902\u093a\u093c\u0941-\u0948\u094d\u0951-\u0957\u0962-\u0963\u0981\u09bc"
    r"\u09c1-\u09c4\u09cd\u09e2-\u09e3\u09fe\u0a01-\u0a02\u0a3c\u0a41-\u0a42\u0a47-\u0a48"
    r"\u0a4b-\u0a4d\u0a51\u0a70-\u0a71\u0a75\u0a81-\u0a82\u0abc\u0ac1-\u0ac5\u0ac7-\u0ac8"
    r"\u0acd\u0ae2-\u0ae3\u0afa-\u0aff\u0b01\u0b3c\u0b3f\u0b41-\u0b44\u0b4d\u0b55-\u0b56"
    r"\u0b62-\u0b63\u0b82\u0bc0\u0bcd\u0c00\u0c04\u0c3c\u0c3e-\u0c40\u0c46-\u0c48\u0c4a-\u0c4d"
    r"\u0c55-\u0c56\u0c62-\u0c63\u0c81\u0cbc\u0cbf\u0cc6\u0ccc-\u0ccd\u0ce2-\u0ce3"
    r"\u0d00-\u0d01\u0d3b-\u0d3c\u0d41-\u0d44\u0d4d\u0d62-\u0d63\u0d81\u0dca\u0dd2-\u0dd4"
    r"\u0dd6\u0e31\u0e34-\u0e3a\u0e47-\u0e4e\u0eb1\u0eb4-\u0ebc\u0ec8-\u0ece\u0f18-\u0f19"
    r"\u0f35\u0f37\u0f39\u0f71-\u0f7e\u0f80-\u0f84\u0f86-\u0f87\u0f8d-\u0f97\u0f99-\u0fbc"
    r"\u0fc6\u102d-\u1030\u1032-\u1037\u1039-\u103a\u103d-\u103e\u1058-\u1059\u105e-\u1060"
    r"\u1071-\u1074\u1082\u1085-\u1086\u108d\u109d\u135d-\u135f\u1712-\u1714\u1732-\u1733"
    r"\u1752-\u1753\u1772-\u1773\u17b4-\u17b5\u17b7-\u17bd\u17c6\u17c9-\u17d3\u17dd"
    r"\u180b-\u180d\u180f\u1885-\u1886\u18a9\u1920-\u1922\u1927-\u1928\u1932\u1939-\u193b"
    r"\u1a17-\u1a18\u1a1b\u1a56\u1a58-\u1a5e\u1a60\u1a62\u1a65-\u1a6c\u1a73-\u1a7c\u1a7f"
    r"\u1ab0-\u1add\u1ae0-\u1aeb\u1b00-\u1b03\u1b34\u1b36-\u1b3a\u1b3c\u1b42\u1b6b-\u1b73"
    r"\u1b80-\u1b81\u1ba2-\u1ba5\u1ba8-\u1ba9\u1bab-\u1bad\u1be6\u1be8-\u1be9\u1bed"
    r"\u1bef-\u1bf1\u1c2c-\u1c33\u1c36-\u1c37\u1cd0-\u1cd2\u1cd4-\u1ce0\u1ce2-\u1ce8\u1ced"
    r"\u1cf4\u1cf8-\u1cf9\u1dc0-\u1dff\u200b\u200e-\u200f\u202a-\u202e\u2060-\u2064"
    r"\u206a-\u206f\u20d0-\u20f0\u2cef-\u2cf1\u2d7f\u2de0-\u2dff\u302a-\u302d\u3099-\u309a"
    r"\ua66f-\ua672\ua674-\ua67d\ua69e-\ua69f\ua6f0-\ua6f1\ua802\ua806\ua80b\ua825-\ua826"
    r"\ua82c\ua8c4-\ua8c5\ua8e0-\ua8f1\ua8ff\ua926-\ua92d\ua947-\ua951\ua980-\ua982\ua9b3"
    r"\ua9b6-\ua9b9\ua9bc-\ua9bd\ua9e5\uaa29-\uaa2e\uaa31-\uaa32\uaa35-\uaa36\uaa43\uaa4c"
    r"\uaa7c\uaab0\uaab2-\uaab4\uaab7-\uaab8\uaabe-\uaabf\uaac1\uaaec-\uaaed\uaaf6\uabe5\uabe8"
    r"\uabed\ufb1e\ufe00-\ufe0f\ufe20-\ufe2f\ufeff\ufff9-\ufffb\U000101fd\U000102e0"
    r"\U00010376-\U0001037a\U00010a01-\U00010a03\U00010a05-\U00010a06\U00010a0c-\U00010a0f"
    r"\U00010a38-\U00010a3a\U00010a3f\U00010ae5-\U00010ae6\U00010d24-\U00010d27"
    r"\U00010d69-\U00010d6d\U00010eab-\U00010eac\U00010efa-\U00010eff\U00010f46-\U00010f50"
    r"\U00010f82-\U00010f85\U00011001\U00011038-\U00011046\U00011070\U00011073-\U00011074"
    r"\U0001107f-\U00011081\U000110b3-\U000110b6\U000110b9-\U000110ba\U000110c2"
    r"\U00011100-\U00011102\U00011127-\U0001112b\U0001112d-\U00011134\U00011173"
    r"\U00011180-\U00011181\U000111b6-\U000111be\U000111c9-\U000111cc\U000111cf"
    r"\U0001122f-\U00011231\U00011234\U00011236-\U00011237\U0001123e\U00011241\U000112df"
    r"\U000112e3-\U000112ea\U00011300-\U00011301\U0001133b-\U0001133c\U00011340"
    r"\U00011366-\U0001136c\U00011370-\U00011374\U000113bb-\U000113c0\U000113ce\U000113d0"
    r"\U000113d2\U000113e1-\U000113e2\U00011438-\U0001143f\U00011442-\U00011444\U00011446"
    r"\U0001145e\U000114b3-\U000114b8\U000114ba\U000114bf-\U000114c0\U000114c2-\U000114c3"
    r"\U000115b2-\U000115b5\U000115bc-\U000115bd\U000115bf-\U000115c0\U000115dc-\U000115dd"
    r"\U00011633-\U0001163a\U0001163d\U0001163f-\U00011640\U000116ab\U000116ad"
    r"\U000116b0-\U000116b5\U000116b7\U0001171d\U0001171f\U00011722-\U00011725"
    r"\U00011727-\U0001172b\U0001182f-\U00011837\U00011839-\U0001183a\U0001193b-\U0001193c"
    r"\U0001193e\U00011943\U000119d4-\U000119d7\U000119da-\U000119db\U000119e0"
    r"\U00011a01-\U00011a0a\U00011a33-\U00011a38\U00011a3b-\U00011a3e\U00011a47"
    r"\U00011a51-\U00011a56\U00011a59-\U00011a5b\U00011a8a-\U00011a96\U00011a98-\U00011a99"
    r"\U00011b60\U00011b62-\U00011b64\U00011b66\U00011c30-\U00011c36\U00011c38-\U00011c3d"
    r"\U00011c3f\U00011c92-\U00011ca7\U00011caa-\U00011cb0\U00011cb2-\U00011cb3"
    r"\U00011cb5-\U00011cb6\U00011d31-\U00011d36\U00011d3a\U00011d3c-\U00011d3d"
    r"\U00011d3f-\U00011d45\U00011d47\U00011d90-\U00011d91\U00011d95\U00011d97"
    r"\U00011ef3-\U00011ef4\U00011f00-\U00011f01\U00011f36-\U00011f3a\U00011f40\U00011f42"
    r"\U00011f5a\U00013430-\U00013440\U00013447-\U00013455\U0001611e-\U00016129"
    r"\U0001612d-\U0001612f\U00016af0-\U00016af4\U00016b30-\U00016b36\U00016f4f"
    r"\U00016f8f-\U00016f92\U00016fe4\U0001bc9d-\U0001bc9e\U0001bca0-\U0001bca3"
    r"\U0001cf00-\U0001cf2d\U0001cf30-\U0001cf46\U0001d167-\U0001d169\U0001d173-\U0001d182"
    r"\U0001d185-\U0001d18b\U0001d1aa-\U0001d1ad\U0001d242-\U0001d244\U0001da00-\U0001da36"
    r"\U0001da3b-\U0001da6c\U0001da75\U0001da84\U0001da9b-\U0001da9f\U0001daa1-\U0001daaf"
    r"\U0001e000-\U0001e006\U0001e008-\U0001e018\U0001e01b-\U0001e021\U0001e023-\U0001e024"
    r"\U0001e026-\U0001e02a\U0001e08f\U0001e130-\U0001e136\U0001e2ae\U0001e2ec-\U0001e2ef"
    r"\U0001e4ec-\U0001e4ef\U0001e5ee-\U0001e5ef\U0001e6e3\U0001e6e6\U0001e6ee-\U0001e6ef"
    r"\U0001e6f5\U0001e8d0-\U0001e8d6\U0001e944-\U0001e94b\U000e0001\U000e0020-\U000e007f"
    r"\U000e0100-\U000e01ef])"
)
_TOML_LOCATION = re.compile(r"\(at line ([0-9]+), column ([0-9]+)\)\Z")
_UTC_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|\+00:00)"
)
_CODEX_PLUGIN_REF = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]*@[a-zA-Z0-9][a-zA-Z0-9._-]*")

_RESOURCE_TABLES = {f"{kind}s" for kind in ResourceKind}
_RESOURCE_TOGGLES = {
    f"{table}_{action}" for table in _RESOURCE_TABLES for action in ("enable", "disable")
}
_CATALOG_KEYS = {
    "schema_version",
    "defaults",
    "providers",
    "models",
    "plugins",
    "profiles",
} | _RESOURCE_TABLES
_SELECTION_KEYS = {
    "default_model",
    "profile",
    "plugins_enable",
    "plugins_disable",
} | _RESOURCE_TOGGLES
_CLONE_IDENTITY_KEYS = {"common_dir_realpath", "common_dir_dev", "common_dir_ino"}
_REVIEW_INTERPRETERS = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "fish",
        "ksh",
        "csh",
        "tcsh",
        "ash",
        "python",
        "perl",
        "ruby",
        "node",
        "lua",
        "luajit",
        "awk",
        "gawk",
        "sed",
    }
)
_REVIEW_VERSIONED_PYTHON_RE = re.compile(r"python[0-9]+(?:\.[0-9]+)*")
_REVIEW_CODE_FLAGS = frozenset({"-c", "--cmd", "-e", "--eval", "-l", "-S", "--source"})
_REVIEW_REQUEST_ARG = "{request_path}"


def _table(value: object, field: str, keys: set[str] | None = None) -> TomlTable:
    if not isinstance(value, dict):
        raise InvalidInputError(f"{field} must be a table")
    if keys is not None and value.keys() - keys:
        raise InvalidInputError(f"unknown key in {field}")
    return value


def _entries(
    data: TomlTable, field: str, keys: set[str], *, pattern: re.Pattern[str] = ID_RE
) -> list[tuple[str, TomlTable]]:
    return [
        (_identifier(key, field, pattern), _table(value, field, keys))
        for key, value in _table(data.get(field, {}), field).items()
    ]


def _text(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip() or _CONTROL.search(value):
        raise InvalidInputError(f"{field} must be a nonempty string without control characters")
    if _URL_USERINFO.search(value):
        raise InvalidInputError(f"credentials in URLs are forbidden in {field}")
    return value


def _identifier(value: object, field: str, pattern: re.Pattern[str] = ID_RE) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise InvalidInputError(f"{field} must be a valid identifier")
    return value


def _optional_id(table: TomlTable, key: str) -> str | None:
    return _identifier(table[key], key) if key in table else None


def _integer(value: object, field: str, minimum: int) -> int:
    if type(value) is not int or value < minimum:
        raise InvalidInputError(f"{field} must be an integer of at least {minimum}")
    return value


def _boolean(value: object, field: str) -> bool:
    if not isinstance(value, bool):
        raise InvalidInputError(f"{field} must be a boolean")
    return value


def _list(table: TomlTable, field: str) -> list[object]:
    value = table.get(field, [])
    if not isinstance(value, list):
        raise InvalidInputError(f"{field} must be an array")
    return value


def _choice(value: object, allowed: frozenset[str], field: str) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise InvalidInputError(f"invalid {field}")
    return value


def _enum[T: str](value: object, enum: type[T], field: str) -> T:
    try:
        return enum(_text(value, field))
    except ValueError:
        raise InvalidInputError(f"invalid {field}") from None


def _path(value: object, field: str, *, canonical: bool = False) -> str:
    value = reject_path_interpolation(_text(value, field))
    with suppress(UnicodeEncodeError):
        value = os.fsdecode(value.encode("utf-8", errors="strict"))
    if canonical and (Path(value).anchor != "/" or os.path.normpath(value) != value):
        raise InvalidInputError(f"{field} must be a canonical absolute path")
    return value


def _explicit_file_path(value: object, field: str) -> Path:
    raw = _path(value, field)
    if raw.endswith("/") or raw == "." or raw.endswith("/."):
        raise InvalidInputError(f"{field} must refer to a file")
    return Path(raw).absolute()


def _global_config_source(
    env: Mapping[str, str],
    machine_global_dir: str | None,
    machine_path: Path | None,
) -> tuple[Path, bool]:
    if "SHEBA_GLOBAL_CONFIG" in env:
        global_path = _explicit_file_path(env["SHEBA_GLOBAL_CONFIG"], "SHEBA_GLOBAL_CONFIG")
        required = True
    elif "SHEBA_GLOBAL_DIR" in env:
        global_path = (
            Path(_path(env["SHEBA_GLOBAL_DIR"], "SHEBA_GLOBAL_DIR")) / "config.toml"
        ).absolute()
        required = True
    elif machine_global_dir is not None and machine_path is not None:
        global_path = (machine_path.parent / machine_global_dir / "config.toml").absolute()
        required = True
    else:
        global_path = (resolve_config_dir(env) / "global" / "config.toml").absolute()
        required = False
    return global_path, required


def validate_explicit_config_env(
    env: Mapping[str, str],
    *,
    machine: MachineConfig | None = None,
    machine_path: Path | None = None,
    check_default: bool = False,
) -> TomlTable | None:
    """Validate explicit configuration path overrides before state operations."""
    if "SHEBA_HOST_CONFIG" in env:
        _explicit_file_path(env["SHEBA_HOST_CONFIG"], "SHEBA_HOST_CONFIG")
    if not check_default and not (
        "SHEBA_GLOBAL_CONFIG" in env
        or "SHEBA_GLOBAL_DIR" in env
        or (machine is not None and machine.global_dir is not None and machine_path is not None)
    ):
        return None
    global_path, required = _global_config_source(
        env, machine.global_dir if machine is not None else None, machine_path
    )
    global_data = _read_config(global_path, SourceLayer.GLOBAL, required=required)
    if global_data is not None:
        _parse_global(global_data, asset_root=str(global_path.parent), validate_references=False)
    return global_data


def _optional_path(table: TomlTable, key: str) -> str | None:
    return _path(table[key], key) if key in table else None


def _schema_version(table: TomlTable, *, required: bool = False) -> int:
    version = table.get("schema_version", None if required else 1)
    if type(version) is not int or version != 1:
        raise InvalidInputError("schema_version must be the integer 1")
    return version


def _defaults(table: TomlTable) -> tuple[HostId | None, str | None, dict[HostId, str]]:
    defaults = _table(table.get("defaults", {}), "defaults", {"host", "model", "profiles"})
    host = _enum(defaults["host"], HostId, "default host") if "host" in defaults else None
    profiles = _table(defaults.get("profiles", {}), "defaults.profiles", set(HostId))
    return (
        host,
        _optional_id(defaults, "model"),
        {HostId(key): _identifier(value, "default profile") for key, value in profiles.items()},
    )


def _visibility(table: TomlTable, layer: SourceLayer) -> Visibility:
    default = Visibility.PUBLIC if layer is SourceLayer.GLOBAL else Visibility.GRANTED_PROJECTS
    return _enum(table.get("visibility", default), Visibility, "visibility")


def _hosts(table: TomlTable, *, nonempty: bool = False) -> tuple[HostId, ...]:
    hosts = tuple(_enum(value, HostId, "hosts") for value in _list(table, "hosts"))
    if nonempty and "hosts" in table and not hosts:
        raise InvalidInputError("provider hosts must be nonempty when set")
    return hosts


def _env_var(value: object) -> str:
    if isinstance(value, str) and contains_secret_component(value):
        raise InvalidInputError(
            "plaintext secret pattern rejected in env_var", code="plaintext_secret"
        )
    name = _identifier(value, "env_var", ENV_VAR_RE)
    if name in RESERVED_ENV_VARS or name.startswith(RESERVED_ENV_VAR_PREFIXES):
        raise InvalidInputError("env_var refers to a reserved environment variable")
    return name


def _map_idna_domain(domain: str) -> str:
    # UTS #46 applies per-code-point compatibility folding, then NFC across each label.
    # Preserve the nontransitional deviations that Python's IDNA codec would fold away.
    if domain.isascii():
        return domain.lower()
    mapped = []
    for char in _IDNA_IGNORED.sub("", domain.translate(_IDNA_DOTS)):
        if char.isascii() or char in "ßς\u200c\u200d":
            mapped.append(char.lower())
            continue
        if category(char)[0] in "CZ" or _IDNA_EXCLUDED.fullmatch(char):
            raise ValueError("invalid IDNA code point")
        folded = "ß" if char == "ẞ" else normalize("NFKC", normalize("NFKC", char).casefold())
        if "." in folded or any(category(piece)[0] in "CZ" for piece in folded):
            raise ValueError("invalid IDNA mapping")
        mapped.append(folded)
    return normalize("NFC", "".join(mapped))


def _validate_idna_bidi(labels: list[str]) -> None:
    directions = [tuple(map(bidirectional, label)) for label in labels]
    if not any({"R", "AL", "AN"}.intersection(label) for label in directions):
        return
    # In a bidi domain, check the start, significant end and allowed classes of every label.
    for label in directions:
        end = next((direction for direction in reversed(label) if direction != "NSM"), "")
        classes = set(label)
        if label[0] in ("R", "AL"):
            valid = (
                end in ("R", "AL", "EN", "AN")
                and classes <= {"R", "AL", "EN", "AN", "ES", "CS", "ET", "ON", "BN", "NSM"}
                and not {"AN", "EN"} <= classes
            )
        else:
            valid = (
                label[0] == "L"
                and end in ("L", "EN")
                and classes <= {"L", "EN", "ES", "CS", "ET", "ON", "BN", "NSM"}
            )
        if not valid:
            raise ValueError("invalid IDNA bidirectional label")


def _idna_joining_neighbor(label: str, indices: range) -> str | None:
    for index in indices:
        match = _IDNA_JOINING_TYPES.fullmatch(label[index])
        joining_type = match.lastgroup if match is not None else None
        if joining_type != "T":
            return joining_type
    return None


def _valid_idna_joiner(label: str, index: int) -> bool:
    if index > 0 and combining(label[index - 1]) == 9:  # Virama
        return True
    # RFC 5892 Appendix A permits only ZWNJ in a cursive joining context.
    return (
        label[index] == "\u200c"
        and _idna_joining_neighbor(label, range(index - 1, -1, -1)) in ("L", "D")
        and _idna_joining_neighbor(label, range(index + 1, len(label))) in ("R", "D")
    )


def _ascii_domain_labels(domain: str) -> list[str]:
    labels = domain.removesuffix(".").split(".")
    if not all(labels):
        raise ValueError("empty domain label")
    unicode_labels = []
    ascii_labels = []
    for label in labels:
        is_punycode = label.startswith("xn--")
        if is_punycode:
            decoded = label[4:].encode("ascii").decode("punycode")
            if (
                decoded.isascii()
                or decoded.startswith("xn--")
                or "." in decoded
                or _map_idna_domain(decoded) != decoded
            ):
                raise ValueError("invalid punycode label")
        else:
            decoded = label
        if category(decoded[0]).startswith("M"):
            raise ValueError("domain label begins with a combining mark")
        if any(
            char in "\u200c\u200d" and not _valid_idna_joiner(decoded, index)
            for index, char in enumerate(decoded)
        ):
            raise ValueError("unverified IDNA joiner context")
        encoded = decoded if decoded.isascii() else "xn--" + decoded.encode("punycode").decode()
        if (is_punycode and encoded != label) or not _URL_DOMAIN_LABEL.fullmatch(encoded):
            raise ValueError("invalid domain label")
        ascii_labels.append(encoded)
        unicode_labels.append(decoded)
    if any(not label.isascii() for label in unicode_labels):
        _validate_idna_bidi(unicode_labels)
    return ascii_labels


def _ipv4_number(part: str) -> int:
    if _IPV4_HEX_PART.fullmatch(part):
        return int(part[2:] or "0", 16)
    if not part.isdecimal():
        raise ValueError("invalid IPv4 part")
    return int(part, 8 if part.startswith("0") else 10)


def normalize_url_host(host: str) -> str:
    """Normalize a bare DNS or IPv4 URL host, raising ValueError if unverifiable."""
    domain = _map_idna_domain(unquote(host, errors="strict"))
    parts = _ascii_domain_labels(domain)
    # A numeric final label requires the WHATWG IPv4 parser, including for invalid octal.
    if not (parts[-1].isdecimal() or _IPV4_HEX_PART.fullmatch(parts[-1])):
        return ".".join(parts) + ("." if domain.endswith(".") else "")
    if len(parts) > 4:
        raise ValueError("too many IPv4 parts")
    numbers = [_ipv4_number(part) for part in parts]
    last = numbers[-1]
    if any(number > 255 for number in numbers[:-1]) or last >= 256 ** (5 - len(numbers)):
        raise ValueError("IPv4 part out of range")
    address = last + sum(number << (24 - 8 * index) for index, number in enumerate(numbers[:-1]))
    return str(ipaddress.IPv4Address(address))


def normalize_origin(url: str, *, origin_only: bool = False) -> str:
    """Validate an HTTP(S) endpoint and return its normalized origin."""
    url = _text(url, "provider URL")
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        raise InvalidInputError("invalid provider URL") from None
    authority_match = _URL_AUTHORITY.fullmatch(parsed.netloc)
    if (
        parsed.scheme not in ("http", "https")
        or authority_match is None
        or any(char.isspace() for char in url)
        or any(char in url for char in "?#\\")
        or (origin_only and parsed.path not in ("", "/"))
    ):
        raise InvalidInputError("invalid provider URL or origin")
    reject_path_interpolation(parsed.path)
    ipv6, domain = authority_match.groups()
    try:
        if ipv6 is None:
            host = normalize_url_host(domain)
        else:
            address = ipaddress.IPv6Address(ipv6)
            mapped = address.ipv4_mapped
            if mapped is None:
                host = f"[{address.compressed}]"
            else:
                # WHATWG writes hex pieces even when ipaddress writes a dotted suffix.
                bits = int(mapped)
                host = f"[::ffff:{bits >> 16:x}:{bits & 0xFFFF:x}]"
    except ValueError:
        raise InvalidInputError("invalid provider URL or origin") from None
    default_port = 443 if parsed.scheme == "https" else 80
    authority = host if port in (None, default_port) else f"{host}:{port}"
    return f"{parsed.scheme}://{authority}"


def _model_templates(data: TomlTable) -> dict[str, ModelTemplate]:
    templates = {}
    keys = {"remote_id", "context_window", "max_output_tokens", "reasoning_efforts"}
    for name, table in _entries(data, "model_templates", keys):
        context = (
            _integer(table["context_window"], "context_window", 1024)
            if "context_window" in table
            else None
        )
        output = (
            _integer(table["max_output_tokens"], "max_output_tokens", 1)
            if "max_output_tokens" in table
            else None
        )
        if context is not None and output is not None and output > context:
            raise InvalidInputError("max_output_tokens cannot exceed context_window")
        templates[name] = ModelTemplate(
            id=name,
            remote_id=_text(table.get("remote_id"), "remote_id"),
            context_window=context,
            max_output_tokens=output,
            reasoning_efforts=tuple(
                _choice(value, VALID_REASONING_EFFORTS, "reasoning_efforts")
                for value in _list(table, "reasoning_efforts")
            ),
        )
    return templates


def _providers(data: TomlTable, layer: SourceLayer) -> dict[str, ProviderRoute]:
    providers = {}
    keys = {"protocol", "auth_kind", "base_url", "visibility", "hosts"}
    if layer is SourceLayer.MACHINE:
        keys.update({"allowed_origins", "env_var"})
    for name, table in _entries(data, "providers", keys):
        base_url = _text(table["base_url"], "base_url") if "base_url" in table else None
        origin = normalize_origin(base_url) if base_url is not None else None
        origins = tuple(
            normalize_origin(_text(value, "allowed_origins"), origin_only=True)
            for value in _list(table, "allowed_origins")
        )
        if origins and origin not in origins:
            raise InvalidInputError("provider base_url origin is outside allowed_origins")
        providers[name] = ProviderRoute(
            id=name,
            protocol=_choice(table.get("protocol"), VALID_PROTOCOLS, "provider protocol"),
            auth_kind=_choice(table.get("auth_kind"), VALID_AUTH_KINDS, "provider auth_kind"),
            base_url=base_url,
            allowed_origins=origins,
            env_var=_env_var(table["env_var"]) if "env_var" in table else None,
            visibility=_visibility(table, layer),
            hosts=_hosts(table, nonempty=True),
            source_layer=layer,
        )
    return providers


def _optional_codex_native_profile(table: TomlTable, key: str) -> str | None:
    if key not in table:
        return None
    value = _text(table[key], key)
    if not CODEX_NATIVE_PROFILE_RE.fullmatch(value):
        raise InvalidInputError(f"invalid Codex {key}")
    return value


def _pi_native_compat(value: object) -> PiModelNativeCompat:
    table = _table(
        value,
        "Pi native compatibility",
        {"disabled_thinking_levels", "thinking_level_map", "max_tokens_field"},
    )
    levels = _table(
        table.get("thinking_level_map", {}), "thinking_level_map", set(VALID_PI_THINKING_LEVELS)
    )
    return PiModelNativeCompat(
        disabled_thinking_levels=tuple(
            _choice(level, VALID_PI_THINKING_LEVELS, "disabled_thinking_levels")
            for level in _list(table, "disabled_thinking_levels")
        ),
        thinking_level_map={
            level: _choice(target, VALID_PI_THINKING_LEVELS, "thinking_level_map")
            for level, target in levels.items()
        },
        max_tokens_field=(
            _choice(table["max_tokens_field"], VALID_PI_MAX_TOKENS_FIELDS, "max_tokens_field")
            if "max_tokens_field" in table
            else None
        ),
    )


def _codex_native_compat(value: object) -> CodexModelNativeCompat:
    table = _table(value, "Codex native compatibility", {"reasoning_effort", "native_profile"})
    return CodexModelNativeCompat(
        reasoning_effort=(
            _choice(table["reasoning_effort"], VALID_CODEX_REASONING_EFFORTS, "reasoning_effort")
            if "reasoning_effort" in table
            else None
        ),
        native_profile=_optional_codex_native_profile(table, "native_profile"),
    )


def _agy_native_compat(value: object) -> AgyModelNativeCompat:
    table = _table(value, "AGY native compatibility", {"effort", "mode", "agent"})
    return AgyModelNativeCompat(
        effort=_choice(table["effort"], AGY_EFFORTS, "effort") if "effort" in table else None,
        mode=_choice(table["mode"], AGY_MODES, "mode") if "mode" in table else None,
        agent=_optional_id(table, "agent"),
    )


_NATIVE_COMPAT_READERS = {
    HostId.PI: _pi_native_compat,
    HostId.CODEX: _codex_native_compat,
    HostId.AGY: _agy_native_compat,
}


def _native_compat(
    table: TomlTable,
) -> dict[HostId, PiModelNativeCompat | CodexModelNativeCompat | AgyModelNativeCompat]:
    native = _table(
        table.get("native", {}),
        "model native compatibility",
        {host.value for host in _NATIVE_COMPAT_READERS},
    )
    return {
        HostId(host): _NATIVE_COMPAT_READERS[HostId(host)](value) for host, value in native.items()
    }


def _parse_models(data: TomlTable, layer: SourceLayer) -> tuple[dict[str, ModelBinding], bool]:
    models = {}
    missing_provider = False
    keys = {"template", "remote_id", "provider", "visibility", "hosts", "native"}
    for name, table in _entries(data, "models", keys):
        template = _optional_id(table, "template")
        remote_id = _text(table["remote_id"], "remote_id") if "remote_id" in table else None
        if template is None and remote_id is None:
            raise InvalidInputError("model requires a template or remote_id")
        visibility = _visibility(table, layer)
        hosts = _hosts(table)
        native = _native_compat(table)
        if "provider" not in table:
            missing_provider = True
            continue
        models[name] = ModelBinding(
            id=name,
            template=template,
            remote_id=remote_id,
            provider=_identifier(table["provider"], "provider"),
            visibility=visibility,
            hosts=hosts,
            native=native,
            source_layer=layer,
        )
    return models, missing_provider


def _models(
    data: TomlTable, layer: SourceLayer, *, validate_references: bool = True
) -> dict[str, ModelBinding]:
    models, missing_provider = _parse_models(data, layer)
    if validate_references and missing_provider:
        raise MissingBindingError("model requires a provider binding")
    return models


def validate_agy_plugin_ref(ref: str) -> None:
    name, separator, marketplace = ref.partition("@")
    _identifier(name, "AGY plugin name")
    if separator:
        _identifier(marketplace, "AGY plugin marketplace")
    if name.startswith(AGY_MANAGED_PLUGIN_PREFIXES):
        raise InvalidInputError(
            "AGY native_ref uses a reserved Sheba plugin prefix",
            code="reserved_agy_plugin_ref",
        )


def _plugins(data: TomlTable, layer: SourceLayer) -> dict[str, PluginDeclaration]:
    plugins = {}
    keys = {"host", "native_ref", "visibility", "enabled_by_default", "surfaces"}
    for name, table in _entries(data, "plugins", keys, pattern=PLUGIN_ID_RE):
        host = _enum(table.get("host"), HostId, "plugin host")
        ref = _path(table.get("native_ref"), "native_ref")
        if host is HostId.CODEX and not _CODEX_PLUGIN_REF.fullmatch(ref):
            raise InvalidInputError("Codex native_ref must have the form plugin@marketplace")
        if host is HostId.PI and "://" in ref:
            raise InvalidInputError("Pi native_ref must be a local path or identifier")
        if host is HostId.AGY:
            validate_agy_plugin_ref(ref)
        if layer is SourceLayer.GLOBAL and (
            Path(ref).is_absolute() or PureWindowsPath(ref).is_absolute()
        ):
            raise InvalidInputError("global native_ref cannot be a machine-specific absolute path")
        surfaces = parse_surfaces(table.get("surfaces"), (host,))
        if host is HostId.PI and guardrails_reference(ref):
            parse_surfaces(table.get("surfaces"), (host,), PI_GUARDRAILS.allowed_surfaces)
        plugins[name] = PluginDeclaration(
            id=name,
            host=host,
            native_ref=ref,
            visibility=_visibility(table, layer),
            enabled_by_default=_boolean(
                table.get("enabled_by_default", False), "enabled_by_default"
            ),
            source_layer=layer,
            surfaces=surfaces,
        )
    return plugins


def plugin_native_key(plugin: PluginDeclaration) -> tuple[HostId, str]:
    ref = plugin.native_ref
    if plugin.host is HostId.PI and not ref.startswith("ext:"):
        ref = GUARDRAILS_PACKAGE if guardrails_reference(ref) else os.path.normpath(ref)
    return plugin.host, ref


def _plugin_surface_masks(
    plugins: dict[str, PluginDeclaration],
) -> dict[tuple[HostId, str], tuple[Surface, ...]]:
    masks = {}
    for plugin in plugins.values():
        if plugin.surfaces is not None:
            key = plugin_native_key(plugin)
            if masks.setdefault(key, plugin.surfaces) != plugin.surfaces:
                raise invalid_component_surfaces()
    return masks


def _plugin_surface_mask(
    plugin: PluginDeclaration, masks: dict[tuple[HostId, str], tuple[Surface, ...]]
) -> tuple[Surface, ...] | None:
    key = plugin_native_key(plugin)
    if plugin.host is not HostId.AGY:
        return masks.get(key)
    name, qualified, _ = key[1].partition("@")
    if qualified:
        candidates = (masks.get(key), masks.get((HostId.AGY, name)))
    else:
        candidates = (
            mask
            for (host, ref), mask in masks.items()
            if host is HostId.AGY and ref.partition("@")[0] == name
        )
    matching = {mask for mask in candidates if mask is not None}
    if len(matching) > 1:
        raise invalid_component_surfaces()
    return next(iter(matching), None)


def _merge_plugin_catalogs(
    lower: dict[str, PluginDeclaration], upper: dict[str, PluginDeclaration]
) -> dict[str, PluginDeclaration]:
    inherited_masks = _plugin_surface_masks(lower)
    _plugin_surface_masks(upper)
    merged = lower | upper
    for name, plugin in upper.items():
        inherited = lower[name].surfaces if name in lower else None
        for mask in (inherited, _plugin_surface_mask(plugin, inherited_masks)):
            if mask is not None:
                surfaces = parse_surfaces(
                    list(plugin.surfaces) if plugin.surfaces is not None else None,
                    (plugin.host,),
                    mask,
                )
                plugin = replace(plugin, surfaces=surfaces)
        merged[name] = plugin

    masks = _plugin_surface_masks(merged)
    for name, plugin in merged.items():
        mask = _plugin_surface_mask(plugin, masks)
        if plugin.surfaces is None and mask is not None:
            merged[name] = replace(plugin, surfaces=mask)
    return merged


def _plugin_toggles(table: TomlTable) -> tuple[tuple[str, ...], tuple[str, ...]]:
    enabled = tuple(
        _identifier(value, "plugins_enable", PLUGIN_ID_RE)
        for value in _list(table, "plugins_enable")
    )
    disabled = tuple(
        _identifier(value, "plugins_disable", PLUGIN_ID_RE)
        for value in _list(table, "plugins_disable")
    )
    if set(enabled).intersection(disabled):
        raise InvalidInputError("plugins_enable and plugins_disable must be disjoint")
    return enabled, disabled


def _resource_toggles(table: TomlTable, *, profile: bool = False) -> dict[str, tuple[str, ...]]:
    from sheba.resources.registry import resource_id

    toggles = {}
    for section in sorted(_RESOURCE_TABLES):
        enable = section if profile else f"{section}_enable"
        disable = f"{section}_disable"
        enabled, disabled = (
            tuple(resource_id(value, key) for value in _list(table, key))
            for key in (enable, disable)
        )
        if set(enabled).intersection(disabled):
            raise InvalidInputError(f"{enable} and {disable} must be disjoint")
        toggles[enable] = enabled
        toggles[disable] = disabled
    return toggles


def _parse_pi_profile(name: str, host: HostId, raw: object) -> PiProfileConfig:
    from sheba.pi_daily import (
        PI_DAILY_PROFILE_ALLOWED_KEYS,
        PI_DAILY_PROFILE_ID,
        PI_DAILY_PROMPT_TEMPLATES_ORDER,
        PI_DAILY_PROMPT_TEMPLATES_SET,
        PI_DAILY_TOOLS_ORDER,
        PI_DAILY_TOOLS_SET,
        PI_PROFILE_ALLOWED_KEYS,
    )

    if host is not HostId.PI:
        raise InvalidInputError("Pi profile settings are only supported for Pi profiles")
    is_daily = name == PI_DAILY_PROFILE_ID
    allowed = PI_DAILY_PROFILE_ALLOWED_KEYS if is_daily else PI_PROFILE_ALLOWED_KEYS
    if not isinstance(raw, dict):
        raise InvalidInputError("Pi profile settings must be a table")
    if raw.keys() - allowed:
        if not is_daily:
            raise InvalidInputError("Pi Daily profile settings are only supported for pi-daily")
        raise InvalidInputError("unknown key in Pi profile settings")
    pi_table = _table(raw, "Pi profile settings", allowed)
    resource_loading = (
        _enum(pi_table["resource_loading"], PiResourceLoading, "resource_loading")
        if "resource_loading" in pi_table
        else PiResourceLoading.ADDITIVE
    )
    if not is_daily:
        return PiProfileConfig(resource_loading=resource_loading)

    guardrails = pi_table.get("guardrails", False)
    if type(guardrails) is not bool:
        raise InvalidInputError("guardrails must be a boolean")
    engineering_rules = pi_table.get("engineering_rules", False)
    if type(engineering_rules) is not bool:
        raise InvalidInputError("engineering_rules must be a boolean")
    footer = pi_table.get("footer", False)
    if type(footer) is not bool:
        raise InvalidInputError("footer must be a boolean")
    footer_nerd_font = pi_table.get("footer_nerd_font", False)
    if type(footer_nerd_font) is not bool:
        raise InvalidInputError("footer_nerd_font must be a boolean")

    tools_seen: set[str] = set()
    for entry in _list(pi_table, "tools_add"):
        if not isinstance(entry, str) or entry not in PI_DAILY_TOOLS_SET or entry in tools_seen:
            raise InvalidInputError("invalid tools_add entry")
        tools_seen.add(entry)
    tools_add = tuple(tool for tool in PI_DAILY_TOOLS_ORDER if tool in tools_seen)

    templates_seen: set[str] = set()
    for entry in _list(pi_table, "prompt_templates"):
        if (
            not isinstance(entry, str)
            or entry not in PI_DAILY_PROMPT_TEMPLATES_SET
            or entry in templates_seen
        ):
            raise InvalidInputError("invalid prompt_templates entry")
        templates_seen.add(entry)
    prompt_templates = tuple(
        template for template in PI_DAILY_PROMPT_TEMPLATES_ORDER if template in templates_seen
    )

    return PiProfileConfig(
        guardrails=guardrails,
        resource_loading=resource_loading,
        tools_add=tools_add,
        engineering_rules=engineering_rules,
        prompt_templates=prompt_templates,
        footer=footer,
        footer_nerd_font=footer_nerd_font,
    )


def _profiles(data: TomlTable, layer: SourceLayer) -> dict[str, ProfileConfig]:
    profiles = {}
    keys = (
        {
            "default_model",
            "plugins_enable",
            "plugins_disable",
            "host",
            "shim_name",
            "arg_precedence",
            "instance_id",
            "pi",
        }
        | _RESOURCE_TABLES
        | {f"{table}_disable" for table in _RESOURCE_TABLES}
    )
    for name, table in _entries(data, "profiles", keys):
        host = _enum(table.get("host"), HostId, "profile host")
        shim = _identifier(table.get("shim_name", f"{host}-{name}"), "shim_name")
        if shim in RESERVED_DEFAULT_SHIM_NAMES:
            raise InvalidInputError("profile shim_name is reserved")
        enabled, disabled = _plugin_toggles(table)
        pi = _parse_pi_profile(name, host, table["pi"]) if "pi" in table else None
        profiles[name] = ProfileConfig(
            pi=pi,
            name=name,
            host=host,
            shim_name=shim,
            default_model=_optional_id(table, "default_model"),
            plugins_enable=enabled,
            plugins_disable=disabled,
            arg_precedence=_enum(
                table.get("arg_precedence", ArgPrecedence.CALLER_WINS),
                ArgPrecedence,
                "arg_precedence",
            ),
            instance_id=_optional_id(table, "instance_id"),
            source_layer=layer,
            **_resource_toggles(table, profile=True),
        )
    return profiles


def _project_selection(table: TomlTable) -> ProjectHostSelection:
    enabled, disabled = _plugin_toggles(table)
    return ProjectHostSelection(
        default_model=_optional_id(table, "default_model"),
        profile=_optional_id(table, "profile"),
        plugins_enable=enabled,
        plugins_disable=disabled,
        **_resource_toggles(table),
    )


def _parse_project(data: TomlTable, *, verified_worktree: str | None = None) -> ProjectConfig:
    from sheba.resources.registry import parse_resource_catalog

    _table(
        data,
        "sheba.toml",
        {
            "schema_version",
            "default_host",
            "default_profile",
            "default_model",
            "hosts",
            "skills",
            "rules",
        }
        | _RESOURCE_TOGGLES,
    )
    version = _schema_version(data, required=True)
    hosts = _table(data.get("hosts", {}), "project hosts", {host.value for host in HostId})
    resources = parse_resource_catalog(data, SourceLayer.PROJECT, verified_worktree)
    project = ProjectConfig(
        schema_version=version,
        default_host=_enum(data["default_host"], HostId, "default_host")
        if "default_host" in data
        else None,
        default_profile=_optional_id(data, "default_profile"),
        default_model=_optional_id(data, "default_model"),
        hosts={
            HostId(host): _project_selection(
                _table(selection, "project host selection", _SELECTION_KEYS)
            )
            for host, selection in hosts.items()
        },
        **_resource_toggles(data),
        **resources,
    )
    if verified_worktree is None and any(resources.values()):
        raise ConflictOrDeniedError(
            "repo-local resources require a verified Git worktree", code="not_in_git_repo"
        )
    return project


def _parse_global(
    data: TomlTable, *, asset_root: str | None = None, validate_references: bool = True
) -> GlobalConfig:
    from sheba.resources.registry import parse_resource_catalog

    _table(data, "global config", _CATALOG_KEYS | {"model_templates"})
    host, model, default_profiles = _defaults(data)
    models, missing_provider = _parse_models(data, SourceLayer.GLOBAL)
    parsed = GlobalConfig(
        schema_version=_schema_version(data),
        default_host=host,
        default_model=model,
        default_profiles=default_profiles,
        model_templates=_model_templates(data),
        providers=_providers(data, SourceLayer.GLOBAL),
        models=models,
        plugins=_plugins(data, SourceLayer.GLOBAL),
        profiles=_profiles(data, SourceLayer.GLOBAL),
        **parse_resource_catalog(data, SourceLayer.GLOBAL, asset_root),
    )
    if validate_references and missing_provider:
        raise MissingBindingError("model requires a provider binding")
    return parsed


def _same_codex_root(public_home: str, private_home: str) -> bool:
    try:
        same_path = realpath_preserving_io(public_home) == realpath_preserving_io(private_home)
        return same_path or os.path.samefile(public_home, private_home)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        raise PathError("cannot inspect Codex directory identity") from None


def _host_binary(table: TomlTable, field: str = "binary") -> str | None:
    if field not in table:
        return None
    path = table[field]
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        raise InvalidInputError("host binary must be an absolute path", code="invalid_host_binary")
    return _path(path, field)


def _machine_hosts(data: TomlTable) -> dict[HostId, HostHostConfig]:
    from sheba.hosts.base import validate_shared_resource_selection

    hosts = {}
    host_fields = {
        HostId.PI: {"agent_dir", "offline", "preset_binary"},
        HostId.CODEX: {"codex_home", "public"},
        HostId.DSH: {"root_dir", "public"},
        HostId.AGY: {"root_dir", "public"},
    }
    host_tables = _table(data.get("hosts", {}), "machine hosts", {host.value for host in HostId})
    for key, value in host_tables.items():
        host = HostId(key)
        keys = {"binary", "instances", "shared_resources"} | host_fields[host]
        table = _table(value, "machine host", keys)
        binary = _host_binary(table)
        instances = {}
        instance_keys = (
            {"root_dir", "visibility", "resource_loading"}
            if host is HostId.PI
            else {"root_dir", "visibility"}
        )
        for name, instance in _entries(table, "instances", instance_keys):
            if host is not HostId.PI and name == "public":
                raise InvalidInputError(f"instance ID public is reserved for hosts.{host}.public")
            resource_loading = (
                _enum(instance["resource_loading"], PiResourceLoading, "resource_loading")
                if host is HostId.PI and "resource_loading" in instance
                else None
            )
            instances[name] = HostInstance(
                id=name,
                host=host,
                root_dir=_path(instance.get("root_dir"), "root_dir", canonical=True),
                visibility=_visibility(instance, SourceLayer.MACHINE),
                resource_loading=resource_loading,
            )
        codex_home = _optional_path(table, "codex_home")
        public_home = None
        root_dir = (
            _path(table["root_dir"], "root_dir", canonical=True) if "root_dir" in table else None
        )
        public_root = None
        if "public" in table:
            codex = host is HostId.CODEX
            key = "codex_home" if codex else "root_dir"
            public = _table(table["public"], f"hosts.{host}.public", {key})
            selected_public = _path(public.get(key), f"public {key}", canonical=True)
            private_roots = [instance.root_dir for instance in instances.values()]
            primary = codex_home if codex else root_dir
            if primary is not None:
                private_roots.append(primary)
            overlap = _same_codex_root if codex else directories_overlap
            if any(overlap(selected_public, private_root) for private_root in private_roots):
                raise InvalidInputError(
                    f"[hosts.{host}.public].{key} overlaps a private host directory",
                    code=f"{host}_public_root_overlap",
                )
            if codex:
                public_home = selected_public
            else:
                public_root = selected_public
            instances["public"] = HostInstance("public", host, selected_public, Visibility.PUBLIC)
        shared = {}
        for target, selection in _entries(table, "shared_resources", {"skills", "mcps", "rules"}):
            selected = SharedResourceSelection(
                **{
                    kind: tuple(
                        dict.fromkeys(_identifier(name, kind) for name in _list(selection, kind))
                    )
                    for kind in ("skills", "mcps", "rules")
                }
            )
            validate_shared_resource_selection(host, target, selected)
            shared[target] = selected
        hosts[host] = HostHostConfig(
            binary=binary,
            preset_binary=_host_binary(table, "preset_binary"),
            agent_dir=_optional_path(table, "agent_dir"),
            offline=_boolean(table.get("offline", True), "offline"),
            codex_home=codex_home,
            public_codex_home=public_home,
            root_dir=root_dir,
            public_root_dir=public_root,
            instances=instances,
            shared_resources=shared,
        )
    return hosts


def _clone_identity(clone_id: str, table: TomlTable) -> CloneIdentityRecord:
    return CloneIdentityRecord(
        clone_id=clone_id,
        common_dir_realpath=decode_toml_path(
            _text(table.get("common_dir_realpath"), "common_dir_realpath"),
            "common_dir_realpath",
            canonical=True,
        ),
        common_dir_dev=_integer(table.get("common_dir_dev"), "common_dir_dev", 0),
        common_dir_ino=_integer(table.get("common_dir_ino"), "common_dir_ino", 0),
    )


def validate_scope(value: object) -> str:
    """Validate an exact typed grant scope or the all-items wildcard."""
    scope = _text(value, "grant scope")
    if scope == "*":
        return scope
    prefix, _, name = scope.partition(":")
    if prefix not in VALID_SCOPE_PREFIXES:
        raise InvalidInputError("invalid grant scope")
    if prefix in ResourceKind:
        from sheba.resources.registry import resource_id

        resource_id(name, "grant scope ID")
    else:
        _identifier(name, "grant scope ID", PLUGIN_ID_RE if prefix == "plugin" else ID_RE)
    return scope


def _grants(data: TomlTable) -> dict[str, CloneGrant]:
    grants = {}
    keys = _CLONE_IDENTITY_KEYS | {"granted_at", "scopes"}
    for name, table in _entries(data, "grants", keys, pattern=HEX32_RE):
        identity = _clone_identity(name, table)
        stamp = _text(table.get("granted_at"), "granted_at")
        if not _UTC_TIMESTAMP.fullmatch(stamp):
            raise InvalidInputError("granted_at must be an ISO-8601 UTC timestamp")
        try:
            tomllib.loads(f"stamp = {stamp}")  # Validate the calendar date and time.
        except ValueError:
            raise InvalidInputError("granted_at must be an ISO-8601 UTC timestamp") from None
        scopes = tuple(validate_scope(value) for value in _list(table, "scopes"))
        if not scopes:
            raise InvalidInputError("grant scopes must be nonempty")
        grants[name] = CloneGrant(
            clone_id=name,
            common_dir_realpath=identity.common_dir_realpath,
            common_dir_dev=identity.common_dir_dev,
            common_dir_ino=identity.common_dir_ino,
            granted_at=stamp,
            scopes=scopes,
        )
    return grants


def _clone_overrides(data: TomlTable) -> dict[str, CloneOverride]:
    overrides = {}
    for name, table in _entries(data, "clone_overrides", _SELECTION_KEYS, pattern=HEX32_RE):
        enabled, disabled = _plugin_toggles(table)
        overrides[name] = CloneOverride(
            clone_id=name,
            default_model=_optional_id(table, "default_model"),
            profile=_optional_id(table, "profile"),
            plugins_enable=enabled,
            plugins_disable=disabled,
            **_resource_toggles(table),
        )
    return overrides


def _parse_machine_host_settings(data: TomlTable) -> MachineConfig:
    schema_version = _schema_version(data)
    export = _table(data.get("export", {}), "export", {"bin_dir"})
    return MachineConfig(
        schema_version=schema_version,
        export_bin_dir=_optional_path(export, "bin_dir"),
        hosts=_machine_hosts(data),
    )


def _configured_executable(value: object, field: str) -> str:
    path = _path(value, field, canonical=True)
    if path == "/":
        raise InvalidInputError(f"{field} must refer to an executable file")
    if "$" in path or any(is_protected_segment(part) for part in Path(path).parts):
        raise InvalidInputError(f"{field} must be a literal path outside protected storage")
    return path


def _optional_configured_executable(table: TomlTable, key: str, section: str) -> str | None:
    return _configured_executable(table[key], f"{section}.{key}") if key in table else None


def _mux_session(table: TomlTable, section: str) -> str | None:
    if "session" not in table:
        return None
    session = _identifier(table["session"], f"{section}.session", MUX_SESSION_NAME_RE)
    if not session.isprintable() or contains_secret_component(session):
        raise InvalidInputError(f"{section}.session must be printable and free of credentials")
    return session


def _parse_rex_backend(value: object) -> RexBackendConfig:
    section = "mux.rex"
    table = _table(value, section, {"binary", "socket", "session", "timeout_seconds"})
    timeout = table.get("timeout_seconds", 10)
    if type(timeout) is not int or timeout not in REX_TIMEOUT_RANGE:
        raise InvalidInputError("mux.rex.timeout_seconds must be an integer between 1 and 300")
    return RexBackendConfig(
        binary=_optional_configured_executable(table, "binary", section),
        socket=normalize_local_unix_socket_path(
            _path(table["socket"], "mux.rex.socket"), allow_unix_url=True
        )
        if "socket" in table
        else None,
        session=_mux_session(table, section),
        timeout_seconds=timeout,
    )


def _parse_tmux_backend(value: object) -> TmuxBackendConfig:
    section = "mux.tmux"
    table = _table(value, section, {"binary", "socket", "socket_name", "session"})
    if "socket" in table and "socket_name" in table:
        raise InvalidInputError("mux.tmux.socket and mux.tmux.socket_name are mutually exclusive")
    socket_name = None
    if "socket_name" in table:
        socket_name = _identifier(table["socket_name"], "mux.tmux.socket_name", TMUX_SOCKET_NAME_RE)
        if socket_name in {".", ".."} or is_protected_segment(socket_name):
            raise InvalidInputError("mux.tmux.socket_name must be a local socket name")
    return TmuxBackendConfig(
        binary=_optional_configured_executable(table, "binary", section),
        socket=normalize_local_unix_socket_path(_path(table["socket"], "mux.tmux.socket"))
        if "socket" in table
        else None,
        socket_name=socket_name,
        session=_mux_session(table, section),
    )


def _parse_mux(value: object) -> MuxConfig:
    table = _table(value, "mux", {"backend", "editor_binary", "rex", "tmux"})
    return MuxConfig(
        backend=_enum(table["backend"], MuxBackendId, "mux.backend")
        if "backend" in table
        else None,
        editor_binary=_optional_configured_executable(table, "editor_binary", "mux"),
        rex=_parse_rex_backend(table.get("rex", {})),
        tmux=_parse_tmux_backend(table.get("tmux", {})),
    )


def _parse_review_argv_template(table: TomlTable) -> tuple[str, ...]:
    field = "review_plugin.argv_template"
    args = _list(table, "argv_template")
    argv: list[str] = []
    for arg in args:
        if not isinstance(arg, str) or not arg or _CONTROL.search(arg):
            raise InvalidInputError(f"{field} requires nonempty strings without control characters")
        if contains_secret_component(arg):
            raise InvalidInputError(f"{field} cannot contain credentials")
        argv.append(arg)
    if len(argv) < 2 or _REVIEW_REQUEST_ARG not in argv[1:]:
        raise InvalidInputError(f"{field} requires an executable and a standalone request argument")

    executable = argv[0]
    if "{" in executable or "}" in executable or any(char.isspace() for char in executable):
        raise InvalidInputError(f"{field} requires a literal executable in its first element")
    if executable.startswith("/"):
        argv[0] = _configured_executable(executable, field)
    elif executable in {".", ".."} or not BARE_EXEC_NAME_RE.fullmatch(executable):
        raise InvalidInputError(f"{field} requires an absolute path or a bare executable name")
    basename = os.path.basename(executable)
    if basename in _REVIEW_INTERPRETERS or _REVIEW_VERSIONED_PYTHON_RE.fullmatch(basename):
        raise InvalidInputError(f"{field} requires a wrapper executable outside interpreter names")

    for previous, arg in pairwise(argv):
        if arg == _REVIEW_REQUEST_ARG:
            if previous in _REVIEW_CODE_FLAGS or previous.startswith("+"):
                raise InvalidInputError(f"{field} cannot place a data argument after a code flag")
        elif "{" in arg or "}" in arg:
            raise InvalidInputError(f"{field} contains an invalid placeholder")
    return tuple(argv)


def _parse_review_plugin(value: object) -> ReviewPluginConfig:
    section = "review_plugin"
    hook_fields = {
        ReviewHookMode.LUA_MODULE: "module",
        ReviewHookMode.EX_COMMAND: "command",
        ReviewHookMode.ARGV_TEMPLATE: "argv_template",
    }
    table = _table(value, section, {"mode", "nvim_binary", "target_mode", *hook_fields.values()})
    if any(isinstance(item, str) and contains_secret_component(item) for item in table.values()):
        raise InvalidInputError("review_plugin fields cannot contain credentials")
    mode = _enum(table.get("mode", ReviewHookMode.LUA_MODULE), ReviewHookMode, "review_plugin.mode")
    if table.keys() & hook_fields.values() != {hook_fields[mode]}:
        raise InvalidInputError("review_plugin requires exactly the hook field for its mode")

    module = None
    command = None
    argv_template = ()
    if mode is ReviewHookMode.LUA_MODULE:
        module = _identifier(table["module"], "review_plugin.module", REVIEW_MODULE_RE)
        if len(module) > 128 or module.startswith(".") or module.endswith(".") or ".." in module:
            raise InvalidInputError("invalid review_plugin.module")
    elif mode is ReviewHookMode.EX_COMMAND:
        command = _identifier(table["command"], "review_plugin.command", REVIEW_CMD_RE)
        if len(command) > 64:
            raise InvalidInputError("invalid review_plugin.command")
    else:
        if "nvim_binary" in table:
            raise InvalidInputError("review_plugin.nvim_binary is forbidden in argv_template mode")
        argv_template = _parse_review_argv_template(table)

    return ReviewPluginConfig(
        mode=mode,
        module=module,
        command=command,
        argv_template=argv_template,
        nvim_binary=_optional_configured_executable(table, "nvim_binary", section),
        target_mode=_enum(
            table.get("target_mode", ReviewTargetMode.DIRECT),
            ReviewTargetMode,
            "review_plugin.target_mode",
        ),
    )


def _parse_machine(data: TomlTable, *, validate_references: bool = True) -> MachineConfig:
    keys = {"global", "export", "hosts", "mcp_env", "clone_identities", "grants", "clone_overrides"}
    _table(data, "host.toml", _CATALOG_KEYS | keys | {"mux", "review_plugin"})
    global_settings = _table(data.get("global", {}), "global", {"dir"})
    host, model, default_profiles = _defaults(data)
    models, missing_provider = _parse_models(data, SourceLayer.MACHINE)
    parsed = replace(
        _parse_machine_host_settings(data),
        default_host=host,
        default_model=model,
        default_profiles=default_profiles,
        global_dir=_optional_path(global_settings, "dir"),
        providers=_providers(data, SourceLayer.MACHINE),
        mcp_env={
            name: McpEnvBinding(
                id=name,
                env_var=_env_var(table.get("env_var")),
                visibility=_visibility(table, SourceLayer.MACHINE),
                hosts=_hosts(table),
            )
            for name, table in _entries(data, "mcp_env", {"env_var", "visibility", "hosts"})
        },
        models=models,
        plugins=_plugins(data, SourceLayer.MACHINE),
        profiles=_profiles(data, SourceLayer.MACHINE),
        clone_identities={
            name: _clone_identity(name, table)
            for name, table in _entries(
                data, "clone_identities", _CLONE_IDENTITY_KEYS, pattern=HEX32_RE
            )
        },
        grants=_grants(data),
        clone_overrides=_clone_overrides(data),
        mux=_parse_mux(data["mux"]) if "mux" in data else None,
        review_plugin=_parse_review_plugin(data["review_plugin"])
        if "review_plugin" in data
        else None,
    )
    if validate_references and missing_provider:
        raise MissingBindingError("model requires a provider binding")
    return parsed


def _parse_toml(contents: str, layer: SourceLayer) -> TomlTable:
    try:
        return tomllib.loads(contents)
    except (ValueError, RecursionError) as exc:
        if layer is SourceLayer.MACHINE:
            if not isinstance(exc, tomllib.TOMLDecodeError):
                raise InvalidInputError("local.line.1.column.1", code="toml_parse_error") from None
            line = getattr(exc, "lineno", None)
            column = getattr(exc, "colno", None)
            if line is None or column is None:
                # Python 3.12 and 3.13 expose scanner coordinates only in the message suffix.
                match = _TOML_LOCATION.search(str(exc))
                if match:
                    line, column = match.groups()
                else:
                    line = contents.count("\n") + 1
                    column = len(contents.rsplit("\n", 1)[-1]) + 1
            raise InvalidInputError(
                f"local.line.{line}.column.{column}", code="toml_parse_error"
            ) from None
        label = "global config" if layer is SourceLayer.GLOBAL else "sheba.toml"
        raise InvalidInputError(f"invalid TOML in {label}") from None


def resolve_config_dir(env: Mapping[str, str]) -> Path:
    """Return the Sheba configuration directory for the supplied environment."""
    if config_home := env.get("XDG_CONFIG_HOME"):
        return Path(_path(config_home, "XDG_CONFIG_HOME")) / "sheba"
    home = env.get("HOME")
    home_dir = Path(_path(home, "HOME")) if home else Path.home()
    return home_dir / ".config" / "sheba"


def _has_link(path: Path) -> bool:
    """Identify link violations after the descriptor-relative reader rejects a path."""
    import stat

    for part in (*reversed(path.parents), path):
        try:
            info = os.lstat(part)
        except OSError as exc:
            if is_io_oserror(exc):
                raise PathError(
                    "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                ) from None
            continue
        if stat.S_ISLNK(info.st_mode):
            return True
    try:
        leaf = os.lstat(path)
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        return False
    return stat.S_ISREG(leaf.st_mode) and leaf.st_nlink > 1


def _read_config(
    path: Path,
    layer: SourceLayer,
    *,
    required: bool = False,
    input_digests: dict[str, str] | None = None,
) -> TomlTable | None:
    if (
        any(part.casefold() in {"sessions", "keychains", "keyrings"} for part in path.parts)
        or path.name.casefold() == "auth.json"
        or path.suffix.casefold() in {".keyring", ".keychain", ".keychain-db"}
    ):
        raise InvalidInputError("configuration path points to credential or session storage")
    try:
        if layer is SourceLayer.MACHINE:
            # A global-only installation needs no private directory until host.toml exists.
            if not required:
                try:
                    if safe_stat(path.parent, path.name) is None:
                        return None
                except PathError as exc:
                    if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                        raise
                    # The private reader can diagnose a root mode or owner mismatch.
                    pass
            data, _ = safe_read_bytes(
                path.parent,
                path.name,
                require_owner=True,
                required_mode=0o600,
                require_root_mode=0o700,
            )
            try:
                contents = data.decode("utf-8")
            except UnicodeDecodeError as exc:
                prefix = data[: exc.start]
                line = prefix.count(b"\n") + 1
                last_nl = prefix.rfind(b"\n")
                line_bytes = prefix[last_nl + 1 :] if last_nl != -1 else prefix
                column = len(line_bytes.decode("utf-8")) + 1
                raise InvalidInputError(
                    f"local.line.{line}.column.{column}", code="toml_parse_error"
                ) from None
        else:
            contents, _ = safe_read_text(path.parent, path.name)
    except FileNotFoundError:
        if required:
            raise InvalidInputError("explicit configuration path is missing") from None
        return None
    except PathError as exc:
        if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
            raise
        if required and (layer is not SourceLayer.MACHINE or not _has_link(path)):
            raise InvalidInputError("explicit configuration path is unreadable") from None
        raise
    if input_digests is not None:
        input_digests[str(path)] = sha256_bytes(contents.encode("utf-8"))
    return _parse_toml(contents, layer)


def resolve_machine_config_path(env: Mapping[str, str]) -> Path:
    if "SHEBA_HOST_CONFIG" in env:
        return _explicit_file_path(env["SHEBA_HOST_CONFIG"], "SHEBA_HOST_CONFIG")
    return (resolve_config_dir(env) / "host.toml").absolute()


def _read_machine_config(
    env: Mapping[str, str], *, input_digests: dict[str, str] | None = None
) -> tuple[TomlTable | None, Path]:
    path = resolve_machine_config_path(env)
    return _read_config(
        path,
        SourceLayer.MACHINE,
        required="SHEBA_HOST_CONFIG" in env,
        input_digests=input_digests,
    ), path


def _load_global_config(
    env: Mapping[str, str],
    machine: MachineConfig | None,
    machine_path: Path,
    *,
    input_digests: dict[str, str] | None = None,
) -> tuple[TomlTable | None, Path, GlobalConfig | None]:
    path, required = _global_config_source(
        env, machine.global_dir if machine is not None else None, machine_path
    )
    data = _read_config(path, SourceLayer.GLOBAL, required=required, input_digests=input_digests)
    parsed = (
        _parse_global(data, asset_root=str(path.parent), validate_references=False)
        if data is not None
        else None
    )
    return data, path, parsed


def require_project_write_destination(destination: Path, env: dict[str, str]) -> None:
    """Ensure a project edit cannot target trusted configuration or a projection."""
    conflict = ConflictOrDeniedError(
        "project configuration overlaps a trusted configuration or projection",
        code="project_config_destination_conflict",
    )

    def aliases(path: Path) -> bool:
        if os.path.abspath(destination) == os.path.abspath(path):
            return True
        if realpath_preserving_io(destination) == realpath_preserving_io(path):
            return True
        try:
            return os.path.samefile(destination, path)
        except (FileNotFoundError, NotADirectoryError):
            return False

    with _redact_os_errors():
        if paths_overlap_projection_root((destination,), env):
            raise conflict
        machine_path = resolve_machine_config_path(env)
        if aliases(machine_path):
            raise conflict
        global_dir = None
        if "SHEBA_GLOBAL_CONFIG" not in env and "SHEBA_GLOBAL_DIR" not in env:
            machine_data, _ = _read_machine_config(env)
            global_settings = _table((machine_data or {}).get("global", {}), "global", {"dir"})
            global_dir = _optional_path(global_settings, "dir")
        global_path, _ = _global_config_source(env, global_dir, machine_path)
        if aliases(global_path):
            raise conflict


def _machine_resources(
    machine: MachineConfig,
    data: TomlTable,
    path: Path | None,
    global_config: GlobalConfig | None,
) -> MachineConfig:
    from sheba.resources.registry import parse_resource_catalog

    return replace(
        machine,
        **parse_resource_catalog(
            data,
            SourceLayer.MACHINE,
            str(path.parent) if path is not None else None,
            inherited=global_config,
        ),
    )


def load_machine_config(
    env: Mapping[str, str], *, validate_references: bool = True
) -> tuple[MachineConfig | None, Path]:
    """Read only the machine layer, returning its target path even when absent."""
    data, path = _read_machine_config(env)
    if data is None:
        return None, path
    machine = _parse_machine(data, validate_references=validate_references)
    if _RESOURCE_TABLES & data.keys():
        _, _, global_config = _load_global_config(env, machine, path)
        machine = _machine_resources(machine, data, path, global_config)
    return machine, path


def load_trusted_catalogs(env: Mapping[str, str]) -> tuple[LoadedConfig | None, Path]:
    """Load and validate the Global and Machine layers without probing a project."""
    data, path = _read_machine_config(env)
    machine = _parse_machine(data, validate_references=False) if data is not None else None
    global_data, global_path, global_config = _load_global_config(env, machine, path)
    if machine is not None and _RESOURCE_TABLES & data.keys():
        machine = _machine_resources(machine, data, path, global_config)
    config = _assemble_loaded_config(
        global_config=global_config,
        machine=machine,
        project=None,
        global_data=global_data,
        machine_data=data,
        global_path=global_path,
        machine_path=path,
        project_path=None,
        validate_references=True,
    )
    return config, path


def load_machine_config_for_mutation(
    env: Mapping[str, str],
) -> tuple[MachineConfig | None, Path]:
    """Read host.toml once and validate machine + active global schemas and bindings."""
    config, path = load_trusted_catalogs(env)
    return config.machine_config if config is not None else None, path


def load_machine_host_settings(env: Mapping[str, str]) -> tuple[MachineConfig | None, Path]:
    """Read machine settings needed to resolve a trusted native executable."""
    data, path = _read_machine_config(env)
    return (_parse_machine_host_settings(data) if data is not None else None), path


def load_default_probe_settings(env: Mapping[str, str]) -> tuple[HostId, MachineConfig | None]:
    """Select a trusted default and read its binary settings from the same Machine snapshot."""
    machine, machine_path = _read_machine_config(env)
    host = _default_probe_host(env, machine, machine_path)
    return host, _parse_machine_probe_settings(machine, host)


def _default_probe_host(
    env: Mapping[str, str], machine: TomlTable | None, machine_path: Path
) -> HostId:
    if machine is not None:
        _schema_version(machine)
        defaults = _table(machine.get("defaults", {}), "defaults")
        if "host" in defaults:
            return _enum(defaults["host"], HostId, "default host")
    global_settings = _table((machine or {}).get("global", {}), "global", {"dir"})
    global_dir = _optional_path(global_settings, "dir")
    path, required = _global_config_source(env, global_dir, machine_path)
    data = _read_config(path, SourceLayer.GLOBAL, required=required)
    if data is not None:
        _schema_version(data)
        defaults = _table(data.get("defaults", {}), "defaults")
        if "host" in defaults:
            return _enum(defaults["host"], HostId, "default host")
    return HostId.PI


def load_machine_probe_settings(
    env: Mapping[str, str], host: HostId, *, preset: bool = False
) -> tuple[MachineConfig | None, Path | None]:
    """Read trusted binary settings and best-effort private roots for a standalone probe."""
    data, path = _read_machine_config(env)
    return _parse_machine_probe_settings(
        data, host, preset=preset
    ), path if data is not None else None


def _parse_machine_probe_settings(
    data: TomlTable | None, host: HostId, *, preset: bool = False
) -> MachineConfig | None:
    if data is None:
        return None
    schema_version = _schema_version(data)
    hosts = data.get("hosts")
    host_configs: dict[HostId, HostHostConfig] = {}
    for host_id in HostId:
        host_settings = hosts.get(host_id.value) if isinstance(hosts, dict) else None
        if not isinstance(host_settings, dict):
            continue
        key = (
            "preset_binary"
            if preset and host_id is HostId.PI and "preset_binary" in host_settings
            else "binary"
        )
        binary = _host_binary(host_settings, key) if host_id is host else None
        instances: dict[str, HostInstance] = {}
        raw_instances = host_settings.get("instances")
        if isinstance(raw_instances, dict):
            for inst_id, raw_instance in raw_instances.items():
                if (
                    not isinstance(inst_id, str)
                    or not inst_id
                    or not isinstance(raw_instance, dict)
                    or raw_instance.get("visibility") == Visibility.PUBLIC.value
                ):
                    continue
                try:
                    root_dir = _path(raw_instance.get("root_dir"), "root_dir", canonical=True)
                except InvalidInputError:
                    continue
                instances[inst_id] = HostInstance(
                    id=inst_id,
                    host=host_id,
                    root_dir=root_dir,
                    visibility=Visibility.GRANTED_PROJECTS,
                )
        if binary is not None or instances:
            host_configs[host_id] = HostHostConfig(binary=binary, instances=instances)
    mcp_env: dict[str, McpEnvBinding] = {}
    raw_mcp_env = data.get("mcp_env")
    if isinstance(raw_mcp_env, dict):
        for name, raw_binding in raw_mcp_env.items():
            if not isinstance(name, str) or not name or not isinstance(raw_binding, dict):
                continue
            env_var = raw_binding.get("env_var")
            if isinstance(env_var, str) and ENV_VAR_RE.fullmatch(env_var):
                mcp_env[name] = McpEnvBinding(
                    id=name,
                    env_var=env_var,
                    visibility=Visibility.GRANTED_PROJECTS,
                )
    export = data.get("export")
    return MachineConfig(
        schema_version=schema_version,
        hosts=host_configs,
        export_bin_dir=_optional_path(export, "bin_dir") if isinstance(export, dict) else None,
        mcp_env=mcp_env,
    )


def _require_binding[K, V](key: K | None, bindings: dict[K, V], kind: str) -> None:
    if key is not None and key not in bindings:
        raise MissingBindingError(f"missing {kind} binding")


def _require_plugin_binding(
    plugin_id: str, plugins: dict[str, PluginDeclaration], host: HostId | None
) -> PluginDeclaration:
    _require_binding(plugin_id, plugins, "plugin")
    plugin = plugins[plugin_id]
    if host is not None and plugin.host is not host:
        raise MissingBindingError(
            "plugin does not support target host", code="host_plugin_mismatch"
        )
    return plugin


def _validate_profile_shim_names(profiles: Mapping[str, ProfileConfig]) -> None:
    shim_names: set[str] = set()
    for profile in profiles.values():
        if profile.shim_name in shim_names:
            raise InvalidInputError("profile shim_name collision")
        shim_names.add(profile.shim_name)


def _validate_references(config: LoadedConfig, *, defer_profile_defaults: bool = False) -> None:
    _validate_profile_shim_names(config.profiles)
    for profile in config.profiles.values():
        if profile.instance_id is not None:
            _require_binding((profile.host, profile.instance_id), config.instances, "instance")
        for plugin_id in (*profile.plugins_enable, *profile.plugins_disable):
            _require_plugin_binding(plugin_id, config.plugins, profile.host)
        _require_binding(profile.default_model, config.models, "model")
        for kind in ResourceKind:
            section = f"{kind}s"
            catalog = getattr(config, section)
            for name in (*getattr(profile, section), *getattr(profile, f"{section}_disable")):
                _require_binding(name, catalog, kind)

    for layer in (config.global_config, config.machine_config, config.project_config):
        if layer is not None:
            _require_binding(layer.default_model, config.models, "model")

    for trusted in (config.global_config, config.machine_config):
        if trusted is None or defer_profile_defaults:
            continue
        for host, name in trusted.default_profiles.items():
            _require_binding(name, config.profiles, "profile")
            if config.profiles[name].host is not host:
                raise MissingBindingError("default profile has no binding for the selected host")

    selections: list[tuple[HostId | None, ProjectHostSelection | CloneOverride]] = []
    if config.project_config is not None:
        project = config.project_config
        if not defer_profile_defaults:
            _require_binding(project.default_profile, config.profiles, "profile")
        for kind in ResourceKind:
            section = f"{kind}s"
            catalog = getattr(config, section)
            for selection in (project, *project.hosts.values()):
                for suffix in ("enable", "disable"):
                    for name in getattr(selection, f"{section}_{suffix}"):
                        _require_binding(name, catalog, kind)
        for host, selection in project.hosts.items():
            profile = (
                config.profiles.get(selection.profile) if selection.profile is not None else None
            )
            if not defer_profile_defaults and profile is not None and profile.host is not host:
                raise MissingBindingError("project profile has no binding for the selected host")
            selections.append((host, selection))
    if config.machine_config is not None:
        selections.extend((None, clone) for clone in config.machine_config.clone_overrides.values())
    for host, selection in selections:
        _require_binding(selection.default_model, config.models, "model")
        if not defer_profile_defaults:
            _require_binding(selection.profile, config.profiles, "profile")
        for plugin_id in (*selection.plugins_enable, *selection.plugins_disable):
            _require_plugin_binding(plugin_id, config.plugins, host)
        for kind in ResourceKind:
            section = f"{kind}s"
            catalog = getattr(config, section)
            for suffix in ("enable", "disable"):
                for name in getattr(selection, f"{section}_{suffix}"):
                    _require_binding(name, catalog, kind)


def _has_missing_model_provider(data: TomlTable | None) -> bool:
    if data is None:
        return False
    raw_models = data.get("models")
    if not isinstance(raw_models, dict):
        return False
    return any(isinstance(table, dict) and "provider" not in table for table in raw_models.values())


def _assemble_loaded_config(
    *,
    global_config: GlobalConfig | None,
    machine: MachineConfig | None,
    project: ProjectConfig | None,
    global_data: TomlTable | None,
    machine_data: TomlTable | None,
    global_path: Path | None,
    machine_path: Path | None,
    project_path: Path | None,
    validate_references: bool,
    defer_profile_defaults: bool = False,
) -> LoadedConfig | None:
    from sheba.resources import (
        BUNDLED_SKILL_IDS,
        PI_DAILY_BUNDLED_SKILL_IDS,
        bundled_skills,
        pi_daily_bundled_skills,
    )
    from sheba.resources.registry import normalize_mcp_bindings

    global_catalog = global_config or GlobalConfig()
    machine_catalog = machine or MachineConfig()
    merged_profiles = global_catalog.profiles | machine_catalog.profiles
    _validate_profile_shim_names(merged_profiles)
    if validate_references and (
        _has_missing_model_provider(machine_data) or _has_missing_model_provider(global_data)
    ):
        raise MissingBindingError("model requires a provider binding")
    if global_config is None and machine is None and project is None:
        return None

    templates = global_catalog.model_templates
    providers = global_catalog.providers | machine_catalog.providers
    models = global_catalog.models | machine_catalog.models
    for name, model in models.items():
        if validate_references:
            _require_binding(model.provider, providers, "provider")
        if model.template is not None:
            if validate_references:
                _require_binding(model.template, templates, "model template")
            if model.remote_id is None and model.template in templates:
                models[name] = replace(model, remote_id=templates[model.template].remote_id)

    skills = (
        bundled_skills()
        | pi_daily_bundled_skills()
        | global_catalog.skills
        | machine_catalog.skills
    )
    mcps = global_catalog.mcps | machine_catalog.mcps
    rules = global_catalog.rules | machine_catalog.rules
    if project is not None:
        if (
            project.skills.keys()
            & (skills.keys() | set(BUNDLED_SKILL_IDS) | set(PI_DAILY_BUNDLED_SKILL_IDS))
            or project.rules.keys() & rules.keys()
        ):
            raise InvalidInputError("repo-local resource collides with a trusted catalog entry")
        skills.update(project.skills)
        rules.update(project.rules)

    config = LoadedConfig(
        global_config=global_config,
        machine_config=machine,
        project_config=project,
        global_path=str(global_path) if global_config is not None and global_path else None,
        machine_path=str(machine_path) if machine is not None and machine_path else None,
        project_path=str(project_path) if project is not None and project_path else None,
        model_templates=templates,
        providers=providers,
        mcp_env=normalize_mcp_bindings(
            mcps, providers, machine_catalog.mcp_env, validate_references=validate_references
        ),
        models=models,
        plugins=_merge_plugin_catalogs(global_catalog.plugins, machine_catalog.plugins),
        profiles=merged_profiles,
        instances={
            (host, name): instance
            for host, host_config in machine_catalog.hosts.items()
            for name, instance in host_config.instances.items()
        },
        skills=skills,
        mcps=mcps,
        rules=rules,
    )
    if validate_references:
        _validate_references(config, defer_profile_defaults=defer_profile_defaults)
    return config


def load_config(
    cwd: str | Path,
    env: dict[str, str],
    *,
    worktree_root: str | None = None,
    project_bytes: bytes | None = None,
    validate_references: bool = True,
    input_digests: dict[str, str] | None = None,
    defer_profile_defaults: bool = False,
    include_project: bool = True,
) -> LoadedConfig | None:
    """Load the three layers and resolve references against the merged catalogs."""
    machine_data, machine_path = _read_machine_config(env, input_digests=input_digests)
    machine = (
        _parse_machine(machine_data, validate_references=False)
        if machine_data is not None
        else None
    )
    global_data, global_path, global_config = _load_global_config(
        env, machine, machine_path, input_digests=input_digests
    )
    if machine is not None and _RESOURCE_TABLES & machine_data.keys():
        machine = _machine_resources(machine, machine_data, machine_path, global_config)

    project_path = project = None
    if include_project:
        try:
            project_path = (
                Path(worktree_root or realpath_preserving_io(cwd)).absolute() / "sheba.toml"
            )
        except OSError as exc:
            if is_io_oserror(exc):
                raise PathError(
                    "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                ) from None
            raise InvalidInputError("invalid project configuration directory") from None
        except ValueError:
            raise InvalidInputError("invalid project configuration directory") from None
        if project_bytes is None:
            project_data = _read_config(
                project_path, SourceLayer.PROJECT, input_digests=input_digests
            )
        else:
            try:
                project_data = _parse_toml(project_bytes.decode("utf-8"), SourceLayer.PROJECT)
            except UnicodeDecodeError:
                raise InvalidInputError("invalid UTF-8 in sheba.toml") from None
        verified_worktree = None
        if project_data is not None and (project_data.get("skills") or project_data.get("rules")):
            from sheba.git_identity import resolve_worktree_identity

            identity = resolve_worktree_identity(cwd)
            if (
                identity is not None
                and identity.reverse_gitdir_valid
                and Path(identity.worktree_root) == project_path.parent
            ):
                verified_worktree = identity.worktree_root
        project = (
            _parse_project(project_data, verified_worktree=verified_worktree)
            if project_data is not None
            else None
        )
    return _assemble_loaded_config(
        global_config=global_config,
        machine=machine,
        project=project,
        global_data=global_data,
        machine_data=machine_data,
        global_path=global_path,
        machine_path=machine_path,
        project_path=project_path,
        validate_references=validate_references,
        defer_profile_defaults=defer_profile_defaults,
    )


def validate_import_proposal(proposal_toml: Mapping[str, str]) -> None:
    """Validate both generated TOML layers as a standalone merged configuration."""
    global_data = _parse_toml(proposal_toml["global"], SourceLayer.GLOBAL)
    machine_data = _parse_toml(proposal_toml["machine"], SourceLayer.MACHINE)
    global_config = _parse_global(global_data, validate_references=False)
    machine = _parse_machine(machine_data, validate_references=False)
    if _RESOURCE_TABLES & machine_data.keys():
        machine = _machine_resources(machine, machine_data, None, global_config)
    _assemble_loaded_config(
        global_config=global_config,
        machine=machine,
        project=None,
        global_data=global_data,
        machine_data=machine_data,
        global_path=None,
        machine_path=None,
        project_path=None,
        validate_references=True,
    )


@dataclass(frozen=True)
class MergedPreferences:
    host: HostId
    profile_name: str | None
    profile: ProfileConfig | None
    model_id: str | None
    provider_override: str | None
    instance_id: str | None
    plugins_enabled: tuple[str, ...]
    plugins_disabled: tuple[str, ...]
    provenance: dict[str, ProvenanceField]
    opt_in_sources_for_model: frozenset[SourceLayer]
    opt_in_sources_for_profile: frozenset[SourceLayer]
    opt_in_plugins: frozenset[str]
    explicit_cli_model: bool
    explicit_cli_profile: bool


type _Source = tuple[SourceLayer, str]
type _Preference = tuple[str | None, _Source, str]
type _ResourceSelection = ProjectConfig | ProjectHostSelection | CloneOverride | ProfileConfig


def _merge_resource_preferences(
    config: LoadedConfig,
    selections: tuple[tuple[_ResourceSelection | None, _Source, str], ...],
    *,
    validate_references: bool,
    implicit_profile: bool,
) -> dict[str, ProvenanceField]:
    preferences = {}
    for kind in ResourceKind:
        section = f"{kind}s"
        catalog = getattr(config, section)
        for item in catalog.values():
            if item.enabled_by_default and not (
                item.worktree_confined and config.project_config is None
            ):
                preferences[f"{kind}:{item.id}"] = item.field_provenance.get(
                    "enabled_by_default",
                    ProvenanceField(
                        True,
                        item.source_layer,
                        "enabled_by_default",
                        f"{section}.{item.id}.path"
                        if item.source_layer is SourceLayer.PROJECT
                        else f"{section}.{item.id}.enabled_by_default",
                    ),
                )
        for selection, source, prefix in selections:
            if selection is None:
                continue
            enable = section if isinstance(selection, ProfileConfig) else f"{section}_enable"
            for key, enabled in ((enable, True), (f"{section}_disable", False)):
                for name in getattr(selection, key):
                    if validate_references:
                        _require_binding(name, catalog, kind)
                    scope = f"{kind}:{name}"
                    previous = preferences.get(scope)
                    if (
                        implicit_profile
                        and isinstance(selection, ProfileConfig)
                        and enabled
                        and previous is not None
                        and previous.value is True
                        and previous.source_layer
                        in {SourceLayer.PROJECT, SourceLayer.MACHINE_CLONE}
                    ):
                        continue
                    if name in catalog:
                        preferences[scope] = ProvenanceField(enabled, *source, prefix + key)
    return preferences


def _choose_preference(
    provenance: dict[str, ProvenanceField], field: str, preferences: list[_Preference]
) -> tuple[str | None, frozenset[SourceLayer]]:
    for value, source, source_field in reversed(preferences):
        if value is not None:
            provenance[field] = ProvenanceField(value, *source, source_field)
            return value, frozenset(layer for other, (layer, _), _ in preferences if other == value)
    provenance.pop(field, None)
    return None, frozenset()


def resolve_profile_selector(
    config: LoadedConfig | None, host: HostId, raw: str, *, allow_short: bool
) -> str:
    """Resolve a public short name or a profile bound to the selected host."""
    profiles = config.profiles if config is not None else {}
    candidate = f"{host}-{raw}"
    if allow_short and raw in {"clean", "daily"} and candidate in profiles:
        raw = candidate
    _require_binding(raw, profiles, "profile")
    if profiles[raw].host is not host:
        raise MissingBindingError("profile has no binding for the selected host")
    return raw


def select_host_profile(
    config: LoadedConfig | None,
    host: HostId | str | None,
    cli_profile: str | None,
    *,
    verified_clone_id: str | None = None,
    allow_short: bool = False,
    validate_binding: bool = True,
    provenance: dict[str, ProvenanceField] | None = None,
) -> tuple[HostId, ProfileConfig | None, frozenset[SourceLayer]]:
    """Select a host and profile without resolving native or resource bindings."""
    if provenance is None:
        provenance = {}
    choose = partial(_choose_preference, provenance)
    machine = config.machine_config if config is not None else None
    project = config.project_config if config is not None else None
    global_config = config.global_config if config is not None else None
    profiles = config.profiles if config is not None else {}
    clone = (
        machine.clone_overrides.get(verified_clone_id)
        if config is not None
        and not config.copy_detected
        and machine is not None
        and verified_clone_id is not None
        else None
    )
    global_source = (SourceLayer.GLOBAL, "global:defaults")
    machine_source = (SourceLayer.MACHINE, "host:defaults")
    project_source = (SourceLayer.PROJECT, "project:sheba.toml")
    clone_source = (SourceLayer.MACHINE_CLONE, "clone_override")
    cli_source = (SourceLayer.CLI, "cli")
    clone_prefix = f"clone_overrides.{verified_clone_id}."
    defaults = [
        (layer, source)
        for layer, source in ((global_config, global_source), (machine, machine_source))
        if layer is not None
    ]
    cli_host = _enum(host, HostId, "CLI host") if host is not None else None
    cli_profile = _text(cli_profile, "CLI profile") if cli_profile is not None else None
    host_name, _ = choose(
        "host",
        [
            *((layer.default_host, source, "defaults.host") for layer, source in defaults),
            (project.default_host if project is not None else None, project_source, "default_host"),
            (cli_host, cli_source, "--host"),
        ],
    )
    selected_host = HostId(host_name) if host_name is not None else HostId.PI
    scoped = project.hosts.get(selected_host) if project is not None else None

    def choose_profile(
        selection: ProjectHostSelection | None,
    ) -> tuple[str | None, frozenset[SourceLayer]]:
        if selection is not None and selection.profile is not None:
            project_option = (selection.profile, project_source, f"hosts.{selected_host}.profile")
        else:
            project_option = (
                project.default_profile if project is not None else None,
                project_source,
                "default_profile",
            )
        name, sources = choose(
            "profile",
            [
                *(
                    (
                        layer.default_profiles.get(selected_host),
                        source,
                        f"defaults.profiles.{selected_host}",
                    )
                    for layer, source in defaults
                ),
                project_option,
                (
                    clone.profile if clone is not None else None,
                    clone_source,
                    clone_prefix + "profile",
                ),
                (cli_profile, cli_source, "--profile"),
            ],
        )
        return name, sources

    name, sources = choose_profile(scoped)
    field = provenance.get("profile")
    host_bound_default = (
        field is not None
        and field.source_field is not None
        and (
            field.source_field.startswith("defaults.profiles.")
            or (field.source_field.startswith("hosts.") and field.source_field.endswith(".profile"))
        )
    )
    if cli_host is None and not host_bound_default:
        exact = (
            profiles.get(name) if not (allow_short and cli_profile in {"clean", "daily"}) else None
        )
        if exact is not None and exact.host is not selected_host:
            selected_host = exact.host
            scoped = project.hosts.get(selected_host) if project is not None else None
            name, sources = choose_profile(scoped)
    if cli_profile is not None:
        if validate_binding:
            name = resolve_profile_selector(
                config, selected_host, cli_profile, allow_short=allow_short
            )
        if name != cli_profile:
            provenance["profile"] = replace(provenance["profile"], value=name)
    elif validate_binding:
        _require_binding(name, profiles, "profile")
    profile = profiles.get(name)
    if validate_binding and profile is not None and profile.host is not selected_host:
        raise MissingBindingError("profile has no binding for the selected host")
    return selected_host, profile, sources


def merge_preferences(
    config: LoadedConfig | None,
    host: HostId | str | None = None,
    *,
    cli_profile: str | None = None,
    cli_model: str | None = None,
    cli_provider: str | None = None,
    cli_instance_id: str | None = None,
    verified_clone_id: str | None = None,
    validate_references: bool = True,
    allow_short_profile: bool = False,
) -> MergedPreferences:
    """Resolve desired settings and their sources before Phase 2 authorization."""
    provenance: dict[str, ProvenanceField] = {}
    choose = partial(_choose_preference, provenance)
    machine = config.machine_config if config is not None else None
    project = config.project_config if config is not None else None
    global_config = config.global_config if config is not None else None
    clone = (
        machine.clone_overrides.get(verified_clone_id)
        if config is not None
        and not config.copy_detected
        and machine is not None
        and verified_clone_id is not None
        else None
    )
    global_source = (SourceLayer.GLOBAL, "global:defaults")
    machine_source = (SourceLayer.MACHINE, "host:defaults")
    project_source = (SourceLayer.PROJECT, "project:sheba.toml")
    clone_source = (SourceLayer.MACHINE_CLONE, "clone_override")
    cli_source = (SourceLayer.CLI, "cli")
    clone_prefix = f"clone_overrides.{verified_clone_id}."
    defaults = [
        (layer, source)
        for layer, source in ((global_config, global_source), (machine, machine_source))
        if layer is not None
    ]
    cli_model = _text(cli_model, "CLI model") if cli_model is not None else None
    cli_provider = _text(cli_provider, "CLI provider") if cli_provider is not None else None
    if cli_instance_id is not None:
        cli_instance_id = _identifier(cli_instance_id, "CLI instance")
    selected_host, profile, profile_sources = select_host_profile(
        config,
        host,
        cli_profile,
        verified_clone_id=verified_clone_id,
        allow_short=allow_short_profile,
        provenance=provenance,
    )
    scoped = project.hosts.get(selected_host) if project is not None else None
    profile_name = profile.name if profile is not None else None
    implicit_profile = profile is not None and provenance["profile"].source_layer in {
        SourceLayer.GLOBAL,
        SourceLayer.MACHINE,
    }
    # A trusted default selects a profile without supplying project opt-in.
    profile_source = (
        profile.source_layer if implicit_profile else SourceLayer.PROFILE,
        f"profile:{profile_name}",
    )
    profile_prefix = f"profiles.{profile_name}."
    host_prefix = f"hosts.{selected_host}."
    if profile is not None and host is None and not implicit_profile:
        provenance["host"] = ProvenanceField(
            selected_host, *profile_source, profile_prefix + "host"
        )

    if scoped is not None and scoped.default_model is not None:
        project_model = (scoped.default_model, project_source, host_prefix + "default_model")
    else:
        project_model = (
            project.default_model if project is not None else None,
            project_source,
            "default_model",
        )
    model_options: list[_Preference] = [
        (
            profile.default_model if profile is not None else None,
            profile_source,
            profile_prefix + "default_model",
        ),
        (cli_model, cli_source, "--model"),
    ]
    instance_options: list[_Preference] = [
        (
            profile.instance_id if profile is not None else None,
            profile_source,
            profile_prefix + "instance_id",
        ),
        (cli_instance_id, cli_source, "--instance"),
    ]
    if profile is not None and profile.arg_precedence is ArgPrecedence.PROFILE_WINS:
        model_options.reverse()
        instance_options.reverse()
    model_id, model_sources = choose(
        "model",
        [
            *((layer.default_model, source, "defaults.model") for layer, source in defaults),
            project_model,
            (
                clone.default_model if clone is not None else None,
                clone_source,
                clone_prefix + "default_model",
            ),
            *model_options,
        ],
    )
    if cli_instance_id is not None:
        _require_binding(
            (selected_host, cli_instance_id),
            config.instances if config is not None else {},
            "instance",
        )
    instance_id, _ = choose("instance", instance_options)

    effective_cli_provider = cli_provider
    if (
        effective_cli_provider is not None
        and profile is not None
        and profile.arg_precedence is ArgPrecedence.PROFILE_WINS
        and profile.default_model is not None
    ):
        effective_cli_provider = None

    if config is not None:
        if validate_references:
            _require_binding(model_id, config.models, "model")
            _require_binding(effective_cli_provider, config.providers, "provider")
        if instance_id is not None:
            _require_binding((selected_host, instance_id), config.instances, "instance")
        if model_id is not None and model_id in config.models:
            model_source = provenance["model"]
            provenance["provider"] = replace(model_source, value=config.models[model_id].provider)
    if effective_cli_provider is not None:
        provenance["provider"] = ProvenanceField(effective_cli_provider, *cli_source, "--provider")

    # Phase 2 authorizes catalog defaults. These preferences reflect explicit selections.
    plugin_preferences: dict[str, ProvenanceField] = {}
    opt_in_plugins: set[str] = set()
    if config is not None:
        for selection, source, prefix, target_host in (
            (scoped, project_source, host_prefix, selected_host),
            (clone, clone_source, clone_prefix, None),
            (profile, profile_source, profile_prefix, selected_host),
        ):
            if selection is not None:
                for plugin_ids, enabled in (
                    (selection.plugins_enable, True),
                    (selection.plugins_disable, False),
                ):
                    for plugin_id in plugin_ids:
                        if validate_references:
                            plugin = _require_plugin_binding(plugin_id, config.plugins, target_host)
                        else:
                            plugin = config.plugins.get(plugin_id)
                            if plugin is None or (
                                target_host is not None and plugin.host is not target_host
                            ):
                                continue
                        if plugin.host is selected_host:
                            field = "plugins_enable" if enabled else "plugins_disable"
                            if not enabled:
                                opt_in_plugins.discard(plugin_id)
                            elif selection is not profile or not implicit_profile:
                                opt_in_plugins.add(plugin_id)
                            elif plugin_id in opt_in_plugins:
                                continue
                            plugin_preferences[plugin_id] = ProvenanceField(
                                enabled, *source, prefix + field
                            )
        provenance.update(
            _merge_resource_preferences(
                config,
                (
                    (project, project_source, ""),
                    (scoped, project_source, host_prefix),
                    (clone, clone_source, clone_prefix),
                    (profile, profile_source, profile_prefix),
                ),
                validate_references=validate_references,
                implicit_profile=implicit_profile,
            )
        )
    provenance.update(
        {f"plugin:{name}": preference for name, preference in plugin_preferences.items()}
    )
    enabled = tuple(
        name for name, preference in plugin_preferences.items() if preference.value is True
    )
    return MergedPreferences(
        host=selected_host,
        profile_name=profile_name,
        profile=profile,
        model_id=model_id,
        provider_override=effective_cli_provider,
        instance_id=instance_id,
        plugins_enabled=enabled,
        plugins_disabled=tuple(
            name for name, preference in plugin_preferences.items() if preference.value is False
        ),
        provenance=provenance,
        opt_in_sources_for_model=model_sources,
        opt_in_sources_for_profile=profile_sources,
        opt_in_plugins=frozenset(opt_in_plugins),
        explicit_cli_model=cli_model is not None,
        explicit_cli_profile=cli_profile is not None,
    )


def preset_instance(
    config: LoadedConfig | None, host: HostId, selector: str | None
) -> HostInstance:
    """Bind only an explicit instance or an unambiguous instance from the trusted catalogs."""
    choices = (
        []
        if config is None
        else [
            item
            for (kind, name), item in config.instances.items()
            if kind == host and (selector is None or selector == name)
        ]
    )
    if len(choices) != 1:
        raise MissingBindingError(
            "select a configured instance with --instance", code="preset_instance_required"
        )
    return choices[0]


def validate_setup_layers(
    global_raw: bytes | None, machine_raw: bytes | None, global_path: Path, machine_path: Path
) -> LoadedConfig | None:
    """Validate proposed trusted layers against their eventual asset roots."""
    from sheba.tomledit import decode_host_toml_bytes

    global_data = (
        _parse_toml(decode_host_toml_bytes(global_raw), SourceLayer.GLOBAL)
        if global_raw is not None
        else None
    )
    machine_data = (
        _parse_toml(decode_host_toml_bytes(machine_raw), SourceLayer.MACHINE)
        if machine_raw is not None
        else None
    )
    global_config = (
        _parse_global(global_data, asset_root=str(global_path.parent), validate_references=False)
        if global_data is not None
        else None
    )
    machine = (
        _parse_machine(machine_data, validate_references=False)
        if machine_data is not None
        else None
    )
    if machine is not None and _RESOURCE_TABLES & machine_data.keys():
        machine = _machine_resources(machine, machine_data, machine_path, global_config)
    return _assemble_loaded_config(
        global_config=global_config,
        machine=machine,
        project=None,
        global_data=global_data,
        machine_data=machine_data,
        global_path=global_path,
        machine_path=machine_path,
        project_path=None,
        validate_references=True,
    )
