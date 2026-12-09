"""Host adapter registry with lazy loading of built-in adapters."""

from __future__ import annotations

from importlib import import_module

from sheba.types import HostId, HostUnavailableError, InvalidInputError

TYPE_CHECKING = False
if TYPE_CHECKING:
    from sheba.hosts.base import HostAdapter

__all__ = [
    "clear_adapters",
    "ensure_builtin_adapters",
    "get_adapter",
    "get_probe_adapter",
    "list_adapters",
    "register_adapter",
]

_ADAPTERS: dict[HostId, HostAdapter] = {}


def register_adapter(adapter: HostAdapter) -> None:
    """Register an adapter or replace the adapter for its host."""
    if not isinstance(adapter.host_id, HostId):
        raise InvalidInputError("adapter host_id must be a HostId", code="invalid_host_adapter")
    _ADAPTERS[adapter.host_id] = adapter


def _ensure_builtin_adapter(host: HostId) -> None:
    if host in _ADAPTERS:
        return

    module_name = f"{__name__}.{host.value}"
    try:
        module = import_module(module_name)
    except ModuleNotFoundError as exc:
        if exc.name != module_name:
            raise
        return

    adapter: HostAdapter = module.ADAPTER
    if adapter.host_id is not host:
        raise InvalidInputError(
            "built-in adapter host_id does not match its module", code="invalid_host_adapter"
        )
    _ADAPTERS.setdefault(host, adapter)


def ensure_builtin_adapters() -> None:
    """Register the built-in Pi, Codex, dsh, and AGY adapters unless already registered."""
    for host in HostId:
        _ensure_builtin_adapter(host)


def _host_id(host: HostId | str) -> HostId:
    try:
        return HostId(host)
    except ValueError:
        raise InvalidInputError("unknown adapter host ID", code="invalid_host_id") from None


def get_probe_adapter(host: HostId | str) -> tuple[HostId, HostAdapter | None]:
    """Use registered adapters for probes and load dsh for its wrapper check."""
    host_id = _host_id(host)
    adapter = get_adapter(host_id) if host_id is HostId.DSH else _ADAPTERS.get(host_id)
    return host_id, adapter


def get_adapter(host: HostId | str) -> HostAdapter:
    """Look up an adapter by HostId or its string value."""
    host_id = _host_id(host)
    _ensure_builtin_adapter(host_id)
    try:
        return _ADAPTERS[host_id]
    except KeyError:
        raise HostUnavailableError(
            f"{host_id.value} host adapter is unavailable", code="missing_host_adapter"
        ) from None


def list_adapters() -> dict[HostId, HostAdapter]:
    """Return a snapshot of the available adapters."""
    ensure_builtin_adapters()
    return _ADAPTERS.copy()


def clear_adapters() -> None:
    """Reset registrations for tests. The next lookup can load built-ins again."""
    _ADAPTERS.clear()
