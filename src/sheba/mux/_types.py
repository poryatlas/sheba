"""Mux vocabulary shared by adapters and the isolated execution helper."""

from enum import StrEnum

REX_TIMEOUT_RANGE = range(1, 301)


class MuxBackendId(StrEnum):
    REX = "rex"
    TMUX = "tmux"
    ZELLIJ = "zellij"


class MuxSelectionSource(StrEnum):
    CLI = "cli"
    MACHINE_CONFIG = "machine_config"
    ACTIVE_CONTEXT = "active_context"
    DEFAULT = "default"
