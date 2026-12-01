"""Sheba CLI core package."""

from __future__ import annotations

import sys

# Avoid polluting cold writable installations with submodule .pyc caches during read-only runs.
sys.dont_write_bytecode = True

__all__ = ["__version__"]

__version__ = "0.1.0"
