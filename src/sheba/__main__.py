"""Module entrypoint for `python -m sheba`."""

from __future__ import annotations

import sys

if __name__ == "__main__":
    if sys.argv[1:2] == ["_exec"]:
        from sheba.mux.exec_helper import exec_entrypoint

        raise SystemExit(exec_entrypoint(sys.argv[2:]))

    from sheba.cli import main

    raise SystemExit(main(sys.argv[1:]))
