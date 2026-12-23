"""Top-level CLI dispatcher for `python3 -m defense_ops <subcommand>`."""

from __future__ import annotations

import importlib
import sys
from collections.abc import Sequence

from defense_ops.common import EXIT_ERROR, EXIT_OK

SUBCOMMANDS: tuple[str, ...] = (
    "alerts",
    "heartbeat",
    "coverage",
    "deception",
    "replay",
    "feedback",
    "inventory",
    "patching",
    "timeline",
)


def _usage() -> str:
    cmds = ", ".join(SUBCOMMANDS)
    return f"Usage: python3 -m defense_ops <subcommand> [args...]\nSubcommands: {cmds}\n"


def main(argv: Sequence[str] | None = None) -> int:
    """Dispatch CLI subcommand to its defense_ops module."""
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in {"-h", "--help"}:
        sys.stdout.write(_usage())
        return EXIT_OK
    subcommand, *rest = args
    if subcommand not in SUBCOMMANDS:
        sys.stderr.write(f"error: unknown subcommand {subcommand!r}\n{_usage()}")
        return EXIT_ERROR
    module = importlib.import_module(f"defense_ops.{subcommand}")
    return int(module.main(rest))


if __name__ == "__main__":
    raise SystemExit(main())
