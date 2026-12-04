"""Entrypoint for AetherDL desktop application."""

from __future__ import annotations

import sys

from .app_window import AetherApplication


def main(argv: list[str] | None = None) -> int:
    app = AetherApplication()
    return app.run(argv if argv is not None else sys.argv)


if __name__ == "__main__":
    raise SystemExit(main())
