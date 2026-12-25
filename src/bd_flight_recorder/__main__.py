"""Module entry point for ``python -m bd_flight_recorder``."""

from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
