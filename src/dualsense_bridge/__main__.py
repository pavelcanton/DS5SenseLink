"""Module entrypoint for `py -m dualsense_bridge`."""

from __future__ import annotations

from dualsense_bridge.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
