"""Zero-install launcher for DualSense Bridge (`py run.py doctor` / `py run.py serve --mock`)."""

from __future__ import annotations

import os
import pathlib
import sys

_SRC = pathlib.Path(__file__).resolve().parent / "src"

if getattr(sys, "frozen", False):
    import multiprocessing

    multiprocessing.freeze_support()
elif _SRC.is_dir():
    _src_str = str(_SRC)
    _src_norm = os.path.normcase(_src_str)
    if all(os.path.normcase(entry) != _src_norm for entry in sys.path):
        sys.path.insert(0, _src_str)

from dualsense_bridge.cli import main  # noqa: E402


def _entry() -> int:
    try:
        return main()
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(_entry())
