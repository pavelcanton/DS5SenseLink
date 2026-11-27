"""Zero-install launcher for DualSense Bridge (`py run.py doctor` / `py run.py serve --mock`)."""

from __future__ import annotations

import pathlib
import sys

_SRC = pathlib.Path(__file__).resolve().parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from dualsense_bridge.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
