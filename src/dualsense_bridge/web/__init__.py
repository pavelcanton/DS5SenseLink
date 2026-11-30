"""Local Web UI Dashboard & REST/WebSocket API (Layer 4, lazy exports for fast CLI startup)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from dualsense_bridge.web.server import create_web_app


def __getattr__(name: str) -> Any:
    if name == "create_web_app":
        from dualsense_bridge.web.server import create_web_app as _impl

        globals()["create_web_app"] = _impl
        return _impl
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = ["create_web_app"]
