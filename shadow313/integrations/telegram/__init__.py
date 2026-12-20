"""Shadow313 NEXUS Telegram integration with lazy public exports."""

from __future__ import annotations

from typing import Any

__all__ = ["send_message", "send_alert", "main"]


def __getattr__(name: str) -> Any:
    if name in __all__:
        from . import bot

        return getattr(bot, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
