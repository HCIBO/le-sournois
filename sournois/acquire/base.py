from __future__ import annotations

from abc import ABC, abstractmethod

from ..context import TrustedContext


def friendly_error(e: BaseException) -> str:
    import sys
    from pathlib import Path
    text = str(e)
    if "Executable doesn't exist" in text or "playwright install" in text:
        pw = Path(sys.executable).parent / "playwright"
        return f"Chromium for the browser transport is not installed. Run once:  {pw} install chromium"
    return text


class AcquireError(Exception):
    pass


class Acquirer(ABC):
    @abstractmethod
    def acquire(self, domain: str, url: str | None = None) -> TrustedContext:
        ...
