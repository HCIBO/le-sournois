from __future__ import annotations

from abc import ABC, abstractmethod

from ..context import TrustedContext


class AcquireError(Exception):
    pass


class Acquirer(ABC):
    @abstractmethod
    def acquire(self, domain: str, url: str | None = None) -> TrustedContext:
        ...
