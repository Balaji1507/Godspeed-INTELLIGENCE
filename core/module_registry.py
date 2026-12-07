"""Registry of passive OSINT modules."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any


class ModuleRegistry:
    """Store named module instances."""

    def __init__(self) -> None:
        self._modules: dict[str, Any] = {}

    def register(self, name: str, module: Any) -> None:
        self._modules[name] = module

    def get(self, name: str) -> Any:
        if name not in self._modules:
            raise KeyError(f"Unknown module: {name}")
        return self._modules[name]

    def names(self) -> list[str]:
        return sorted(self._modules)

    def select(self, names: Iterable[str] | None = None) -> list[Any]:
        selected = self.names() if names is None else list(dict.fromkeys(names))
        return [self.get(name) for name in selected]
