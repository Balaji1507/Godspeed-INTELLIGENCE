"""Execute passive OSINT modules with isolation and status reporting."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from dataclasses import dataclass
from typing import Any, Iterable


@dataclass(frozen=True)
class ModuleRun:
    name: str
    status: str
    raw: dict[str, Any]
    normalized: dict[str, Any]


class CollectionOrchestrator:
    """Run independent modules and preserve one failure per module."""

    def run(
        self,
        modules: Iterable[Any],
        target: str,
        timeout: float = 60,
    ) -> list[ModuleRun]:
        results: list[ModuleRun] = []
        module_list = list(modules)

        with ThreadPoolExecutor(max_workers=max(1, len(module_list))) as pool:
            futures = {
                pool.submit(module.collect, target): module
                for module in module_list
            }
            for future, module in futures.items():
                try:
                    raw = future.result(timeout=timeout)
                    if not isinstance(raw, dict):
                        raw = {"status": "failed", "raw": {}, "stderr": "invalid module output"}
                    normalized = module.normalize(raw)
                    status = str(raw.get("status", "unknown"))
                except FuturesTimeoutError:
                    raw = {"status": "timeout", "raw": {}, "stderr": "module timed out"}
                    normalized = module.normalize(raw)
                    status = "timeout"
                except Exception as exc:
                    raw = {"status": "failed", "raw": {}, "stderr": str(exc)}
                    normalized = module.normalize(raw)
                    status = "failed"

                results.append(
                    ModuleRun(
                        name=module.name,
                        status=status,
                        raw=raw,
                        normalized=normalized,
                    )
                )
        return results
