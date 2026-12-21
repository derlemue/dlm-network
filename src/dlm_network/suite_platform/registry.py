"""Dynamisches Auto-Discovery-Register für alle `SuiteModule`-Plugins."""

from __future__ import annotations

import importlib
import inspect
import logging
import pkgutil
from typing import Any, Optional

from dlm_network.suite_platform.contracts import HardwareState, SuiteModule

logger = logging.getLogger(__name__)


class ModuleRegistry:
    """Verwaltet registrierte Suite-Module und liefert gefilterte Hardware-Matrizen."""

    def __init__(self) -> None:
        self._modules: dict[str, SuiteModule] = {}

    def register(self, module: SuiteModule) -> None:
        if not module.module_id:
            raise ValueError(f"Modul {module.__class__.__name__} hat keine module_id")
        self._modules[module.module_id] = module

    def get(self, module_id: str) -> Optional[SuiteModule]:
        return self._modules.get(module_id)

    def all_modules(self) -> list[SuiteModule]:
        order = {"core": 0, "recon": 1, "forensics": 2, "post-suite": 3, "hardware": 4, "custom": 5}
        return sorted(self._modules.values(), key=lambda m: (order.get(m.category, 9), m.module_id))

    def describe_all(self, hw: HardwareState) -> list[dict[str, Any]]:
        return [m.describe(hw) for m in self.all_modules()]

    def discover_package(self, package_name: str = "dlm_network.suite_platform.modules") -> int:
        """Lädt alle Drop-in-Module aus einem Paket und registriert `SuiteModule`-Unterklassen."""
        loaded = 0
        pkg = importlib.import_module(package_name)
        for info in sorted(pkgutil.iter_modules(pkg.__path__), key=lambda x: x.name):
            if info.name.startswith("_"):
                continue
            mod_name = f"{package_name}.{info.name}"
            try:
                mod = importlib.import_module(mod_name)
                for _, obj in inspect.getmembers(mod, inspect.isclass):
                    if obj is SuiteModule or not issubclass(obj, SuiteModule):
                        continue
                    if obj.__module__ != mod.__name__ or inspect.isabstract(obj):
                        continue
                    self.register(obj())
                    loaded += 1
            except Exception as exc:  # noqa: BLE001
                logger.warning("Suite-Modul %s konnte nicht geladen werden: %s", mod_name, exc)
        return loaded


def build_default_registry() -> ModuleRegistry:
    reg = ModuleRegistry()
    reg.discover_package()
    return reg
