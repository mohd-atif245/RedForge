"""
Plugin Manager
Dynamically discovers and runs plugins from the /plugins directory.

Plugin contract:
Each plugin is a .py file in plugins/ exposing a function:
    def run(target: str, findings: dict) -> dict:
        ...
        return {"summary": "...", "data": {...}}

This is intentionally generic so plugins can be recon helpers,
OSINT lookups, custom checks, etc. It is NOT an exploit execution
engine - see plugins/README.md for what belongs here.
"""

import importlib.util
import sys
from pathlib import Path
from typing import List, Dict, Optional

from core.logger import get_logger

log = get_logger("plugin_manager")


class PluginManager:
    def __init__(self, plugins_dir: str = "plugins"):
        self.plugins_dir = Path(plugins_dir)

    def discover(self) -> List[Path]:
        if not self.plugins_dir.exists():
            return []
        return sorted(p for p in self.plugins_dir.glob("*.py") if not p.name.startswith("_"))

    def _load_module(self, path: Path):
        spec = importlib.util.spec_from_file_location(path.stem, path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[path.stem] = module
        spec.loader.exec_module(module)
        return module

    def run_all(self, target: str, findings: Dict, only: Optional[List[str]] = None) -> Dict:
        results = {}
        for path in self.discover():
            name = path.stem
            if only and name not in only:
                continue
            try:
                module = self._load_module(path)
                if not hasattr(module, "run"):
                    log.warning(f"Plugin {name} has no run() function, skipping")
                    continue
                log.info(f"Running plugin: {name}")
                results[name] = module.run(target=target, findings=findings)
            except Exception as e:
                log.error(f"Plugin {name} failed: {e}")
                results[name] = {"error": str(e)}
        return results
