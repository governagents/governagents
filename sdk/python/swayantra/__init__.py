"""The earlier name of the `governagents` package. `import swayantra` and its submodules keep working.

Each submodule is the same module object under both names, so a class or an exception is the same one whichever
name it was imported by.
"""
import importlib
import sys

import governagents
from governagents import *  # noqa: F401,F403

for _name in ("_ed25519", "cli", "client", "langchain", "openai_guardrail", "signing"):
    _module = importlib.import_module(f"governagents.{_name}")
    sys.modules[f"{__name__}.{_name}"] = _module
    globals()[_name] = _module

__all__ = governagents.__all__
__version__ = governagents.__version__
