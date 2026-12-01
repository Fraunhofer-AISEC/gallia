# SPDX-FileCopyrightText: AISEC Pentesting Team
#
# SPDX-License-Identifier: Apache-2.0

"""Deferred imports for Python < 3.15, which lacks native lazy imports (PEP 810).

Remove this module and the ``sys.version_info`` branches using it, once
Python 3.14 is no longer supported.
"""

import sys
from collections.abc import Callable, Mapping
from importlib import import_module
from importlib.util import LazyLoader, find_spec, module_from_spec
from types import ModuleType
from typing import Any


def lazy_module(name: str) -> ModuleType:
    """Return a module whose code runs on the first attribute access."""
    if (module := sys.modules.get(name)) is not None:
        return module

    spec = find_spec(name)
    if spec is None or spec.loader is None:
        raise ModuleNotFoundError(f"No module named {name!r}", name=name)

    loader = LazyLoader(spec.loader)
    spec.loader = loader
    module = module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)

    # Statements like "from parent import child" expect the attribute.
    parent, _, child = name.rpartition(".")
    if parent:
        setattr(sys.modules[parent], child, module)

    return module


def lazy_exports(package: str, exports: Mapping[str, str]) -> Callable[[str], Any]:
    """Create a module level ``__getattr__`` (PEP 562) which imports ``exports`` on demand.

    ``exports`` maps the exported names to the modules defining them.
    """

    def __getattr__(name: str) -> Any:
        if (module := exports.get(name)) is None:
            raise AttributeError(f"module {package!r} has no attribute {name!r}")

        value = getattr(import_module(module), name)
        setattr(sys.modules[package], name, value)
        return value

    return __getattr__
