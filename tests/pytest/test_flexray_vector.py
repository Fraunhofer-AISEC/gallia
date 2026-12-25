# SPDX-FileCopyrightText: AISEC Pentesting Team
#
# SPDX-License-Identifier: Apache-2.0

import json
import subprocess
import sys

import pytest

if sys.platform != "win32":
    pytest.skip("the Vector XL library is only available on windows", allow_module_level=True)


# The library is looked up when gallia is imported. The registrations are thus
# collected in a new interpreter with a patched lookup.
SCRIPT = """
import ctypes, ctypes.util, json, sys
from unittest.mock import MagicMock

dll_path = json.loads(sys.argv[1])
ctypes.util.find_library = lambda name: dll_path
ctypes.windll.LoadLibrary = MagicMock()

import gallia.commands, gallia.transports
from gallia.plugins.uds import UDSPlugin

for module in (gallia.commands, gallia.transports):
    for name in module.__all__:
        getattr(module, name)

try:
    import gallia.transports.flexray_vector
    error = None
except FileNotFoundError as e:
    error = str(e)

print(json.dumps({
    "transports": sorted(x.SCHEME for x in UDSPlugin.transports() if x.SCHEME.startswith("fr-")),
    "registry": sorted(x.__name__ for x in gallia.commands.registry if x.__name__.startswith("FR")),
    "commands": sorted(x for x in UDSPlugin.commands()["script"].subtree if x.startswith("fr-")),
    "error": error,
}))
"""


def flexray_registrations(dll_path: str | None) -> dict[str, object]:
    p = subprocess.run(
        [sys.executable, "-c", SCRIPT, json.dumps(dll_path)],
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    )
    result: dict[str, object] = json.loads(p.stdout)
    return result


def test_without_vector_library() -> None:
    result = flexray_registrations(None)

    assert "Vector XL library not found" in str(result.pop("error"))
    assert result == {"transports": [], "registry": [], "commands": []}


def test_with_vector_library() -> None:
    assert flexray_registrations("C:\\vxlapi64.dll") == {
        "transports": ["fr-raw", "fr-tp-legacy"],
        "registry": ["FRConfigDump", "FRDump"],
        "commands": ["fr-dump", "fr-dump-config"],
        "error": None,
    }
