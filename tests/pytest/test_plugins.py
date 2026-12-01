# SPDX-FileCopyrightText: AISEC Pentesting Team
#
# SPDX-License-Identifier: Apache-2.0

import subprocess
import sys
from importlib import import_module

import pytest

from gallia import commands
from gallia.plugins.plugin import load_plugins, validate_plugins


def test_validate_plugins() -> None:
    """All registered plugins must be free of broken entries.

    Command factories can use lazy imports. This test calls every factory
    to surface import errors that may only occur when a command is selected.
    """
    failures = validate_plugins()

    assert not failures, "\n".join(failures)


def test_builtin_plugins_registered() -> None:
    """The builtin plugins must be registered via entry_points.

    Without this check, the resolution test above would pass vacuously if
    the entry_points were broken, since no plugins would be loaded at all.
    """
    names = {plugin.name() for plugin in load_plugins()}

    assert "Gallia UDS" in names
    assert "Gallia XCP" in names


def test_builtin_commands_load_on_demand() -> None:
    subprocess.run(
        [
            sys.executable,
            "-c",
            """
import sys

from gallia.plugins.plugin import CommandTree, resolve_command
from gallia.plugins.uds import UDSPlugin

commands = UDSPlugin.commands()
assert 'gallia.commands.discover.doip' not in sys.modules
if sys.version_info >= (3, 15):
    assert 'gallia.commands' not in sys.modules

discover = commands['discover']
assert isinstance(discover, CommandTree)
command = resolve_command(discover.subtree['doip'])
assert command.__module__ == 'gallia.commands.discover.doip'
assert 'gallia.commands.discover.hsfz' not in sys.modules
assert 'gallia.commands._registry' not in sys.modules
""",
        ],
        check=True,
    )


@pytest.mark.skipif(sys.version_info >= (3, 15), reason="native lazy imports are used")
def test_lazy_exports_in_sync() -> None:
    exports: dict[str, str] = vars(commands)["_exports"]
    assert set(exports) == {*commands.__all__, "registry"}

    for name, module in exports.items():
        assert getattr(commands, name) is getattr(import_module(module), name)
