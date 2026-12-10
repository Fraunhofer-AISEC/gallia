# SPDX-FileCopyrightText: AISEC Pentesting Team
#
# SPDX-License-Identifier: Apache-2.0

__lazy_modules__ = {"gallia.command.uds"}

import sys
from typing import TYPE_CHECKING

from gallia.command.base import AsyncScript, AsyncScriptConfig

if TYPE_CHECKING or sys.version_info >= (3, 15):
    from gallia.command.uds import UDSScanner, UDSScannerConfig
else:
    from gallia._lazy import lazy_exports

    __getattr__ = lazy_exports(
        __name__, {"UDSScanner": "gallia.command.uds", "UDSScannerConfig": "gallia.command.uds"}
    )

__all__ = [
    "AsyncScript",
    "AsyncScriptConfig",
    "UDSScanner",
    "UDSScannerConfig",
]
