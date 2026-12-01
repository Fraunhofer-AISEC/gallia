# SPDX-FileCopyrightText: AISEC Pentesting Team
#
# SPDX-License-Identifier: Apache-2.0

# Importing a command submodule should leave the other commands unloaded.
__lazy_modules__ = {
    "gallia.commands._registry",
    "gallia.commands.discover.doip",
    "gallia.commands.discover.find_xcp",
    "gallia.commands.discover.hsfz",
    "gallia.commands.discover.isotp",
    "gallia.commands.fuzz.uds.pdu",
    "gallia.commands.primitive.generic.pdu",
    "gallia.commands.primitive.uds.dtc",
    "gallia.commands.primitive.uds.ecu_reset",
    "gallia.commands.primitive.uds.iocbi",
    "gallia.commands.primitive.uds.pdu",
    "gallia.commands.primitive.uds.ping",
    "gallia.commands.primitive.uds.rdbi",
    "gallia.commands.primitive.uds.rmba",
    "gallia.commands.primitive.uds.rtcl",
    "gallia.commands.primitive.uds.vin",
    "gallia.commands.primitive.uds.wdbi",
    "gallia.commands.primitive.uds.wmba",
    "gallia.commands.scan.uds.identifiers",
    "gallia.commands.scan.uds.memory",
    "gallia.commands.scan.uds.reset",
    "gallia.commands.scan.uds.sa_dump_seeds",
    "gallia.commands.scan.uds.services",
    "gallia.commands.scan.uds.sessions",
    "gallia.commands.script.flexray",
    "gallia.commands.script.vecu",
}

import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING or sys.version_info >= (3, 15):
    from gallia.commands.discover.doip import DoIPDiscoverer, DoIPDiscovererConfig
    from gallia.commands.discover.hsfz import HSFZDiscoverer, HSFZDiscovererConfig
    from gallia.commands.primitive.generic.pdu import GenericPDUPrimitive, GenericPDUPrimitiveConfig
    from gallia.commands.primitive.uds.dtc import (
        ClearDTCPrimitive,
        ClearDTCPrimitiveConfig,
        ControlDTCPrimitive,
        ControlDTCPrimitiveConfig,
        ReadDTCPrimitive,
        ReadDTCPrimitiveConfig,
    )
    from gallia.commands.primitive.uds.ecu_reset import ECUResetPrimitive, ECUResetPrimitiveConfig
    from gallia.commands.primitive.uds.iocbi import IOCBIPrimitive, IOCBIPrimitiveConfig
    from gallia.commands.primitive.uds.pdu import SendPDUPrimitive, SendPDUPrimitiveConfig
    from gallia.commands.primitive.uds.ping import PingPrimitive, PingPrimitiveConfig
    from gallia.commands.primitive.uds.rdbi import (
        ReadByIdentifierPrimitive,
        ReadByIdentifierPrimitiveConfig,
    )
    from gallia.commands.primitive.uds.rmba import RMBAPrimitive, RMBAPrimitiveConfig
    from gallia.commands.primitive.uds.rtcl import RTCLPrimitive, RTCLPrimitiveConfig
    from gallia.commands.primitive.uds.vin import VINPrimitive, VINPrimitiveConfig
    from gallia.commands.primitive.uds.wdbi import (
        WriteByIdentifierPrimitive,
        WriteByIdentifierPrimitiveConfig,
    )
    from gallia.commands.primitive.uds.wmba import WMBAPrimitive, WMBAPrimitiveConfig
    from gallia.commands.scan.uds.identifiers import ScanIdentifiers, ScanIdentifiersConfig
    from gallia.commands.scan.uds.memory import MemoryFunctionsScanner, MemoryFunctionsScannerConfig
    from gallia.commands.scan.uds.reset import ResetScanner, ResetScannerConfig
    from gallia.commands.scan.uds.sa_dump_seeds import SASeedsDumper, SASeedsDumperConfig
    from gallia.commands.scan.uds.services import ServicesScanner, ServicesScannerConfig
    from gallia.commands.scan.uds.sessions import SessionsScanner, SessionsScannerConfig
else:
    from gallia._lazy import lazy_exports

    # Keep in sync with the imports in this file; checked by the test suite.
    _exports = {
        "registry": "gallia.commands._registry",
        "DoIPDiscoverer": "gallia.commands.discover.doip",
        "DoIPDiscovererConfig": "gallia.commands.discover.doip",
        "HSFZDiscoverer": "gallia.commands.discover.hsfz",
        "HSFZDiscovererConfig": "gallia.commands.discover.hsfz",
        "GenericPDUPrimitive": "gallia.commands.primitive.generic.pdu",
        "GenericPDUPrimitiveConfig": "gallia.commands.primitive.generic.pdu",
        "ClearDTCPrimitive": "gallia.commands.primitive.uds.dtc",
        "ReadDTCPrimitiveConfig": "gallia.commands.primitive.uds.dtc",
        "ControlDTCPrimitiveConfig": "gallia.commands.primitive.uds.dtc",
        "ClearDTCPrimitiveConfig": "gallia.commands.primitive.uds.dtc",
        "ControlDTCPrimitive": "gallia.commands.primitive.uds.dtc",
        "ReadDTCPrimitive": "gallia.commands.primitive.uds.dtc",
        "ECUResetPrimitive": "gallia.commands.primitive.uds.ecu_reset",
        "ECUResetPrimitiveConfig": "gallia.commands.primitive.uds.ecu_reset",
        "IOCBIPrimitive": "gallia.commands.primitive.uds.iocbi",
        "IOCBIPrimitiveConfig": "gallia.commands.primitive.uds.iocbi",
        "SendPDUPrimitive": "gallia.commands.primitive.uds.pdu",
        "SendPDUPrimitiveConfig": "gallia.commands.primitive.uds.pdu",
        "PingPrimitive": "gallia.commands.primitive.uds.ping",
        "PingPrimitiveConfig": "gallia.commands.primitive.uds.ping",
        "ReadByIdentifierPrimitive": "gallia.commands.primitive.uds.rdbi",
        "ReadByIdentifierPrimitiveConfig": "gallia.commands.primitive.uds.rdbi",
        "RMBAPrimitive": "gallia.commands.primitive.uds.rmba",
        "RMBAPrimitiveConfig": "gallia.commands.primitive.uds.rmba",
        "RTCLPrimitive": "gallia.commands.primitive.uds.rtcl",
        "RTCLPrimitiveConfig": "gallia.commands.primitive.uds.rtcl",
        "VINPrimitive": "gallia.commands.primitive.uds.vin",
        "VINPrimitiveConfig": "gallia.commands.primitive.uds.vin",
        "WriteByIdentifierPrimitive": "gallia.commands.primitive.uds.wdbi",
        "WriteByIdentifierPrimitiveConfig": "gallia.commands.primitive.uds.wdbi",
        "WMBAPrimitive": "gallia.commands.primitive.uds.wmba",
        "WMBAPrimitiveConfig": "gallia.commands.primitive.uds.wmba",
        "ScanIdentifiers": "gallia.commands.scan.uds.identifiers",
        "ScanIdentifiersConfig": "gallia.commands.scan.uds.identifiers",
        "MemoryFunctionsScanner": "gallia.commands.scan.uds.memory",
        "MemoryFunctionsScannerConfig": "gallia.commands.scan.uds.memory",
        "ResetScanner": "gallia.commands.scan.uds.reset",
        "ResetScannerConfig": "gallia.commands.scan.uds.reset",
        "SASeedsDumper": "gallia.commands.scan.uds.sa_dump_seeds",
        "SASeedsDumperConfig": "gallia.commands.scan.uds.sa_dump_seeds",
        "ServicesScanner": "gallia.commands.scan.uds.services",
        "ServicesScannerConfig": "gallia.commands.scan.uds.services",
        "SessionsScanner": "gallia.commands.scan.uds.sessions",
        "SessionsScannerConfig": "gallia.commands.scan.uds.sessions",
    }
    __getattr__ = lazy_exports(__name__, _exports)

# TODO: Investigate why linters didn't catch faulty strings in here.
__all__ = [
    "ClearDTCPrimitive",
    "ClearDTCPrimitiveConfig",
    "ControlDTCPrimitive",
    "ControlDTCPrimitiveConfig",
    "DoIPDiscoverer",
    "DoIPDiscovererConfig",
    "ECUResetPrimitive",
    "ECUResetPrimitiveConfig",
    "GenericPDUPrimitive",
    "GenericPDUPrimitiveConfig",
    "HSFZDiscoverer",
    "HSFZDiscovererConfig",
    "IOCBIPrimitive",
    "IOCBIPrimitiveConfig",
    "MemoryFunctionsScanner",
    "MemoryFunctionsScannerConfig",
    "PingPrimitive",
    "PingPrimitiveConfig",
    "RMBAPrimitive",
    "RMBAPrimitiveConfig",
    "RTCLPrimitive",
    "RTCLPrimitiveConfig",
    "ReadByIdentifierPrimitive",
    "ReadByIdentifierPrimitiveConfig",
    "ReadDTCPrimitive",
    "ReadDTCPrimitiveConfig",
    "ResetScanner",
    "ResetScannerConfig",
    "SASeedsDumper",
    "SASeedsDumperConfig",
    "ScanIdentifiers",
    "ScanIdentifiersConfig",
    "SendPDUPrimitive",
    "SendPDUPrimitiveConfig",
    "ServicesScanner",
    "ServicesScannerConfig",
    "SessionsScanner",
    "SessionsScannerConfig",
    "VINPrimitive",
    "VINPrimitiveConfig",
    "WMBAPrimitive",
    "WMBAPrimitiveConfig",
    "WriteByIdentifierPrimitive",
    "WriteByIdentifierPrimitiveConfig",
]


if sys.platform.startswith("linux"):
    if TYPE_CHECKING or sys.version_info >= (3, 15):
        from gallia.commands.discover.find_xcp import CanFindXCP, CanFindXCPConfig
        from gallia.commands.discover.isotp import IsotpDiscoverer, IsotpDiscovererConfig
        from gallia.commands.fuzz.uds.pdu import PDUFuzzer, PDUFuzzerConfig
        from gallia.commands.script.vecu import (
            DbVirtualECU,
            DbVirtualECUConfig,
            RngVirtualECU,
            RngVirtualECUConfig,
        )
    else:
        _exports.update(
            {
                "CanFindXCP": "gallia.commands.discover.find_xcp",
                "CanFindXCPConfig": "gallia.commands.discover.find_xcp",
                "IsotpDiscoverer": "gallia.commands.discover.isotp",
                "IsotpDiscovererConfig": "gallia.commands.discover.isotp",
                "PDUFuzzer": "gallia.commands.fuzz.uds.pdu",
                "PDUFuzzerConfig": "gallia.commands.fuzz.uds.pdu",
                "DbVirtualECU": "gallia.commands.script.vecu",
                "RngVirtualECUConfig": "gallia.commands.script.vecu",
                "DbVirtualECUConfig": "gallia.commands.script.vecu",
                "RngVirtualECU": "gallia.commands.script.vecu",
            }
        )

    __all__ += [
        "CanFindXCP",
        "CanFindXCPConfig",
        "DbVirtualECU",
        "DbVirtualECUConfig",
        "IsotpDiscoverer",
        "IsotpDiscovererConfig",
        "PDUFuzzer",
        "PDUFuzzerConfig",
        "RngVirtualECU",
        "RngVirtualECUConfig",
    ]


if sys.platform == "win32":
    if TYPE_CHECKING or sys.version_info >= (3, 15):
        from gallia.commands.script.flexray import (
            FRConfigDump,
            FRConfigDumpConfig,
            FRDump,
            FRDumpConfig,
        )
    else:
        _exports.update(
            {
                "FRConfigDump": "gallia.commands.script.flexray",
                "FRDumpConfig": "gallia.commands.script.flexray",
                "FRConfigDumpConfig": "gallia.commands.script.flexray",
                "FRDump": "gallia.commands.script.flexray",
            }
        )

    __all__ += ["FRConfigDump", "FRConfigDumpConfig", "FRDump", "FRDumpConfig"]


if TYPE_CHECKING or sys.version_info >= (3, 15):
    from gallia.commands._registry import registry as registry
