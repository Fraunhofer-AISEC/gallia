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
    from gallia.commands.discover.find_xcp import CanFindXCP, CanFindXCPConfig
    from gallia.commands.discover.isotp import IsotpDiscoverer, IsotpDiscovererConfig
    from gallia.commands.fuzz.uds.pdu import PDUFuzzer, PDUFuzzerConfig
    from gallia.commands.script.vecu import (
        DbVirtualECU,
        DbVirtualECUConfig,
        RngVirtualECU,
        RngVirtualECUConfig,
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
    from gallia.commands.script.flexray import (
        FRConfigDump,
        FRConfigDumpConfig,
        FRDump,
        FRDumpConfig,
    )

    __all__ += ["FRConfigDump", "FRConfigDumpConfig", "FRDump", "FRDumpConfig"]


from gallia.commands._registry import registry as registry
