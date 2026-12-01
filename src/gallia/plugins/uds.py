# SPDX-FileCopyrightText: AISEC Pentesting Team
#
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

__lazy_modules__ = {
    "gallia",
    "gallia.commands.primitive.uds",
    "gallia.commands.script",
    "gallia.services.uds",
    "gallia.transports",
}

import sys
from collections.abc import Mapping
from typing import TYPE_CHECKING

from gallia import commands
from gallia.plugins.plugin import Command, CommandTree, Plugin

if TYPE_CHECKING or sys.version_info >= (3, 15):
    from gallia.commands.primitive.uds import dddi
    from gallia.commands.script import rerun
    from gallia.services.uds import ECU
    from gallia.transports import BaseTransport
else:
    from gallia._lazy import lazy_module

    dddi = lazy_module("gallia.commands.primitive.uds.dddi")
    rerun = lazy_module("gallia.commands.script.rerun")


class UDSPlugin(Plugin):
    @classmethod
    def name(cls) -> str:
        return "Gallia UDS"

    @classmethod
    def description(cls) -> str:
        return "Default Gallia plugin for Unified Diagnostic Services (UDS) functionality"

    @classmethod
    def transports(cls) -> list[type[BaseTransport]]:
        from gallia.transports import registry

        return registry

    @classmethod
    def ecus(cls) -> list[type[ECU]]:
        from gallia.services.uds import ECU

        return [ECU]

    @classmethod
    def commands(cls) -> Mapping[str, CommandTree | Command]:
        tree = {
            "discover": CommandTree(
                description="discover scanners for hosts and endpoints",
                subtree={
                    "doip": lambda: commands.DoIPDiscoverer,
                    "hsfz": lambda: commands.HSFZDiscoverer,
                },
            ),
            "primitive": CommandTree(
                description="protocol specific primitives",
                subtree={
                    "uds": CommandTree(
                        description="Universal Diagnostic Services",
                        subtree={
                            "rdbi": lambda: commands.ReadByIdentifierPrimitive,
                            "dddi": CommandTree(
                                description="DynamicallyDefineDataIdentifiers",
                                subtree={
                                    "identifier": lambda: dddi.DefineByIdentifierDDDIPrimitive,
                                    "memory": lambda: dddi.DefineByMemoryAddressDDDIPrimitive,
                                    "clear": lambda: (
                                        dddi.ClearDynamicallyDefinedDataIdentifierDDDIPrimitive
                                    ),
                                },
                            ),
                            "dtc": CommandTree(
                                description="DiagnosticTroubleCodes",
                                subtree={
                                    "clear": lambda: commands.ClearDTCPrimitive,
                                    "control": lambda: commands.ControlDTCPrimitive,
                                    "read": lambda: commands.ReadDTCPrimitive,
                                },
                            ),
                            "ecu-reset": lambda: commands.ECUResetPrimitive,
                            "vin": lambda: commands.VINPrimitive,
                            "iocbi": lambda: commands.IOCBIPrimitive,
                            "ping": lambda: commands.PingPrimitive,
                            "rmba": lambda: commands.RMBAPrimitive,
                            "rtcl": lambda: commands.RTCLPrimitive,
                            "pdu": lambda: commands.SendPDUPrimitive,
                            "wmba": lambda: commands.WMBAPrimitive,
                            "wdbi": lambda: commands.WriteByIdentifierPrimitive,
                        },
                    ),
                    "generic": CommandTree(
                        description="generic networks primitives",
                        subtree={"pdu": lambda: commands.GenericPDUPrimitive},
                    ),
                },
            ),
            "scan": CommandTree(
                description="scanners for network protocol parameters",
                subtree={
                    "uds": CommandTree(
                        description="Universal Diagnostic Services",
                        subtree={
                            "memory": lambda: commands.MemoryFunctionsScanner,
                            "reset": lambda: commands.ResetScanner,
                            "dump-seeds": lambda: commands.SASeedsDumper,
                            "identifiers": lambda: commands.ScanIdentifiers,
                            "sessions": lambda: commands.SessionsScanner,
                            "services": lambda: commands.ServicesScanner,
                        },
                    )
                },
            ),
            "script": CommandTree(
                description="miscellaneous helper scripts",
                subtree={"rerun": lambda: rerun.Rerunner},
            ),
        }

        if sys.platform.startswith("linux"):
            tree["discover"].subtree.update(
                {
                    "isotp": lambda: commands.IsotpDiscoverer,
                }
            )

            tree.update(
                {
                    "fuzz": CommandTree(
                        description="fuzzing tools",
                        subtree={
                            "uds": CommandTree(
                                description="Universal Diagnostic Services",
                                subtree={"pdu": lambda: commands.PDUFuzzer},
                            )
                        },
                    ),
                }
            )

            tree["script"].subtree.update(
                {
                    "vecu": CommandTree(
                        description="spawn a virtual UDS ECU",
                        subtree={
                            "db": lambda: commands.DbVirtualECU,
                            "rng": lambda: commands.RngVirtualECU,
                        },
                    ),
                }
            )

        if sys.platform == "win32":
            tree["script"].subtree.update(
                {
                    "fr-dump": lambda: commands.FRDump,
                    "fr-dump-config": lambda: commands.FRConfigDump,
                }
            )

        return tree
