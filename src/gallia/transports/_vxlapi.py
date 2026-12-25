# SPDX-FileCopyrightText: AISEC Pentesting Team
#
# SPDX-License-Identifier: Apache-2.0

import ctypes.util
import os
import platform
import sys

assert sys.platform == "win32", "unsupported platform"


# Configures the behaviour of ctypes.util.find_library().
if "GALLIA_VXLAPI_PATH" in os.environ:
    gallia_setting = os.environ["GALLIA_VXLAPI_PATH"]
    os.environ["PATH"] = os.path.dirname(gallia_setting) + os.pathsep + os.environ["PATH"]  # noqa: PTH120


DLL_NAME = "vxlapi64" if platform.architecture()[0] == "64bit" else "vxlapi"

#: Path to the Vector XL library; None if it is not installed.
DLL_PATH = ctypes.util.find_library(DLL_NAME)
