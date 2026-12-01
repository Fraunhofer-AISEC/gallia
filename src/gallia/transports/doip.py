# SPDX-FileCopyrightText: AISEC Pentesting Team
#
# SPDX-License-Identifier: Apache-2.0

import asyncio
import socket
import struct
from dataclasses import dataclass
from enum import IntEnum, unique
from typing import Any, Self

from pydantic import BaseModel, field_validator

from gallia.dumpcap import dumpcap_argument_list_eth
from gallia.log import get_logger
from gallia.net import split_host_port
from gallia.transports.base import BaseTransport, TargetURI
from gallia.utils import (
    auto_int,
    handle_task_error,
    set_task_handler_ctx_variable,
)

logger = get_logger(__name__)


@unique
class ProtocolVersions(IntEnum):
    ISO_13400_2_2010 = 0x01
    ISO_13400_2_2012 = 0x02
    ISO_13400_2_2019 = 0x03


class _IntEnumWithMissing(IntEnum):
    @staticmethod
    def missing_name(value: int) -> str:
        return "RESERVED"

    @classmethod
    def _missing_(cls, value: Any) -> Self:
        if not isinstance(value, int):
            raise TypeError(f"{value!r} is not a valid {cls.__name__}")

        pseudo = int.__new__(cls, value)
        pseudo._name_ = cls.missing_name(value)
        pseudo._value_ = value

        cls._value2member_map_[value] = pseudo
        return pseudo


@unique
class RoutingActivationRequestTypes(_IntEnumWithMissing):
    Default = 0x00
    WWH_OBD = 0x01
    CentralSecurity = 0xE0

    @staticmethod
    def missing_name(value: int) -> str:
        if value in range(0xE1, 0x100):
            return "ManufacturerSpecific"
        else:
            return "RESERVED"


@unique
class RoutingActivationResponseCodes(_IntEnumWithMissing):
    UnknownSourceAddress = 0x00
    NoResources = 0x01
    InvalidConnectionEntry = 0x02
    AlreadyActive = 0x03
    AuthenticationMissing = 0x04
    ConfirmationRejected = 0x05
    UnsupportedActivationType = 0x06
    TLSRequired = 0x07
    Success = 0x10
    SuccessConfirmationRequired = 0x11

    @staticmethod
    def missing_name(value: int) -> str:
        if value in range(0xE0, 0xFF):  # 0xFF is indeed RESERVED!
            return "ManufacturerSpecific"
        else:
            return "RESERVED"


class RoutingActivationDeniedError(ConnectionAbortedError):
    rac_code: RoutingActivationResponseCodes

    def __init__(self, rac_code: int):
        self.rac_code = RoutingActivationResponseCodes(rac_code)
        super().__init__(f"DoIP RoutingActivation denied: {self.rac_code.name} ({rac_code})")


@unique
class PayloadTypes(_IntEnumWithMissing):
    GenericHeaderNegativeAcknowledgement = 0x0000
    VehicleIdentificationRequestMessage = 0x0001
    VehicleIdentificationRequestMessageWithEID = 0x0002
    VehicleIdentificationRequestMessageWithVIN = 0x0003
    VehicleAnnouncementMessage = 0x0004
    RoutingActivationRequest = 0x0005
    RoutingActivationResponse = 0x0006
    AliveCheckRequest = 0x0007
    AliveCheckResponse = 0x0008
    EntityStatusRequest = 0x4001
    EntityStatusResponse = 0x4002
    DiagnosticPowerModeInformationRequest = 0x4003
    DiagnosticPowerModeInformationResponse = 0x4004
    DiagnosticMessage = 0x8001
    DiagnosticMessagePositiveAcknowledgement = 0x8002
    DiagnosticMessageNegativeAcknowledgement = 0x8003

    @staticmethod
    def missing_name(value: int) -> str:
        if value in range(0xF000, 0x10000):
            return "ManufacturerSpecific"
        else:
            return "RESERVED"


@unique
class DiagnosticMessagePositiveAckCodes(_IntEnumWithMissing):
    Success = 0x00


@unique
class DiagnosticMessageNegativeAckCodes(_IntEnumWithMissing):
    InvalidSourceAddress = 0x02
    UnknownTargetAddress = 0x03
    DiagnosticMessageTooLarge = 0x04
    OutOfMemory = 0x05
    TargetUnreachable = 0x06
    UnknownNetwork = 0x07
    TransportProtocolError = 0x08


class DiagnosticMessageNegativeAckError(BrokenPipeError):
    nack_code: DiagnosticMessageNegativeAckCodes

    def __init__(self, nack_code: int):
        self.nack_code = DiagnosticMessageNegativeAckCodes(nack_code)
        super().__init__(
            f"DoIP DiagnosticMessage negative ACK: {self.nack_code.name} ({nack_code})"
        )


@unique
class GenericHeaderNegativeAckCodes(_IntEnumWithMissing):
    IncorrectPatternFormat = 0x00
    UnknownPayloadType = 0x01
    MessageTooLarge = 0x02
    OutOfMemory = 0x03
    InvalidPayloadLength = 0x04


class GenericHeaderNegativeAckError(ConnectionAbortedError):
    nack_code: GenericHeaderNegativeAckCodes

    def __init__(self, nack_code: int):
        self.nack_code = GenericHeaderNegativeAckCodes(nack_code)
        super().__init__(f"DoIP GenericHeader negative ACK: {self.nack_code.name} ({nack_code})")


class TimingAndCommunicationParameters(IntEnum):
    """Time values in `ms`"""

    CtrlTimeout = 2000
    AnnounceWait = 500
    AnnounceInterval = 500
    AnnounceNum = 3
    DiagnosticMessageMessageAckTimeout = 2000
    RoutingActivationResponseTimeout = 2000
    DiagnosticMessageMessageTimeout = 2000
    TCPGeneralInactivityTimeout = 60000 * 5  # 5 min
    TCPInitialInactivityTimeout = 2000
    TCPAliveCheckTimeout = 500
    ProcessingTimeout = 2000
    VehicleDiscoveryTimeout = 5000


@dataclass
class GenericHeader:
    ProtocolVersion: int
    PayloadType: int
    PayloadLength: int

    def pack(self) -> bytes:
        return struct.pack(
            "!BBHL",
            self.ProtocolVersion,
            self.ProtocolVersion ^ 0xFF,
            self.PayloadType,
            self.PayloadLength,
        )

    @classmethod
    def unpack(cls, data: bytes) -> Self:
        (
            protocol_version,
            inverse_protocol_version,
            payload_type,
            payload_length,
        ) = struct.unpack("!BBHL", data)
        if protocol_version != inverse_protocol_version ^ 0xFF:
            raise ValueError("inverse protocol_version is invalid")
        return cls(
            protocol_version,
            payload_type,
            payload_length,
        )


@dataclass
class GenericHeaderNegativeAck:
    nack_code: GenericHeaderNegativeAckCodes

    def pack(self) -> bytes:
        return struct.pack(
            "!B",
            self.nack_code,
        )

    @classmethod
    def unpack(cls, data: bytes) -> Self:
        (generic_header_NACK_code,) = struct.unpack("!B", data)
        return cls(
            GenericHeaderNegativeAckCodes(generic_header_NACK_code),
        )


@dataclass
class VehicleIdentificationRequestMessage:
    def pack(self) -> bytes:
        return b""


@unique
class FurtherActionCodes(_IntEnumWithMissing):
    NoFurtherActionRequired = 0x00
    RoutingActivationRequiredToInitiateCentralSecurity = 0x10

    @staticmethod
    def missing_name(value: int) -> str:
        if value in range(0x11, 0x100):
            return "ManufacturerSpecific"
        else:
            return "RESERVED"


@unique
class SynchronizationStatusCodes(_IntEnumWithMissing):
    VINGIDSynchronized = 0x00
    IncompleteVINGIDNotSynchronized = 0x10


@unique
class LogicalAddresses(_IntEnumWithMissing):
    WWH_OBD_functional_group = 0xE000

    @staticmethod
    def missing_name(value: int) -> str:
        if value in range(0x0001, 0x0E00):
            return "ManufacturerSpecific"
        elif value in range(0x0E00, 0x0E80):
            return "ExternalLegislated"
        elif value in range(0x0E80, 0x0F00):
            return "External"
        elif value in range(0x0F00, 0x0F80):
            return "InternalManufacturer"
        elif value in range(0x0F80, 0x1000):
            return "ExternalDataCollection"
        elif value in range(0x1000, 0x8000):
            return "ManufacturerSpecific"
        elif value in range(0xD000, 0xE000):
            return "TruckAndBusReserved"
        elif value in range(0xE400, 0xF000):
            return "ManufacturerSpecificFunctionalGroup"
        else:
            return "RESERVED"


@dataclass
class VehicleAnnouncementMessage:
    VIN: bytes
    LogicalAddress: LogicalAddresses
    EID: bytes
    GID: bytes
    FurtherActionRequired: FurtherActionCodes
    VINGIDSyncStatus: SynchronizationStatusCodes | None

    @classmethod
    def unpack(cls, data: bytes) -> Self:
        if len(data) == 32:
            # VINGIDSyncStatus is optional
            (vin, logical_address, eid, gid, further_action_required) = struct.unpack(
                "!17sH6s6sB", data
            )
            vin_gid_sync_status = None
        else:
            (
                vin,
                logical_address,
                eid,
                gid,
                further_action_required,
                vin_gid_sync_status,
            ) = struct.unpack("!17sH6s6sBB", data)

        return cls(
            vin,
            LogicalAddresses(logical_address),
            eid,
            gid,
            FurtherActionCodes(further_action_required),
            SynchronizationStatusCodes(vin_gid_sync_status)
            if vin_gid_sync_status is not None
            else None,
        )


@dataclass
class EntityStatusRequest:
    def pack(self) -> bytes:
        return b""


@unique
class NodeTypes(_IntEnumWithMissing):
    Gateway = 0x00
    Node = 0x01


@dataclass
class EntityStatusResponse:
    NodeType: NodeTypes
    MaximumConcurrentTCP_DATASockets: int
    CurrentlyOpenTCP_DATASockets: int
    MaximumDataSize: int | None

    @classmethod
    def unpack(cls, data: bytes) -> Self:
        if len(data) == 3:
            # MaximumDataSize is optional
            (nt, mcts, ncts) = struct.unpack("!BBB", data)
            mds = None
        else:
            (nt, mcts, ncts, mds) = struct.unpack("!BBBI", data)

        return cls(NodeTypes(nt), mcts, ncts, mds)


@dataclass
class RoutingActivationRequest:
    SourceAddress: int
    ActivationType: int
    Reserved: int = 0x00000000  # Not used, default value.
    # OEMReserved uint32

    def pack(self) -> bytes:
        return struct.pack("!HBI", self.SourceAddress, self.ActivationType, self.Reserved)


@dataclass
class RoutingActivationResponse:
    SourceAddress: int
    TargetAddress: int
    RoutingActivationResponseCode: int
    Reserved: int = 0x00000000  # Not used, default value.
    # OEMReserved uint32

    @classmethod
    def unpack(cls, data: bytes) -> Self:
        (
            source_address,
            target_address,
            routing_activation_response_code,
            reserved,
        ) = struct.unpack("!HHBI", data)
        if reserved != 0x00000000:
            raise ValueError("reserved field contains data")
        return cls(
            source_address,
            target_address,
            routing_activation_response_code,
            reserved,
        )


@dataclass
class DiagnosticMessage:
    SourceAddress: int
    TargetAddress: int
    UserData: bytes

    def pack(self) -> bytes:
        return (
            struct.pack(
                "!HH",
                self.SourceAddress,
                self.TargetAddress,
            )
            + self.UserData
        )

    @classmethod
    def unpack(cls, data: bytes) -> Self:
        source_address, target_address = struct.unpack("!HH", data[:4])
        data = data[4:]
        return cls(source_address, target_address, data)


@dataclass
class DiagnosticMessageAcknowledgement:
    SourceAddress: int
    TargetAddress: int
    ACKCode: int
    PreviousDiagnosticMessageData: bytes

    def pack(self) -> bytes:
        return (
            struct.pack(
                "!HHB",
                self.SourceAddress,
                self.TargetAddress,
                self.ACKCode,
            )
            + self.PreviousDiagnosticMessageData
        )


class DiagnosticMessagePositiveAcknowledgement(DiagnosticMessageAcknowledgement):
    @classmethod
    def unpack(cls, data: bytes) -> Self:
        source_address, target_address, ack_code = struct.unpack("!HHB", data[:5])
        prev_data = data[5:]

        return cls(
            source_address,
            target_address,
            DiagnosticMessagePositiveAckCodes(ack_code),
            prev_data,
        )


class DiagnosticMessageNegativeAcknowledgement(DiagnosticMessageAcknowledgement):
    @classmethod
    def unpack(cls, data: bytes) -> Self:
        source_address, target_address, ack_code = struct.unpack("!HHB", data[:5])
        prev_data = data[5:]

        return cls(
            source_address,
            target_address,
            DiagnosticMessageNegativeAckCodes(ack_code),
            prev_data,
        )


@dataclass
class AliveCheckRequest:
    pass


@dataclass
class AliveCheckResponse:
    SourceAddress: int

    def pack(self) -> bytes:
        return struct.pack("!H", self.SourceAddress)


# Messages expected to be sent by the DoIP gateway.
DoIPInData = (
    GenericHeaderNegativeAck
    | RoutingActivationResponse
    | DiagnosticMessage
    | DiagnosticMessagePositiveAcknowledgement
    | DiagnosticMessageNegativeAcknowledgement
    | AliveCheckRequest
)

# Messages expected to be sent by us.
DoIPOutData = RoutingActivationRequest | DiagnosticMessage | AliveCheckResponse

DoIPFrame = tuple[
    GenericHeader,
    DoIPInData | DoIPOutData,
]
DoIPDiagFrame = tuple[GenericHeader, DiagnosticMessage]


class DoIPConnection:
    """
    `DoIPConnection` opens a TCP connection to a given host and port and spawns
    a background task that reads all incoming data, parses it, and puts the
    DoIP-frames into a queue.
    Diagnostic messages are put into a queue separated from other DoIP messages,
    e.g. to speed up discovery processes, and it can also be chosen that
    multiple isolated queues are used, one per target address.

    An asyncio.Lock protects write calls that trigger an immediate reply from
    the foreign DoIP node.
    """

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        src_addr: int,
        protocol_version: int,
        isolated_target_queues: bool = False,
    ):
        self.reader = reader
        self.writer = writer
        self.src_addr = src_addr
        self.protocol_version = protocol_version
        self.isolated_target_queues = isolated_target_queues
        self._diagnostic_message_queues: dict[int, asyncio.Queue[DoIPDiagFrame | None]] = {
            0: asyncio.Queue()
        }
        self._read_queue: asyncio.Queue[DoIPFrame | None] = asyncio.Queue()
        self._read_task = asyncio.create_task(self._read_worker())
        self._read_task.add_done_callback(
            handle_task_error,
            context=set_task_handler_ctx_variable(__name__, "DoipReader"),
        )
        self._is_closed = False
        self._write_mutex = asyncio.Lock()

    @classmethod
    async def connect(
        cls,
        host: str,
        port: int,
        src_addr: int,
        so_linger: bool = False,
        protocol_version: int = ProtocolVersions.ISO_13400_2_2019,
        isolated_target_queues: bool = False,
    ) -> Self:
        reader, writer = await asyncio.open_connection(host, port)

        if so_linger is True:
            # Depending on who will close the connection in the end, one party's socket
            # will remain in a TIME_WAIT state, which occupies resources until enough
            # time has passed. Setting the LINGER socket option tells our kernel to
            # close the connection with a RST, which brings the TCP connection to an
            # error state and thus avoids TIME_WAIT and instantly forces LISTEN or CLOSED
            # For more info, see e.g. Note 3 of :
            # https://www.ietf.org/rfc/rfc9293.html#name-state-machine-overview
            sock = writer.get_extra_info("socket")
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))

        return cls(
            reader=reader,
            writer=writer,
            src_addr=src_addr,
            protocol_version=protocol_version,
            isolated_target_queues=isolated_target_queues,
        )

    async def _read_frame(self) -> DoIPFrame | tuple[None, None]:
        # Header is fixed size 8 byte.
        hdr_buf = await self.reader.readexactly(8)
        hdr = GenericHeader.unpack(hdr_buf)

        payload_buf = await self.reader.readexactly(hdr.PayloadLength)
        payload: DoIPInData
        match hdr.PayloadType:
            case PayloadTypes.GenericHeaderNegativeAcknowledgement:
                payload = GenericHeaderNegativeAck.unpack(payload_buf)
            case PayloadTypes.RoutingActivationResponse:
                payload = RoutingActivationResponse.unpack(payload_buf)
            case PayloadTypes.DiagnosticMessagePositiveAcknowledgement:
                payload = DiagnosticMessagePositiveAcknowledgement.unpack(payload_buf)
            case PayloadTypes.DiagnosticMessageNegativeAcknowledgement:
                payload = DiagnosticMessageNegativeAcknowledgement.unpack(payload_buf)
            case PayloadTypes.DiagnosticMessage:
                payload = DiagnosticMessage.unpack(payload_buf)
            case PayloadTypes.AliveCheckRequest:
                payload = AliveCheckRequest()
            case _:
                logger.warning(
                    f"DoIP message with unhandled PayloadType: {hdr} {payload_buf.hex()}"
                )
                return None, None
        logger.trace("Received DoIP message: %s, %s", hdr, payload)
        return hdr, payload

    async def _read_worker(self) -> None:
        try:
            while True:
                hdr, data = await self._read_frame()
                if hdr is None or data is None:
                    continue

                if hdr.PayloadType == PayloadTypes.AliveCheckRequest:
                    logger.debug("Read DoIP AliveCheck, responding...")
                    await self.write_alive_check_response()
                    continue

                if isinstance(data, DiagnosticMessage):
                    logger.trace(f"Read DiagnosticMessage from [{data.SourceAddress:#x}]: {data}")

                    if self.isolated_target_queues:
                        if data.SourceAddress not in self._diagnostic_message_queues:
                            self._diagnostic_message_queues[data.SourceAddress] = asyncio.Queue()

                        await self._diagnostic_message_queues[data.SourceAddress].put((hdr, data))

                    else:
                        await self._diagnostic_message_queues[0].put((hdr, data))

                    continue

                logger.trace(f"Read DoIP frame: {hdr} {data}")
                await self._read_queue.put((hdr, data))

        except asyncio.CancelledError:
            logger.debug("DoIP read worker got cancelled")
        except asyncio.IncompleteReadError as e:
            logger.debug(f"DoIP read worker received EOF: {e!r}")
        except Exception as e:
            logger.info(f"DoIP read worker died with {e!r}")
        finally:
            logger.debug("Feeding EOF to reader and requesting a close")
            self.reader.feed_eof()
            await self.close()

    @staticmethod
    async def _get[T](queue: asyncio.Queue[T | None]) -> T:
        # close() puts None into the queues.
        if (item := await queue.get()) is None:
            queue.put_nowait(None)  # for the next reader
            raise ConnectionError
        return item

    async def get_next_non_diag_frame(self) -> DoIPFrame:
        """
        `get_next_non_diag_frame` gets the next available DoIP frame which is
        not a DiagnosticMessage from the queue.
        """

        # Avoid waiting on the queue forever when
        # the connection has been terminated.
        if self._is_closed:
            raise ConnectionError
        return await self._get(self._read_queue)

    async def read_diag_request_raw(self, target_address: int) -> DoIPDiagFrame:
        """
        In case `self.isolated_target_queues` is `True`, the messages are taken from
        a queue specifically for that `target_address`.

        Otherwise, `target_address` is just checked to log warnings for deviations between
        the expected and actually read diagnostic message. If `target_address` is 0, no
        warnings are logged!
        """

        if self.isolated_target_queues:
            while target_address not in self._diagnostic_message_queues:
                logger.warning(f"[{target_address:#x}] Queue does not exist, waiting for 100ms")
                await asyncio.sleep(0.1)
                continue

            (hdr, diag_message) = await self._get(self._diagnostic_message_queues[target_address])

        else:
            (hdr, diag_message) = await self._get(self._diagnostic_message_queues[0])

        if target_address != 0 and (
            diag_message.SourceAddress != target_address
            or diag_message.TargetAddress != self.src_addr
        ):
            logger.warning(
                "DoIP-DiagnosticMessage: unexpected addresses (src:dst); "
                + f"expected {target_address:#04x}:{self.src_addr:#04x} "
                + f"but got: {diag_message.SourceAddress:#04x}:{diag_message.TargetAddress:#04x}"
            )

        logger.trace(f"[{target_address:#x}] Returning message: {diag_message}")
        return (hdr, diag_message)

    async def read_diag_request(self, target_address: int) -> bytes:
        _, payload = await self.read_diag_request_raw(target_address)
        return payload.UserData

    async def _read_diagnostic_message_ack(
        self, request: DiagnosticMessage, unexpected_packets: list[DoIPFrame]
    ) -> None:
        """
        This function reads a DoIP Diagnostic Message ACK that belongs to a
        certain request and logs a warning in case of mismatches.
        Incorrect messages are added to `unexpected_packets`.
        """

        while True:
            hdr, response = await self.get_next_non_diag_frame()

            # We can still receive Generic DoIP nACKs, e.g. "MessageTooLarge" or "OutOfMemory"
            if isinstance(response, GenericHeaderNegativeAck):
                raise GenericHeaderNegativeAckError(response.nack_code)

            if not isinstance(
                response, DiagnosticMessagePositiveAcknowledgement
            ) and not isinstance(response, DiagnosticMessageNegativeAcknowledgement):
                logger.warning(
                    f"expected DoIP positive/negative ACK, instead got: {hdr} {response}"
                )
                unexpected_packets.append((hdr, response))
                continue

            if (
                response.SourceAddress != request.TargetAddress
                or response.TargetAddress != request.SourceAddress
            ):
                logger.warning(
                    "DoIP-ACK: unexpected addresses (src:dst); "
                    + f"expected {request.TargetAddress:#04x}:{request.SourceAddress:#04x} "
                    + f"but got: {response.SourceAddress:#04x}:{response.TargetAddress:#04x}"
                )
                unexpected_packets.append((hdr, response))
                continue
            if (
                len(response.PreviousDiagnosticMessageData) > 0
                and response.PreviousDiagnosticMessageData
                != request.UserData[: len(response.PreviousDiagnosticMessageData)]
            ):
                logger.warning(
                    f"DoIP-ACK: got: {response.PreviousDiagnosticMessageData.hex()}; expected: {request.UserData.hex()}"
                )
                unexpected_packets.append((hdr, response))
                continue

            if isinstance(response, DiagnosticMessageNegativeAcknowledgement):
                raise DiagnosticMessageNegativeAckError(response.ACKCode)

            return

    async def _read_routing_activation_response(self) -> None:
        unexpected_packets: list[tuple[Any, Any]] = []
        while True:
            hdr, payload = await self.get_next_non_diag_frame()
            if not isinstance(payload, RoutingActivationResponse):
                logger.warning(
                    f"expected DoIP RoutingActivationResponse, instead got: {hdr} {payload}"
                )
                unexpected_packets.append((hdr, payload))
                continue

            # Do not consume unexpected packets, but re-add them to the queue for other consumers
            for item in unexpected_packets:
                await self._read_queue.put(item)

            if payload.RoutingActivationResponseCode != RoutingActivationResponseCodes.Success:
                raise RoutingActivationDeniedError(payload.RoutingActivationResponseCode)

            return

    async def write_request_raw(self, hdr: GenericHeader, payload: DoIPOutData) -> None:
        buf = b""
        buf += hdr.pack()
        buf += payload.pack()
        self.writer.write(buf)
        await self.writer.drain()

        logger.trace("Sent DoIP message: hdr: %s, payload: %s", hdr, payload)

    async def write_diag_request(self, target_address: int, data: bytes) -> None:
        hdr = GenericHeader(
            ProtocolVersion=self.protocol_version,
            PayloadType=PayloadTypes.DiagnosticMessage,
            PayloadLength=len(data) + 4,
        )
        payload = DiagnosticMessage(
            SourceAddress=self.src_addr,
            TargetAddress=target_address,
            UserData=data,
        )

        # Bind diagnostic messages and diagnostic message acknowledgements
        async with self._write_mutex:
            await self.write_request_raw(hdr, payload)

            unexpected_packets: list[DoIPFrame] = []
            # DiagnosticMessages triggers an ACK message of the DoIP node/gateway that needs to be handled
            try:
                await asyncio.wait_for(
                    self._read_diagnostic_message_ack(payload, unexpected_packets),
                    TimingAndCommunicationParameters.DiagnosticMessageMessageAckTimeout / 1000,
                )
            except TimeoutError:
                logger.warning(
                    f"Timeout while waiting for DoIP DiagnosticMessage ACK for message {payload}"
                )
                # While not receiving a DoIP ACK is a violation of the standard, we deliberately
                # do not close the connection or raise a BrokenPipeError here, since it's not yet a problem
            finally:
                # Do not consume unexpected packets, but re-add them to the queue for other consumers
                for item in unexpected_packets:
                    self._read_queue.put_nowait(item)

    async def write_routing_activation_request(
        self,
        activation_type: int,
    ) -> None:
        hdr = GenericHeader(
            ProtocolVersion=self.protocol_version,
            PayloadType=PayloadTypes.RoutingActivationRequest,
            PayloadLength=7,
        )
        payload = RoutingActivationRequest(
            SourceAddress=self.src_addr,
            ActivationType=activation_type,
            Reserved=0x00,
        )

        # Bind routing activation requests and routing activation responses
        async with self._write_mutex:
            await self.write_request_raw(hdr, payload)

            # Sending a routing activation request triggers an immediate reply
            try:
                await asyncio.wait_for(
                    self._read_routing_activation_response(),
                    TimingAndCommunicationParameters.RoutingActivationResponseTimeout / 1000,
                )
            except TimeoutError as e:
                await self.close()
                raise BrokenPipeError(
                    "Timeout while waiting for Routing Activation Response"
                ) from e

    async def write_alive_check_response(self) -> None:
        hdr = GenericHeader(
            ProtocolVersion=self.protocol_version,
            PayloadType=PayloadTypes.AliveCheckResponse,
            PayloadLength=2,
        )
        payload = AliveCheckResponse(
            SourceAddress=self.src_addr,
        )
        await self.write_request_raw(hdr, payload)

    async def close(self) -> None:
        logger.debug("Closing DoIP connection...")
        if self._is_closed:
            logger.debug("DoIP connection already closed!")
            return
        self._is_closed = True
        self._read_queue.put_nowait(None)
        for queue in self._diagnostic_message_queues.values():
            queue.put_nowait(None)
        logger.debug("Cancelling read worker")
        self._read_task.cancel()
        self.writer.close()
        logger.debug("Awaiting confirmation of closed writer")
        try:
            await self.writer.wait_closed()
        except ConnectionError as e:
            logger.debug(f"Exception while waiting for the writer to close: {e!r}")


class DoIPConfig(BaseModel):
    src_addr: int
    target_addr: int
    activation_type: int = RoutingActivationRequestTypes.WWH_OBD.value
    protocol_version: int = ProtocolVersions.ISO_13400_2_2019

    @field_validator(
        "src_addr",
        "target_addr",
        "activation_type",
        "protocol_version",
        mode="before",
    )
    def auto_int(cls, v: str) -> int:
        return auto_int(v)


class DoIPTransport(BaseTransport, scheme="doip"):
    def __init__(
        self,
        target: TargetURI,
    ):
        super().__init__(target)

        self.config = DoIPConfig.model_validate(self.target.qs_flat)
        self._conn: DoIPConnection | None = None

    @staticmethod
    async def _connect(
        hostname: str,
        port: int,
        src_addr: int,
        activation_type: int,
        protocol_version: int,
    ) -> DoIPConnection:
        conn = await DoIPConnection.connect(
            hostname,
            port,
            src_addr,
            protocol_version=protocol_version,
        )
        try:
            await conn.write_routing_activation_request(
                RoutingActivationRequestTypes(activation_type)
            )
        except BaseException:  # including the cancellation by a timeout
            await conn.close()
            raise
        return conn

    async def connect(
        self,
        timeout: float | None = None,
    ) -> None:
        if self._conn is not None:
            logger.warning("DoIP connection is already connected, not connecting a second time!")
            return

        if self.target.hostname is None:
            raise ValueError("no hostname specified")

        conn = await asyncio.wait_for(
            self._connect(
                self.target.hostname,
                self.target.port if self.target.port is not None else 13400,
                self.config.src_addr,
                self.config.activation_type,
                self.config.protocol_version,
            ),
            timeout,
        )
        self._conn = conn

    async def reconnect(self, timeout: float | None = None) -> None:
        # It might be that the DoIP endpoint is not immediately ready for another
        # connection, so set the timeout to 10s by default.
        await super().reconnect(10 if timeout is None else timeout)

    async def close(self) -> None:
        logger.debug("Closing DoIP transport...")
        if self._conn is None:
            logger.debug("DoIP transport already closed")
            return
        await self._conn.close()
        self._conn = None

    async def read(
        self,
        timeout: float | None = None,
        tags: list[str] | None = None,
    ) -> bytes:
        if self._conn is None:
            raise RuntimeError("Not connected, cannot read!")

        data = await asyncio.wait_for(
            self._conn.read_diag_request(self.config.target_addr), timeout
        )

        addresses = f"{self._conn.src_addr:#x}:{self.config.target_addr:#x}"
        t = tags + ["read", addresses] if tags is not None else ["read", addresses]
        logger.trace(data.hex(), extra={"tags": t})
        return data

    async def write(
        self,
        data: bytes,
        timeout: float | None = None,
        tags: list[str] | None = None,
    ) -> int:
        if self._conn is None:
            raise RuntimeError("Not connected, cannot write!")

        addresses = f"{self._conn.src_addr:#x}:{self.config.target_addr:#x}"
        t = tags + ["write", addresses] if tags is not None else ["write", addresses]
        logger.trace(data.hex(), extra={"tags": t})

        try:
            await asyncio.wait_for(
                self._conn.write_diag_request(self.config.target_addr, data), timeout
            )
        except DiagnosticMessageNegativeAckError as e:
            if e.nack_code != DiagnosticMessageNegativeAckCodes.TargetUnreachable:
                raise
            # TargetUnreachable can be just a temporary issue. Thus, we do not raise
            # BrokenPipeError but instead ignore it here and let upper layers handle
            # missing responses
            logger.debug("DoIP message was ACKed with TargetUnreachable")
            raise TimeoutError from None

        return len(data)

    async def dumpcap_argument_list(self) -> list[str] | None:
        try:
            host, port = split_host_port(self.target.netloc)
        except Exception as e:
            logger.error(f"Invalid argument for target ip: {self.target.netloc}; {e}")
            return None

        return await dumpcap_argument_list_eth(host, port)
