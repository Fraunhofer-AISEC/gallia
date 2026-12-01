# SPDX-FileCopyrightText: AISEC Pentesting Team
#
# SPDX-License-Identifier: Apache-2.0

import asyncio
import struct
from collections.abc import AsyncIterator

import pytest

from gallia.services.uds.core.client import UDSClient
from gallia.services.uds.core.exception import MissingResponse
from gallia.services.uds.core.service import ReadDataByIdentifierResponse
from gallia.transports.base import TargetURI
from gallia.transports.doip import (
    DiagnosticMessage,
    DiagnosticMessageNegativeAckCodes,
    DiagnosticMessageNegativeAckError,
    DiagnosticMessagePositiveAckCodes,
    DiagnosticMessagePositiveAcknowledgement,
    DoIPTransport,
    GenericHeader,
    GenericHeaderNegativeAck,
    GenericHeaderNegativeAckCodes,
    GenericHeaderNegativeAckError,
    PayloadTypes,
    ProtocolVersions,
    RoutingActivationDeniedError,
    RoutingActivationResponseCodes,
)

CLIENT_ADDR = 0x0E00
ECU_ADDR = 0x1000
DOIP_HEADER_LEN = 8

DID = 0xF190
DID_DATA = b"WVWZZZ1JZXW000001"

# Large enough for the DoIP timeouts in the stack (2s), small enough to fail fast.
TEST_TIMEOUT = 5


class GatewayConnection:
    """Server side of one TCP connection; the test scripts the gateway's behavior."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader = reader
        self.writer = writer

    async def read_frame(self) -> tuple[GenericHeader, bytes]:
        hdr = GenericHeader.unpack(await self.reader.readexactly(DOIP_HEADER_LEN))
        return hdr, await self.reader.readexactly(hdr.PayloadLength)

    async def send(self, payload_type: int, payload: bytes) -> None:
        hdr = GenericHeader(ProtocolVersions.ISO_13400_2_2019, payload_type, len(payload))
        self.writer.write(hdr.pack() + payload)
        await self.writer.drain()

    async def read_diag_message(self) -> DiagnosticMessage:
        hdr, payload = await self.read_frame()
        assert hdr.PayloadType == PayloadTypes.DiagnosticMessage
        return DiagnosticMessage.unpack(payload)

    async def ack(self, request: DiagnosticMessage) -> None:
        ack = DiagnosticMessagePositiveAcknowledgement(
            ECU_ADDR, CLIENT_ADDR, DiagnosticMessagePositiveAckCodes.Success, request.UserData
        )
        await self.send(PayloadTypes.DiagnosticMessagePositiveAcknowledgement, ack.pack())

    async def nack(
        self, request: DiagnosticMessage, code: DiagnosticMessageNegativeAckCodes
    ) -> None:
        nack = struct.pack("!HHB", ECU_ADDR, CLIENT_ADDR, code) + request.UserData
        await self.send(PayloadTypes.DiagnosticMessageNegativeAcknowledgement, nack)

    async def respond(self, data: bytes) -> None:
        await self.send(
            PayloadTypes.DiagnosticMessage, DiagnosticMessage(ECU_ADDR, CLIENT_ADDR, data).pack()
        )

    async def close(self) -> None:
        self.writer.close()
        try:
            await self.writer.wait_closed()
        except ConnectionError:
            pass


class FakeDoIPGateway:
    """
    Minimal DoIP gateway on a real TCP socket. It answers the routing activation
    on its own; everything afterwards is driven by the test via `GatewayConnection`.
    """

    def __init__(self) -> None:
        self.server: asyncio.Server
        self.queue: asyncio.Queue[GatewayConnection] = asyncio.Queue()
        self.connections: list[GatewayConnection] = []
        # None means: do not answer the routing activation request at all.
        self.routing_activation_code: RoutingActivationResponseCodes | None = (
            RoutingActivationResponseCodes.Success
        )

    async def _accept_cb(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = GatewayConnection(reader, writer)
        self.connections.append(conn)

        hdr, _ = await conn.read_frame()
        assert hdr.PayloadType == PayloadTypes.RoutingActivationRequest
        if self.routing_activation_code is not None:
            payload = struct.pack("!HHBI", CLIENT_ADDR, ECU_ADDR, self.routing_activation_code, 0)
            await conn.send(PayloadTypes.RoutingActivationResponse, payload)

        await self.queue.put(conn)

    async def start(self) -> None:
        self.server = await asyncio.start_server(self._accept_cb, host="127.0.0.1", port=0)

    @property
    def target(self) -> TargetURI:
        _, port = self.server.sockets[0].getsockname()
        return TargetURI(
            f"doip://127.0.0.1:{port}?src_addr={CLIENT_ADDR:#x}&target_addr={ECU_ADDR:#x}"
        )

    async def accept(self) -> GatewayConnection:
        return await asyncio.wait_for(self.queue.get(), TEST_TIMEOUT)

    async def stop(self) -> None:
        for conn in self.connections:
            await conn.close()
        self.server.close()
        await self.server.wait_closed()


@pytest.fixture()
async def gateway() -> AsyncIterator[FakeDoIPGateway]:
    gw = FakeDoIPGateway()
    await gw.start()
    yield gw
    await gw.stop()


@pytest.fixture()
async def connection(
    gateway: FakeDoIPGateway,
) -> AsyncIterator[tuple[DoIPTransport, GatewayConnection]]:
    transport = DoIPTransport(gateway.target)
    await transport.connect(TEST_TIMEOUT)
    conn = await gateway.accept()
    yield transport, conn
    await transport.close()


async def test_routing_activation_denied(gateway: FakeDoIPGateway) -> None:
    gateway.routing_activation_code = RoutingActivationResponseCodes.UnknownSourceAddress
    with pytest.raises(RoutingActivationDeniedError) as e:
        await DoIPTransport(gateway.target).connect(TEST_TIMEOUT)
    assert e.value.rac_code == RoutingActivationResponseCodes.UnknownSourceAddress


async def test_routing_activation_no_response(gateway: FakeDoIPGateway) -> None:
    gateway.routing_activation_code = None
    with pytest.raises(BrokenPipeError):
        await DoIPTransport(gateway.target).connect(TEST_TIMEOUT)


async def test_uds_request(connection: tuple[DoIPTransport, GatewayConnection]) -> None:
    transport, conn = connection
    client = UDSClient(transport, max_retry=0, timeout=TEST_TIMEOUT)
    task = asyncio.create_task(client.read_data_by_identifier(DID))

    request = await conn.read_diag_message()
    assert request.SourceAddress == CLIENT_ADDR
    assert request.TargetAddress == ECU_ADDR
    assert request.UserData == bytes([0x22]) + DID.to_bytes(2)
    await conn.ack(request)
    await conn.respond(bytes([0x62]) + DID.to_bytes(2) + DID_DATA)

    resp = await task
    assert isinstance(resp, ReadDataByIdentifierResponse)
    assert resp.data_record == DID_DATA


async def test_ecu_does_not_respond(connection: tuple[DoIPTransport, GatewayConnection]) -> None:
    transport, conn = connection
    client = UDSClient(transport, max_retry=0, timeout=1)
    task = asyncio.create_task(client.read_data_by_identifier(DID))

    await conn.ack(await conn.read_diag_message())

    with pytest.raises(MissingResponse):
        await task


async def test_missing_ack_is_tolerated(
    connection: tuple[DoIPTransport, GatewayConnection],
) -> None:
    transport, conn = connection
    task = asyncio.create_task(transport.write(bytes([0x3E, 0x00])))

    await conn.read_diag_message()

    # The stack deliberately only warns when the ACK is missing.
    assert await task == 2


async def test_nack_target_unreachable(
    connection: tuple[DoIPTransport, GatewayConnection],
) -> None:
    transport, conn = connection
    task = asyncio.create_task(transport.write(bytes([0x3E, 0x00])))

    await conn.nack(
        await conn.read_diag_message(), DiagnosticMessageNegativeAckCodes.TargetUnreachable
    )

    # TargetUnreachable might be temporary, so it is mapped to a timeout.
    with pytest.raises(TimeoutError):
        await task


async def test_nack(connection: tuple[DoIPTransport, GatewayConnection]) -> None:
    transport, conn = connection
    task = asyncio.create_task(transport.write(bytes([0x3E, 0x00])))

    await conn.nack(
        await conn.read_diag_message(), DiagnosticMessageNegativeAckCodes.UnknownTargetAddress
    )

    with pytest.raises(DiagnosticMessageNegativeAckError) as e:
        await task
    assert e.value.nack_code == DiagnosticMessageNegativeAckCodes.UnknownTargetAddress


async def test_generic_header_nack(connection: tuple[DoIPTransport, GatewayConnection]) -> None:
    transport, conn = connection
    task = asyncio.create_task(transport.write(bytes([0x3E, 0x00])))

    await conn.read_diag_message()
    nack = GenericHeaderNegativeAck(GenericHeaderNegativeAckCodes.MessageTooLarge)
    await conn.send(PayloadTypes.GenericHeaderNegativeAcknowledgement, nack.pack())

    with pytest.raises(GenericHeaderNegativeAckError) as e:
        await task
    assert e.value.nack_code == GenericHeaderNegativeAckCodes.MessageTooLarge


async def test_alive_check(connection: tuple[DoIPTransport, GatewayConnection]) -> None:
    _, conn = connection
    await conn.send(PayloadTypes.AliveCheckRequest, b"")

    hdr, payload = await asyncio.wait_for(conn.read_frame(), TEST_TIMEOUT)
    assert hdr.PayloadType == PayloadTypes.AliveCheckResponse
    assert payload == CLIENT_ADDR.to_bytes(2)


async def test_gateway_closes_connection(
    connection: tuple[DoIPTransport, GatewayConnection],
) -> None:
    transport, conn = connection
    await conn.close()
    # Wait until the stack noticed the EOF; otherwise the write races the read worker.
    assert transport._conn is not None
    await asyncio.wait([transport._conn._read_task], timeout=TEST_TIMEOUT)

    with pytest.raises(ConnectionError):
        await transport.write(bytes([0x3E, 0x00]), timeout=TEST_TIMEOUT)


@pytest.mark.xfail(
    strict=True,
    reason="read() waits on the diag queue until the timeout instead of raising ConnectionError",
)
async def test_read_after_gateway_closes_connection(
    connection: tuple[DoIPTransport, GatewayConnection],
) -> None:
    transport, conn = connection
    await conn.close()

    with pytest.raises(ConnectionError):
        await transport.read(timeout=TEST_TIMEOUT)
