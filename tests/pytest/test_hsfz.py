# SPDX-FileCopyrightText: AISEC Pentesting Team
#
# SPDX-License-Identifier: Apache-2.0

import asyncio
import socket
import struct
from collections.abc import AsyncIterator

import pytest

from gallia.commands.discover.hsfz import HSFZDiscoverer, HSFZDiscovererConfig
from gallia.services.uds.core.client import UDSClient
from gallia.services.uds.core.exception import IllegalResponse, MissingResponse
from gallia.services.uds.core.service import ReadDataByIdentifierResponse
from gallia.transports.base import BaseTransport, TargetURI
from gallia.transports.hsfz import HSFZConnection, HSFZTransport
from gallia.transports.tcp import TCPTransport

target = TargetURI("hsfz://localhost:6801?dst_addr=0x10&src_addr=0xf4")
listen_target = TargetURI("tcp://127.0.0.1:6801")

TESTER_ADDR = 0xF4
ECU_ADDR = 0x10

CWORD_DATA = 0x01
CWORD_ACK = 0x02


# These helpers do not use the classes from gallia.transports.hsfz on purpose.
# Otherwise, the tests would not notice a broken encoding.
def hsfz_frame(cword: int, src_addr: int, dst_addr: int, payload: bytes) -> bytes:
    length = len(payload) + 2
    return struct.pack("!IHBB", length, cword, src_addr, dst_addr) + payload


def ack(request: str) -> bytes:
    return hsfz_frame(CWORD_ACK, TESTER_ADDR, ECU_ADDR, bytes.fromhex(request))


def data(payload: str, src_addr: int = ECU_ADDR, dst_addr: int = TESTER_ADDR) -> bytes:
    return hsfz_frame(CWORD_DATA, src_addr, dst_addr, bytes.fromhex(payload))


class TCPServer:
    def __init__(self) -> None:
        self.server: asyncio.Server
        self.queue: asyncio.Queue[TCPTransport] = asyncio.Queue(1)

    async def _accept_cb(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        _transport = TCPTransport(TargetURI("tcp://"))
        _transport.reader = reader
        _transport.writer = writer
        await self.queue.put(_transport)

    async def listen(self, target: TargetURI) -> None:
        self.server = await asyncio.start_server(
            self._accept_cb,
            host=target.hostname,
            port=target.port,
        )

    async def accept(self) -> TCPTransport:
        return await self.queue.get()

    async def close(self) -> None:
        self.server.close()
        await self.server.wait_closed()


@pytest.fixture()
async def dummy_server() -> AsyncIterator[TCPServer]:
    dummy_server = TCPServer()
    await dummy_server.listen(listen_target)
    yield dummy_server
    await dummy_server.close()


# FIXME: This is not a real hsfz server stack. If more than one connection is requested
# (aka. reconnects from the transport), the relevant test case might hang.
@pytest.fixture()
async def transports(dummy_server: TCPServer) -> AsyncIterator[tuple[BaseTransport, BaseTransport]]:
    hsfz_transport = HSFZTransport(target)
    await hsfz_transport.connect()
    dummy_transport = await dummy_server.accept()

    yield hsfz_transport, dummy_transport

    await hsfz_transport.close()
    await dummy_transport.close()


@pytest.mark.asyncio
async def test_reconnect_after_powercycle(dummy_server: TCPServer) -> None:
    hsfz_transport = HSFZTransport(target)
    await hsfz_transport.connect()
    dummy_transport = await dummy_server.accept()

    # Simulate powercycle.
    await dummy_transport.close()

    await hsfz_transport.reconnect()
    dummy_transport = await dummy_server.accept()

    await dummy_transport.close()
    await hsfz_transport.close()


@pytest.mark.asyncio
async def test_hsfz_timeout(transports: tuple[BaseTransport, BaseTransport]) -> None:
    hsfz_transport, _ = transports
    u = UDSClient(hsfz_transport, timeout=5)
    with pytest.raises(MissingResponse):
        await u.read_data_by_identifier(0x1234)


@pytest.mark.asyncio
async def test_hsfz_alive_check(transports: tuple[BaseTransport, BaseTransport]) -> None:
    _, dummy_transport = transports
    await dummy_transport.write(bytes.fromhex("00 00 00 05 00 12 ff ff ca ff ee"))
    resp = await dummy_transport.read(4096)
    assert resp == bytes.fromhex("00 00 00 02 00 12 00 f4")


@pytest.mark.asyncio
async def test_hsfz_diagnose_request(transports: tuple[BaseTransport, BaseTransport]) -> None:
    hsfz_transport, dummy_transport = transports
    u = UDSClient(hsfz_transport, max_retry=0, timeout=1)
    task = asyncio.create_task(u.read_data_by_identifier(0x1234))
    await asyncio.sleep(0.5)
    # Send hsfz ack
    await dummy_transport.write(ack("22 12 34"))
    await asyncio.sleep(0.1)
    # Send caffee back.
    await dummy_transport.write(data("62 12 34 ca ff ee"))
    resp = await task
    assert isinstance(resp, ReadDataByIdentifierResponse)
    assert resp.data_record == bytes.fromhex("ca ff ee")


@pytest.mark.asyncio
async def test_request_pdu_mutex(transports: tuple[BaseTransport, BaseTransport]) -> None:
    # This test ensures that the uds send primitive request_pdu()
    # stays task safe. In other words, requests and responses
    # between task1 and task2 must not be mixed.
    hsfz_transport, dummy_transport = transports
    u = UDSClient(hsfz_transport, max_retry=0, timeout=1)
    task1 = asyncio.create_task(u.read_data_by_identifier(0x1234))
    task2 = asyncio.create_task(u.read_data_by_identifier(0x4321))
    for _ in range(2):
        req = await dummy_transport.read(4096)
        # Stupid check, but ok for this unit test.
        if req[9] == 0x12:
            # Send hsfz ack for task 1
            await dummy_transport.write(ack("22 12 34"))
        else:
            # Send hsfz ack for task 2
            await dummy_transport.write(ack("22 43 21"))
        await asyncio.sleep(0.1)
        # We did not have our morning coffee yet; send a response pending.
        await dummy_transport.write(data("7f 22 78"))
        await asyncio.sleep(0.3)
        if req[9] == 0x12:
            # Send caffee back.
            await dummy_transport.write(data("62 12 34 ca ff ee"))
        else:
            # Send caeeff back.
            await dummy_transport.write(data("62 43 21 ca ee ff"))

    resp = await task1
    assert isinstance(resp, ReadDataByIdentifierResponse)
    assert resp.data_record == bytes.fromhex("ca ff ee")

    resp = await task2
    assert isinstance(resp, ReadDataByIdentifierResponse)
    assert resp.data_record == bytes.fromhex("ca ee ff")


@pytest.mark.asyncio
async def test_unexpected_messages(transports: tuple[BaseTransport, BaseTransport]) -> None:
    hsfz_transport, dummy_transport = transports
    u = UDSClient(hsfz_transport, max_retry=0, timeout=1)
    task = asyncio.create_task(u.read_data_by_identifier(0x1234))

    await dummy_transport.read(4096)
    await dummy_transport.write(ack("22 12 34"))
    await dummy_transport.write(
        # This message has the wrong hsfz dst address.
        # Must be ignored.
        data("62 12 34 ca ee fe", dst_addr=0xF5)
    )
    await dummy_transport.write(data("62 12 34 ca ee ff"))
    resp = await task
    assert isinstance(resp, ReadDataByIdentifierResponse)
    assert resp.data_record == bytes.fromhex("ca ee ff")

    # The unexpected message must not be lost.
    assert isinstance(hsfz_transport, HSFZTransport)
    assert hsfz_transport._conn is not None
    frame = await hsfz_transport._conn.read_frame()
    assert isinstance(frame, tuple)
    assert frame[2] == bytes.fromhex("62 12 34 ca ee fe")


@pytest.mark.asyncio
async def test_unread_messages(dummy_server: TCPServer) -> None:
    hsfz_conn = await HSFZConnection.connect("127.0.0.1", 6801, 0xF4, 0x10, 1.0)
    dummy_transport = await dummy_server.accept()

    tester_present = bytes.fromhex("3e 80")
    session_change = bytes.fromhex("10 01")

    # Write HSFZ ACK.
    await dummy_transport.write(ack(tester_present.hex()))
    await dummy_transport.write(data("ca ff ee"))
    await hsfz_conn.write_diag_request(tester_present)

    # Write HSFZ ACK.
    await dummy_transport.write(ack(session_change.hex()))
    await dummy_transport.read(4096)
    frame = await hsfz_conn.read_frame()
    assert isinstance(frame, tuple)
    assert frame[2] == bytes.fromhex("ca ff ee")
    await hsfz_conn.close()


@pytest.mark.asyncio
async def test_connect_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    async def hanging_connect(*args: object, **kwargs: object) -> HSFZConnection:
        await asyncio.sleep(10)
        raise AssertionError("not reached")

    monkeypatch.setattr(HSFZConnection, "connect", hanging_connect)

    hsfz_transport = HSFZTransport(target)
    with pytest.raises(TimeoutError):
        await hsfz_transport.connect(timeout=0.1)


TESTER_PRESENT = bytes.fromhex("3e 00")
ACK = ack(TESTER_PRESENT.hex())
DATA_1 = data("01")
DATA_2 = data("02")
# This message has the wrong hsfz src address.
DATA_FOREIGN = data("03", src_addr=0x11)


def reset(transport: TCPTransport) -> None:
    # Closing a socket with a linger time of zero sends a RST.
    assert transport.writer is not None
    sock = transport.writer.get_extra_info("socket")
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    transport.writer.transport.abort()


@pytest.mark.asyncio
async def test_write(transports: tuple[BaseTransport, BaseTransport]) -> None:
    hsfz_transport, dummy_transport = transports
    await dummy_transport.write(ACK)
    await hsfz_transport.write(TESTER_PRESENT, timeout=1)
    req = await dummy_transport.read(1)
    assert req == bytes.fromhex("00 00 00 04 00 01 f4 10") + TESTER_PRESENT


@pytest.mark.asyncio
@pytest.mark.parametrize("sent", [b"", DATA_1[:7]])
async def test_connection_lost(
    transports: tuple[BaseTransport, BaseTransport], sent: bytes
) -> None:
    hsfz_transport, dummy_transport = transports
    task = asyncio.create_task(hsfz_transport.read(timeout=0.5))
    await dummy_transport.write(sent)
    await dummy_transport.close()

    with pytest.raises(ConnectionError):
        await task
    # Later calls must not block either.
    with pytest.raises(ConnectionError):
        await hsfz_transport.read(timeout=0.5)


@pytest.mark.asyncio
async def test_close_wakes_up_readers(transports: tuple[BaseTransport, BaseTransport]) -> None:
    hsfz_transport, _ = transports
    tasks = [asyncio.create_task(hsfz_transport.read(timeout=0.5)) for _ in range(2)]
    await asyncio.sleep(0.1)
    await hsfz_transport.close()
    for task in tasks:
        with pytest.raises(ConnectionError):
            await task


@pytest.mark.asyncio
async def test_close_after_reset(transports: tuple[BaseTransport, BaseTransport]) -> None:
    hsfz_transport, dummy_transport = transports
    assert isinstance(dummy_transport, TCPTransport)
    reset(dummy_transport)
    await asyncio.sleep(0.1)
    try:
        await hsfz_transport.close()
    finally:
        # The fixture closes the transport again.
        assert isinstance(hsfz_transport, HSFZTransport)
        hsfz_transport._conn = None


@pytest.mark.asyncio
@pytest.mark.xfail(strict=True, raises=AssertionError)
async def test_order_after_ack(transports: tuple[BaseTransport, BaseTransport]) -> None:
    hsfz_transport, dummy_transport = transports
    await dummy_transport.write(DATA_1 + ACK + DATA_2)
    await asyncio.sleep(0.1)
    await hsfz_transport.write(TESTER_PRESENT, timeout=1)
    assert await hsfz_transport.read(timeout=0.5) == b"\x01"
    assert await hsfz_transport.read(timeout=0.5) == b"\x02"


@pytest.mark.asyncio
@pytest.mark.xfail(strict=True, raises=TimeoutError)
async def test_write_timeout_keeps_frames(transports: tuple[BaseTransport, BaseTransport]) -> None:
    hsfz_transport, dummy_transport = transports
    await dummy_transport.write(DATA_1)
    with pytest.raises(TimeoutError):
        await hsfz_transport.write(TESTER_PRESENT, timeout=0.1)
    assert await hsfz_transport.read(timeout=0.5) == b"\x01"


@pytest.mark.asyncio
@pytest.mark.xfail(strict=True, raises=TimeoutError)
async def test_read_timeout_keeps_frames(transports: tuple[BaseTransport, BaseTransport]) -> None:
    hsfz_transport, dummy_transport = transports
    assert isinstance(hsfz_transport, HSFZTransport)
    assert hsfz_transport._conn is not None
    await dummy_transport.write(DATA_FOREIGN)
    with pytest.raises(TimeoutError):
        await hsfz_transport.read(timeout=0.1)
    frame = await asyncio.wait_for(hsfz_transport._conn.read_frame(), 0.5)
    assert isinstance(frame, tuple)
    assert frame[2] == b"\x03"


def discoverer(reverse: bool = False) -> HSFZDiscoverer:
    return HSFZDiscoverer(
        HSFZDiscovererConfig(
            hostname="127.0.0.1", port=6801, start=0x10, stop=0x12, reversed=reverse
        )
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("reverse", "expected"),
    [
        (False, [0x10, 0x11, 0x12]),
        pytest.param(
            True, [0x12, 0x11, 0x10], marks=pytest.mark.xfail(strict=True, raises=AssertionError)
        ),
    ],
)
async def test_discover_range(
    monkeypatch: pytest.MonkeyPatch, reverse: bool, expected: list[int]
) -> None:
    probed = []

    async def probe(_host: str, _port: int, _src: int, dst_addr: int, _timeout: float) -> None:
        probed.append(dst_addr)

    scanner = discoverer(reverse)
    monkeypatch.setattr(scanner, "probe", probe)
    await scanner.main()
    assert probed == expected


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("response", "found"),
    [
        ("50 01 00 32 01 f4", True),
        ("7f 10 22", True),
        *(
            pytest.param(
                x, False, marks=pytest.mark.xfail(strict=True, raises=(ValueError, IllegalResponse))
            )
            for x in (
                "ff",
                "62 12 34 01",
                "7f 22 22",
                "50 03 00 32 01 f4",
            )
        ),
    ],
)
async def test_discover_probe(dummy_server: TCPServer, response: str, found: bool) -> None:
    task = asyncio.create_task(discoverer().probe("127.0.0.1", 6801, 0xF4, 0x10, 0.2))
    dummy_transport = await dummy_server.accept()
    await dummy_transport.write(ack("10 01") + data(response))
    try:
        assert (await task is not None) == found
    finally:
        await dummy_transport.close()


@pytest.mark.asyncio
async def test_discover_probe_connection_closed(dummy_server: TCPServer) -> None:
    task = asyncio.create_task(discoverer().probe("127.0.0.1", 6801, 0xF4, 0x10, 0.5))
    dummy_transport = await dummy_server.accept()
    await dummy_transport.read(1024)
    await dummy_transport.write(ack("10 01") + data("50 01 00 32 01 f4"))
    await dummy_transport.close()
    assert await task is not None
