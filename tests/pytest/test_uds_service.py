# SPDX-FileCopyrightText: AISEC Pentesting Team
#
# SPDX-License-Identifier: Apache-2.0

import pytest

from gallia.services.uds.core import service
from gallia.services.uds.core.exception import MalformedResponse, RequestResponseMismatch
from gallia.services.uds.helpers import parse_pdu


@pytest.mark.parametrize(
    "request_,pdu",
    [
        (service.ControlDTCSettingRequest(0x02), "8502"),
        (service.ControlDTCSettingRequest(0x02, suppress_response=True), "8582"),
        (service.ControlDTCSettingRequest(0x02, b"\xaa", suppress_response=True), "8582aa"),
        (service.ClearDynamicallyDefinedDataIdentifierRequest(0xF300), "2c03f300"),
        (service.ClearDynamicallyDefinedDataIdentifierRequest(0xF300, True), "2c83f300"),
        (service.ClearDynamicallyDefinedDataIdentifierRequest(None), "2c03"),
        (service.ClearDynamicallyDefinedDataIdentifierRequest(None, True), "2c83"),
        (service.ReportSupportedDTCRequest(), "190a"),
        (service.ReportSupportedDTCRequest(suppress_response=True), "198a"),
        (service.ReportFirstTestFailedDTCRequest(), "190b"),
        (service.ReportFirstConfirmedDTCRequest(), "190c"),
        (service.ReportMostRecentFirstTestFailedDTCRequest(), "190d"),
        (service.ReportMostRecentConfirmedDTCRequest(), "190e"),
        (service.ReportDTCWithPermanentStatusRequest(), "1915"),
    ],
)
def test_request_pdu(request_: service.UDSRequest, pdu: str) -> None:
    assert request_.pdu.hex() == pdu

    parsed = service.UDSRequest.parse_dynamic(bytes.fromhex(pdu))
    assert type(parsed) is type(request_)
    assert vars(parsed) == vars(request_)


@pytest.mark.parametrize(
    "records,pdu",
    [
        ({0x01: b"\xaa\xbb"}, "59061234562401aabb"),
        ({}, "590612345624"),
    ],
)
def test_dtc_ext_data_record_response(records: dict[int, bytes], pdu: str) -> None:
    response = service.ReportDTCExtDataRecordByDTCNumberResponse((0x123456, 0x24), records)
    assert response.pdu.hex() == pdu

    request = service.ReportDTCExtDataRecordByDTCNumberRequest(0x123456, 0x01)
    parsed = parse_pdu(bytes.fromhex(pdu), request)
    assert isinstance(parsed, service.ReportDTCExtDataRecordByDTCNumberResponse)
    assert parsed.dtc_and_status_record == (0x123456, 0x24)
    assert parsed.dtc_ext_data_records == records


def test_freeze_current_state_response_matches() -> None:
    response = service.FreezeCurrentStateResponse(0x1234)
    assert response.matches(service.FreezeCurrentStateRequest(0x1234))
    assert not response.matches(service.FreezeCurrentStateRequest(0x4321))
    assert not response.matches(service.ResetToDefaultRequest(0x1234))


@pytest.mark.parametrize(
    "pdu,expected_exception",
    [
        # Unknown response code
        ("7f2205", MalformedResponse),
        # Trailing data
        ("7f221100", MalformedResponse),
        # Same problems, but in response to another service
        ("7f1005", RequestResponseMismatch),
        ("7f102200", RequestResponseMismatch),
        ("7f10", RequestResponseMismatch),
    ],
)
def test_malformed_negative_response(pdu: str, expected_exception: type[Exception]) -> None:
    request = service.ReadDataByIdentifierRequest(0x1234)
    with pytest.raises(expected_exception):
        parse_pdu(bytes.fromhex(pdu), request)


@pytest.mark.parametrize(
    "request_,pdu,matches",
    [
        # The DTC is echoed
        (service.ReportDTCExtDataRecordByDTCNumberRequest(0x123456, 0x01), "590612345624", True),
        (service.ReportDTCExtDataRecordByDTCNumberRequest(0x123456, 0x01), "590665432124", False),
        # The identifier is only present if it was present in the request
        (service.ClearDynamicallyDefinedDataIdentifierRequest(0xF300), "6c03f300", True),
        (service.ClearDynamicallyDefinedDataIdentifierRequest(0xF300), "6c03f301", False),
        (service.ClearDynamicallyDefinedDataIdentifierRequest(0xF300), "6c03", False),
        (service.ClearDynamicallyDefinedDataIdentifierRequest(None), "6c03", True),
        (service.ClearDynamicallyDefinedDataIdentifierRequest(None), "6c03f300", False),
        (service.DefineByIdentifierRequest(0xF300, 0x1234, 1, 1), "6c01f300", True),
        (service.DefineByIdentifierRequest(0xF300, 0x1234, 1, 1), "6c01f301", False),
        (service.DefineByMemoryAddressRequest(0xF300, 0x1234, 1), "6c02f300", True),
        (service.DefineByMemoryAddressRequest(0xF300, 0x1234, 1), "6c02f301", False),
    ],
)
def test_response_echo(request_: service.UDSRequest, pdu: str, matches: bool) -> None:
    if matches:
        assert parse_pdu(bytes.fromhex(pdu), request_).pdu.hex() == pdu
    else:
        with pytest.raises(RequestResponseMismatch):
            parse_pdu(bytes.fromhex(pdu), request_)


def test_truncated_dynamically_defined_data_identifier() -> None:
    request = service.ClearDynamicallyDefinedDataIdentifierRequest(0xF300)
    with pytest.raises(MalformedResponse, match="truncated"):
        parse_pdu(bytes.fromhex("6c03f3"), request)

    with pytest.raises(ValueError, match="truncated"):
        service.ClearDynamicallyDefinedDataIdentifierRequest.from_pdu(bytes.fromhex("2c03f3"))
    assert isinstance(service.UDSRequest.parse_dynamic(bytes.fromhex("2c03f3")), service.RawRequest)
