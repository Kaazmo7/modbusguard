import pytest

from modbusguard import frames as mb


def test_round_trips_write_single_register():
    raw = mb.encode_write_single(5, 1, mb.FC_WRITE_SINGLE_REGISTER, 3, 42)
    frame = mb.decode(raw, is_request=True)
    assert frame.transaction_id == 5
    assert frame.unit_id == 1
    assert frame.function_code == mb.FC_WRITE_SINGLE_REGISTER
    assert frame.address == 3
    assert frame.values == [42]
    assert frame.is_write is True


def test_round_trips_write_single_coil_on_off():
    on = mb.decode(mb.encode_write_single(1, 1, mb.FC_WRITE_SINGLE_COIL, 0, 1), is_request=True)
    off = mb.decode(mb.encode_write_single(2, 1, mb.FC_WRITE_SINGLE_COIL, 0, 0), is_request=True)
    assert on.values == [1]
    assert off.values == [0]


def test_round_trips_write_multiple_registers():
    raw = mb.encode_write_multiple_registers(9, 1, 10, [1, 2, 3])
    frame = mb.decode(raw, is_request=True)
    assert frame.address == 10
    assert frame.quantity == 3
    assert frame.values == [1, 2, 3]


def test_round_trips_read_request():
    raw = mb.encode_read_request(1, 1, mb.FC_READ_HOLDING_REGISTERS, 0, 3)
    frame = mb.decode(raw, is_request=True)
    assert frame.address == 0
    assert frame.quantity == 3
    assert frame.is_write is False


def test_rejects_nonzero_protocol_id():
    import struct

    bad = struct.pack(">HHH", 1, 0xBEEF, 2) + bytes([1, 0x03])
    with pytest.raises(mb.FrameError, match="protocol id"):
        mb.decode(bad, is_request=True)


def test_rejects_length_mismatch():
    import struct

    # claims 10 bytes follow but only 2 are actually present
    bad = struct.pack(">HHH", 1, 0, 10) + bytes([1, 0x03])
    with pytest.raises(mb.FrameError, match="length"):
        mb.decode(bad, is_request=True)


def test_rejects_frame_too_short_to_hold_a_function_code():
    import struct

    bad = struct.pack(">HHH", 1, 0, 1) + bytes([1])  # unit id only, no function code
    with pytest.raises(mb.FrameError, match="too short"):
        mb.decode(bad, is_request=True)


def test_exception_frame_round_trip():
    raw = mb.encode_exception(4, 1, mb.FC_READ_COILS, 0x02)
    frame = mb.decode(raw, is_request=False)
    assert frame.is_exception is True
    assert frame.exception_code == 0x02
    assert frame.function_name == "ReadCoils"


def test_read_adu_reads_exactly_one_frame_from_a_stream():
    import io
    import socket

    a, b = socket.socketpair()
    try:
        raw1 = mb.encode_read_request(1, 1, mb.FC_READ_HOLDING_REGISTERS, 0, 1)
        raw2 = mb.encode_write_single(2, 1, mb.FC_WRITE_SINGLE_COIL, 0, 1)
        a.sendall(raw1 + raw2)  # two frames back-to-back in one TCP write
        first = mb.read_adu(b)
        second = mb.read_adu(b)
        assert first == raw1
        assert second == raw2
    finally:
        a.close()
        b.close()
