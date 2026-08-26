"""A minimal, from-scratch Modbus TCP protocol implementation (MBAP header +
PDU), covering the function codes needed for a coil/holding-register PLC:
read coils, read holding registers, write single coil, write single
register, and write multiple registers.

We hand-roll this instead of depending on a Modbus library so both ends of
the wire -- the PLC simulator and the security monitor -- share one
unambiguous encode/decode path, and so the byte layout is fully visible for
the fuzzing/malformed-frame detector to reason about.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional

# --- function codes ---
FC_READ_COILS = 0x01
FC_READ_HOLDING_REGISTERS = 0x03
FC_WRITE_SINGLE_COIL = 0x05
FC_WRITE_SINGLE_REGISTER = 0x06
FC_WRITE_MULTIPLE_REGISTERS = 0x10
EXCEPTION_BIT = 0x80

FUNCTION_NAMES = {
    FC_READ_COILS: "ReadCoils",
    FC_READ_HOLDING_REGISTERS: "ReadHoldingRegisters",
    FC_WRITE_SINGLE_COIL: "WriteSingleCoil",
    FC_WRITE_SINGLE_REGISTER: "WriteSingleRegister",
    FC_WRITE_MULTIPLE_REGISTERS: "WriteMultipleRegisters",
}

WRITE_FUNCTION_CODES = {FC_WRITE_SINGLE_COIL, FC_WRITE_SINGLE_REGISTER, FC_WRITE_MULTIPLE_REGISTERS}

MBAP_LEN = 7  # transaction(2) + protocol(2) + length(2) + unit(1)


class FrameError(ValueError):
    """Raised for structurally invalid Modbus TCP frames (used by the
    fuzzing/malformed-frame detector as a first-class signal, not just a
    parse failure to discard)."""


@dataclass
class ModbusFrame:
    transaction_id: int
    protocol_id: int
    unit_id: int
    function_code: int
    data: bytes
    is_exception: bool = False
    exception_code: Optional[int] = None

    # decoded convenience fields, populated by decode() where applicable
    address: Optional[int] = None
    quantity: Optional[int] = None
    values: list[int] = field(default_factory=list)

    @property
    def function_name(self) -> str:
        base = self.function_code & 0x7F
        return FUNCTION_NAMES.get(base, f"Unknown(0x{base:02x})")

    @property
    def is_write(self) -> bool:
        return (self.function_code & 0x7F) in WRITE_FUNCTION_CODES

    def to_bytes(self) -> bytes:
        pdu = bytes([self.function_code]) + (
            bytes([self.exception_code]) if self.is_exception and self.exception_code is not None else self.data
        )
        length = len(pdu) + 1  # unit_id byte + pdu
        header = struct.pack(">HHH", self.transaction_id, self.protocol_id, length)
        return header + bytes([self.unit_id]) + pdu


def _decode_data(function_code: int, data: bytes, *, is_request: bool) -> tuple:
    """Best-effort extraction of (address, quantity, values) from a PDU body.
    Never raises -- returns (None, None, []) for anything it doesn't
    recognize, since malformed data is exactly what the fuzz detector wants
    to see, not a hard parser crash."""
    base_fc = function_code & 0x7F
    try:
        if base_fc == FC_WRITE_SINGLE_COIL and len(data) >= 4:
            addr, val = struct.unpack(">HH", data[:4])
            return addr, 1, [1 if val == 0xFF00 else 0]
        if base_fc == FC_WRITE_SINGLE_REGISTER and len(data) >= 4:
            addr, val = struct.unpack(">HH", data[:4])
            return addr, 1, [val]
        if base_fc == FC_WRITE_MULTIPLE_REGISTERS and is_request and len(data) >= 5:
            addr, qty, byte_count = struct.unpack(">HHB", data[:5])
            reg_bytes = data[5 : 5 + byte_count]
            values = list(struct.unpack(f">{byte_count // 2}H", reg_bytes)) if byte_count % 2 == 0 else []
            return addr, qty, values
        if base_fc in (FC_READ_COILS, FC_READ_HOLDING_REGISTERS) and is_request and len(data) >= 4:
            addr, qty = struct.unpack(">HH", data[:4])
            return addr, qty, []
    except struct.error:
        pass
    return None, None, []


def decode(raw: bytes, *, is_request: bool) -> ModbusFrame:
    if len(raw) < MBAP_LEN + 1:
        raise FrameError(f"frame too short: {len(raw)} bytes (need >= {MBAP_LEN + 1})")

    transaction_id, protocol_id, length = struct.unpack(">HHH", raw[:6])
    unit_id = raw[6]
    pdu = raw[7:]

    if protocol_id != 0:
        raise FrameError(f"bad protocol id {protocol_id} (Modbus requires 0)")
    if length != len(raw) - 6:
        raise FrameError(f"MBAP length field says {length} bytes follow, actual is {len(raw) - 6}")
    if len(pdu) < 1:
        raise FrameError("empty PDU (no function code)")

    function_code = pdu[0]
    is_exception = bool(function_code & EXCEPTION_BIT)
    if is_exception:
        exception_code = pdu[1] if len(pdu) > 1 else None
        return ModbusFrame(
            transaction_id, protocol_id, unit_id, function_code, b"", is_exception=True, exception_code=exception_code
        )

    data = pdu[1:]
    address, quantity, values = _decode_data(function_code, data, is_request=is_request)
    return ModbusFrame(
        transaction_id, protocol_id, unit_id, function_code, data, address=address, quantity=quantity, values=values
    )


def encode_read_request(transaction_id: int, unit_id: int, function_code: int, address: int, quantity: int) -> bytes:
    data = struct.pack(">HH", address, quantity)
    return ModbusFrame(transaction_id, 0, unit_id, function_code, data).to_bytes()


def encode_write_single(transaction_id: int, unit_id: int, function_code: int, address: int, value: int) -> bytes:
    coil_value = 0xFF00 if (function_code == FC_WRITE_SINGLE_COIL and value) else value
    data = struct.pack(">HH", address, coil_value)
    return ModbusFrame(transaction_id, 0, unit_id, function_code, data).to_bytes()


def encode_write_multiple_registers(transaction_id: int, unit_id: int, address: int, values: list[int]) -> bytes:
    byte_count = len(values) * 2
    data = struct.pack(">HHB", address, len(values), byte_count) + struct.pack(f">{len(values)}H", *values)
    return ModbusFrame(transaction_id, 0, unit_id, FC_WRITE_MULTIPLE_REGISTERS, data).to_bytes()


def encode_exception(transaction_id: int, unit_id: int, function_code: int, exception_code: int) -> bytes:
    frame = ModbusFrame(
        transaction_id, 0, unit_id, function_code | EXCEPTION_BIT, b"", is_exception=True, exception_code=exception_code
    )
    return frame.to_bytes()


def read_adu(sock) -> bytes:
    """Read exactly one Modbus TCP ADU from a stream socket."""
    header = _recv_exact(sock, 6)
    length = struct.unpack(">H", header[4:6])[0]
    rest = _recv_exact(sock, length)
    return header + rest


def _recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed connection")
        buf += chunk
    return buf
