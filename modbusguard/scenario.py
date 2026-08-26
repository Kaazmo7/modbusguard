"""Scripted traffic generators used by both the `demo` CLI command and the
end-to-end test suite. Each function opens a real TCP socket (optionally
bound to a specific loopback source address, to simulate a distinct host)
and speaks real Modbus TCP frames -- nothing here is mocked.
"""
from __future__ import annotations

import socket
import time

from . import frames as mb
from .process import REG_HIGH_SETPOINT, REG_LOW_SETPOINT, REG_TANK_LEVEL, COIL_INLET_PUMP


def _connect(dst_host: str, dst_port: int, src_ip: str | None) -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if src_ip:
        s.bind((src_ip, 0))
    s.connect((dst_host, dst_port))
    return s


def legitimate_operator_session(host: str, port: int, src_ip: str = "127.0.0.2") -> None:
    """A normal engineer: reads status, nudges the pump on, reads again."""
    with _connect(host, port, src_ip) as s:
        s.sendall(mb.encode_read_request(1, 1, mb.FC_READ_HOLDING_REGISTERS, REG_TANK_LEVEL, 3))
        mb.read_adu(s)
        s.sendall(mb.encode_write_single(2, 1, mb.FC_WRITE_SINGLE_COIL, COIL_INLET_PUMP, 1))
        mb.read_adu(s)
        time.sleep(0.1)
        s.sendall(mb.encode_read_request(3, 1, mb.FC_READ_COILS, 0, 3))
        mb.read_adu(s)


def unauthorized_write_attack(host: str, port: int, src_ip: str = "127.0.0.66") -> None:
    """An unrecognized host on the network directly toggles the inlet pump."""
    with _connect(host, port, src_ip) as s:
        s.sendall(mb.encode_write_single(1, 1, mb.FC_WRITE_SINGLE_COIL, COIL_INLET_PUMP, 1))
        mb.read_adu(s)


def unsafe_setpoint_attack(host: str, port: int, src_ip: str = "127.0.0.66") -> None:
    """Push the high-level alarm setpoint to 100 -- silently disables overflow
    protection, echoing real incidents like the 2021 Oldsmar water-treatment
    intrusion where a chemical setpoint was remotely altered."""
    with _connect(host, port, src_ip) as s:
        s.sendall(mb.encode_write_single(1, 1, mb.FC_WRITE_SINGLE_REGISTER, REG_HIGH_SETPOINT, 100))
        mb.read_adu(s)
        s.sendall(mb.encode_write_single(2, 1, mb.FC_WRITE_SINGLE_REGISTER, REG_LOW_SETPOINT, 0))
        mb.read_adu(s)


def telemetry_forgery_attack(host: str, port: int, src_ip: str = "127.0.0.66") -> None:
    """Directly overwrite the tank-level register the PLC's own sensor loop
    owns -- operators would see a fabricated 'safe' reading."""
    with _connect(host, port, src_ip) as s:
        s.sendall(mb.encode_write_single(1, 1, mb.FC_WRITE_SINGLE_REGISTER, REG_TANK_LEVEL, 50))
        mb.read_adu(s)


def replay_attack(host: str, port: int, src_ip: str = "127.0.0.66") -> None:
    """Send the same write frame (identical transaction ID + payload) twice
    in one session, as if a captured frame were being resent."""
    with _connect(host, port, src_ip) as s:
        raw = mb.encode_write_single(7, 1, mb.FC_WRITE_SINGLE_COIL, COIL_INLET_PUMP, 1)
        s.sendall(raw)
        mb.read_adu(s)
        time.sleep(0.05)
        s.sendall(raw)  # identical bytes, identical (reused) transaction id
        mb.read_adu(s)


def fuzz_attack(host: str, port: int, src_ip: str = "127.0.0.66", frame_count: int = 4) -> None:
    """Send a burst of structurally invalid Modbus TCP frames."""
    with _connect(host, port, src_ip) as s:
        for i in range(frame_count):
            # a well-framed ADU (so the proxy's byte-accounting stays in sync)
            # but with a nonzero protocol id, which decode() rejects
            import struct

            bad = struct.pack(">HHH", 100 + i, 0xBEEF, 2) + bytes([1, 0x03])
            s.sendall(bad)
            try:
                mb.read_adu(s)
            except (ConnectionError, OSError):
                return
            time.sleep(0.05)
