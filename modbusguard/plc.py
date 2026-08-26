"""PlcSimulator: a deliberately-naive Modbus TCP server.

Real-world PLCs overwhelmingly speak Modbus with zero authentication and
minimal input validation -- that's *why* ICS network monitoring exists as a
security discipline instead of "just patch the PLC". This simulator mirrors
that: it executes any well-formed request from any source, and only clamps
values to what's physically representable (0-100% level, boolean coils). It
does not know or care what's "safe" -- that judgment lives entirely in
modbusguard.detectors, watching the wire from the monitor.
"""
from __future__ import annotations

import logging
import socket
import threading

from . import frames as mb
from .process import TankProcess

logger = logging.getLogger("modbusguard.plc")


class PlcSimulator:
    def __init__(self, host: str = "127.0.0.1", port: int = 5020, unit_id: int = 1):
        self.host = host
        self.port = port
        self.unit_id = unit_id
        self.process = TankProcess()
        self._server_sock: socket.socket | None = None
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

    def start(self) -> None:
        self.process.start()
        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind((self.host, self.port))
        self.port = self._server_sock.getsockname()[1]  # resolve port=0 -> actual ephemeral port
        self._server_sock.listen(8)
        accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        accept_thread.start()
        self._threads.append(accept_thread)
        logger.info("PlcSimulator listening on %s:%d", self.host, self.port)

    def stop(self) -> None:
        self._stop.set()
        self.process.stop()
        if self._server_sock:
            try:
                self._server_sock.close()
            except OSError:
                pass

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, addr = self._server_sock.accept()
            except OSError:
                return
            t = threading.Thread(target=self._handle_client, args=(conn, addr), daemon=True)
            t.start()
            self._threads.append(t)

    def _handle_client(self, conn: socket.socket, addr) -> None:
        with conn:
            while not self._stop.is_set():
                try:
                    raw = mb.read_adu(conn)
                except (ConnectionError, OSError, mb.FrameError):
                    return
                try:
                    request = mb.decode(raw, is_request=True)
                except mb.FrameError:
                    continue  # malformed request: real PLC firmware behavior varies; we just drop it
                response = self._process_request(request)
                try:
                    conn.sendall(response)
                except OSError:
                    return

    def _process_request(self, req: mb.ModbusFrame) -> bytes:
        base_fc = req.function_code & 0x7F
        try:
            if base_fc == mb.FC_READ_HOLDING_REGISTERS:
                values = self.process.read_holding_registers(req.address, req.quantity)
                data = bytes([len(values) * 2])
                for v in values:
                    data += v.to_bytes(2, "big")
                return mb.ModbusFrame(req.transaction_id, 0, req.unit_id, base_fc, data).to_bytes()

            if base_fc == mb.FC_READ_COILS:
                values = self.process.read_coils(req.address, req.quantity)
                byte_count = (len(values) + 7) // 8
                packed = 0
                for i, v in enumerate(values):
                    if v:
                        packed |= 1 << i
                data = bytes([byte_count]) + packed.to_bytes(max(byte_count, 1), "little")
                return mb.ModbusFrame(req.transaction_id, 0, req.unit_id, base_fc, data).to_bytes()

            if base_fc == mb.FC_WRITE_SINGLE_COIL:
                self.process.write_coil(req.address, bool(req.values and req.values[0]))
                return mb.encode_write_single(req.transaction_id, req.unit_id, base_fc, req.address, 1 if req.values and req.values[0] else 0)

            if base_fc == mb.FC_WRITE_SINGLE_REGISTER:
                self.process.write_register(req.address, req.values[0] if req.values else 0)
                return mb.encode_write_single(req.transaction_id, req.unit_id, base_fc, req.address, req.values[0] if req.values else 0)

            if base_fc == mb.FC_WRITE_MULTIPLE_REGISTERS:
                for i, v in enumerate(req.values):
                    self.process.write_register(req.address + i, v)
                import struct

                data = struct.pack(">HH", req.address, len(req.values))
                return mb.ModbusFrame(req.transaction_id, 0, req.unit_id, base_fc, data).to_bytes()

            return mb.encode_exception(req.transaction_id, req.unit_id, base_fc, 0x01)  # illegal function
        except Exception:
            logger.exception("PLC failed to service request")
            return mb.encode_exception(req.transaction_id, req.unit_id, base_fc, 0x04)  # server device failure
