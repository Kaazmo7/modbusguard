"""Normalized view of one observed Modbus transaction, analogous to
NetSentry's PacketRecord: everything downstream (detectors) works off this
flat shape instead of touching sockets or raw bytes directly."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .frames import ModbusFrame


@dataclass
class ModbusEvent:
    timestamp: float
    src_ip: str
    dst_ip: str
    direction: str  # "request" | "response"
    frame: Optional[ModbusFrame]
    raw: bytes = b""
    parse_error: Optional[str] = None

    @property
    def function_code(self) -> Optional[int]:
        return self.frame.function_code if self.frame else None

    @property
    def is_write(self) -> bool:
        return bool(self.frame) and self.frame.is_write

    @property
    def address(self) -> Optional[int]:
        return self.frame.address if self.frame else None

    @property
    def values(self) -> list[int]:
        return self.frame.values if self.frame else []
