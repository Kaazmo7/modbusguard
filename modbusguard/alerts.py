"""Alert model shared by every ModbusGuard detector."""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Optional


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Alert:
    source: str
    signature: str
    severity: Severity
    message: str
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    unit_id: Optional[int] = None
    function_code: Optional[int] = None
    mitre_ics: list[str] = field(default_factory=list)
    timestamp: Optional[float] = None
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), default=str)

    def one_line(self) -> str:
        where = f"{self.src_ip or '?'} -> {self.dst_ip or '?'}"
        mitre = f" [{','.join(self.mitre_ics)}]" if self.mitre_ics else ""
        return f"[{self.severity.value.upper():8}] {self.signature}{mitre}: {self.message} ({where})"
