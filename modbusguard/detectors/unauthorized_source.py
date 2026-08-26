"""Flags any write command from a source IP that isn't on the engineering
workstation allowlist. Modbus has no built-in authentication, so on a real
OT network this allowlist check is one of the few practical controls
available short of network segmentation.

MITRE ATT&CK for ICS: T0855 (Unauthorized Command Message)
"""
from __future__ import annotations

from ..alerts import Alert, Severity
from ..events import ModbusEvent


class UnauthorizedSourceDetector:
    name = "unauthorized_source"

    def __init__(self, authorized_ips: set[str]):
        self.authorized_ips = set(authorized_ips)

    def analyze(self, events: list[ModbusEvent]) -> list[Alert]:
        alerts = []
        for ev in events:
            if ev.direction != "request" or ev.frame is None or not ev.is_write:
                continue
            if ev.src_ip in self.authorized_ips:
                continue
            alerts.append(
                Alert(
                    source=self.name,
                    signature="Unauthorized write command",
                    severity=Severity.CRITICAL,
                    message=(
                        f"{ev.src_ip} (not an authorized engineering workstation) issued a "
                        f"{ev.frame.function_name} to address {ev.address}"
                    ),
                    src_ip=ev.src_ip,
                    dst_ip=ev.dst_ip,
                    unit_id=ev.frame.unit_id,
                    function_code=ev.frame.function_code,
                    mitre_ics=["T0855"],
                    timestamp=ev.timestamp,
                    evidence={
                        "function": ev.frame.function_name,
                        "address": ev.address,
                        "values": ev.values,
                        "authorized_ips": sorted(self.authorized_ips),
                    },
                )
            )
        return alerts
