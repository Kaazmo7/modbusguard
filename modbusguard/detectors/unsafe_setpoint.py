"""Flags writes that push the process into an unsafe configuration --
independent of *who* sent them. Even an authorized engineering workstation
can send a fat-fingered or malicious value; this is the "does the physics
make sense" check that source-allowlisting alone can't provide.

Two patterns are covered:
  - Alarm setpoints pushed outside their safe envelope (e.g. raising the
    high-level alarm to 100 effectively disables overflow protection --
    a real-world pattern from incidents like the 2021 Oldsmar, FL water
    treatment intrusion, where the attacker changed a chemical setpoint).
  - Direct writes to the tank-level register itself, which should only ever
    be produced by the PLC's own sensor loop -- a client writing "telemetry"
    is a classic process-deception move (show the operator a safe reading
    while the real state is anything but).

MITRE ATT&CK for ICS: T0838 (Modify Alarm Settings) for setpoint writes,
T0836 (Modify Parameter) for the telemetry-forgery case.
"""
from __future__ import annotations

from ..alerts import Alert, Severity
from ..events import ModbusEvent
from ..frames import FC_WRITE_MULTIPLE_REGISTERS, FC_WRITE_SINGLE_REGISTER
from ..process import (
    REG_HIGH_SETPOINT,
    REG_LOW_SETPOINT,
    REG_TANK_LEVEL,
    SAFE_HIGH_SETPOINT_RANGE,
    SAFE_LOW_SETPOINT_RANGE,
)

_REGISTER_WRITE_FUNCTIONS = {FC_WRITE_SINGLE_REGISTER, FC_WRITE_MULTIPLE_REGISTERS}


class UnsafeSetpointDetector:
    name = "unsafe_setpoint"

    def analyze(self, events: list[ModbusEvent]) -> list[Alert]:
        alerts = []
        for ev in events:
            if ev.direction != "request" or ev.frame is None or ev.address is None:
                continue
            # Coil address 0 and holding-register address 0 are different address
            # spaces that happen to share a number -- only register-write function
            # codes can possibly touch REG_TANK_LEVEL / REG_*_SETPOINT.
            if (ev.frame.function_code & 0x7F) not in _REGISTER_WRITE_FUNCTIONS:
                continue

            if ev.address == REG_HIGH_SETPOINT and ev.values:
                lo, hi = SAFE_HIGH_SETPOINT_RANGE
                if not (lo <= ev.values[0] <= hi):
                    alerts.append(self._setpoint_alert(ev, "high-level alarm", ev.values[0], lo, hi))

            if ev.address == REG_LOW_SETPOINT and ev.values:
                lo, hi = SAFE_LOW_SETPOINT_RANGE
                if not (lo <= ev.values[0] <= hi):
                    alerts.append(self._setpoint_alert(ev, "low-level alarm", ev.values[0], lo, hi))

            if ev.address == REG_TANK_LEVEL:
                alerts.append(
                    Alert(
                        source=self.name,
                        signature="Sensor telemetry forgery",
                        severity=Severity.CRITICAL,
                        message=(
                            f"{ev.src_ip} directly wrote the tank-level register (normally PLC-owned "
                            f"sensor telemetry) to {ev.values[0] if ev.values else '?'} -- operators would "
                            "see a fabricated level while the real process state diverges"
                        ),
                        src_ip=ev.src_ip,
                        dst_ip=ev.dst_ip,
                        unit_id=ev.frame.unit_id,
                        function_code=ev.frame.function_code,
                        mitre_ics=["T0836"],
                        timestamp=ev.timestamp,
                        evidence={"address": ev.address, "written_value": ev.values[0] if ev.values else None},
                    )
                )
        return alerts

    def _setpoint_alert(self, ev: ModbusEvent, label: str, value: int, lo: int, hi: int) -> Alert:
        return Alert(
            source=self.name,
            signature="Unsafe alarm setpoint",
            severity=Severity.CRITICAL,
            message=(
                f"{ev.src_ip} set the {label} setpoint to {value}, outside the safe range "
                f"[{lo}, {hi}] -- this can mask a genuine overflow/underflow condition from operators"
            ),
            src_ip=ev.src_ip,
            dst_ip=ev.dst_ip,
            unit_id=ev.frame.unit_id,
            function_code=ev.frame.function_code,
            mitre_ics=["T0838"],
            timestamp=ev.timestamp,
            evidence={"setpoint": label, "written_value": value, "safe_range": [lo, hi]},
        )
