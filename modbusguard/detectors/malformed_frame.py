"""Flags malformed / fuzzed Modbus frames.

Many PLC TCP stacks are minimal embedded implementations that were never
hardened against adversarial input -- truncated frames, bogus length
fields, or unsupported function codes can hang or crash them outright
(a well-documented class of ICS availability incidents). A burst of
malformed frames from one source in a short window looks like fuzzing or a
DoS attempt rather than a flaky client.

MITRE ATT&CK for ICS: T0814 (Denial of Service)
"""
from __future__ import annotations

from collections import defaultdict

from ..alerts import Alert, Severity
from ..events import ModbusEvent

BURST_WINDOW_SECONDS = 5.0
BURST_THRESHOLD = 3


class MalformedFrameDetector:
    name = "malformed_frame"

    def __init__(self, window: float = BURST_WINDOW_SECONDS, threshold: int = BURST_THRESHOLD):
        self.window = window
        self.threshold = threshold

    def analyze(self, events: list[ModbusEvent]) -> list[Alert]:
        by_src: dict[str, list[ModbusEvent]] = defaultdict(list)
        for ev in events:
            if ev.parse_error:
                by_src[ev.src_ip].append(ev)

        alerts = []
        for src_ip, bad_events in by_src.items():
            bad_events.sort(key=lambda e: e.timestamp)
            session = [bad_events[0]]
            for ev in bad_events[1:]:
                if ev.timestamp - session[-1].timestamp <= self.window:
                    session.append(ev)
                else:
                    alerts.extend(self._maybe_alert(src_ip, session))
                    session = [ev]
            alerts.extend(self._maybe_alert(src_ip, session))
        return alerts

    def _maybe_alert(self, src_ip: str, session: list[ModbusEvent]) -> list[Alert]:
        if len(session) < self.threshold:
            return []
        return [
            Alert(
                source=self.name,
                signature="Malformed Modbus frame burst",
                severity=Severity.HIGH,
                message=(
                    f"{src_ip} sent {len(session)} malformed/invalid Modbus frames within "
                    f"{session[-1].timestamp - session[0].timestamp:.2f}s -- consistent with protocol "
                    "fuzzing or an availability attack against the PLC's TCP stack"
                ),
                src_ip=src_ip,
                timestamp=session[0].timestamp,
                mitre_ics=["T0814"],
                evidence={
                    "frame_count": len(session),
                    "sample_errors": [e.parse_error for e in session[:5]],
                },
            )
        ]
