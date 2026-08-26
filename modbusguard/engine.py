"""Runs the full detector suite over an accumulated event log."""
from __future__ import annotations

from .alerts import Alert
from .detectors import MalformedFrameDetector, ReplayDetector, UnauthorizedSourceDetector, UnsafeSetpointDetector
from .events import ModbusEvent


class ModbusGuardEngine:
    def __init__(self, authorized_ips: set[str]):
        self.detectors = [
            UnauthorizedSourceDetector(authorized_ips),
            UnsafeSetpointDetector(),
            ReplayDetector(),
            MalformedFrameDetector(),
        ]

    def run(self, events: list[ModbusEvent]) -> list[Alert]:
        alerts: list[Alert] = []
        for detector in self.detectors:
            alerts.extend(detector.analyze(events))
        alerts.sort(key=lambda a: a.timestamp or 0.0)
        return alerts

    @staticmethod
    def summarize(alerts: list[Alert]) -> dict:
        by_severity: dict[str, int] = {}
        by_mitre: dict[str, int] = {}
        for a in alerts:
            by_severity[a.severity.value] = by_severity.get(a.severity.value, 0) + 1
            for t in a.mitre_ics:
                by_mitre[t] = by_mitre.get(t, 0) + 1
        return {"total": len(alerts), "by_severity": by_severity, "by_mitre_technique": by_mitre}
