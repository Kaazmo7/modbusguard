"""Flags replayed Modbus requests.

A legitimate Modbus TCP client increments its transaction ID monotonically
for the life of a session -- it never reuses one. An adversary who captured
a legitimate "open valve" or "start pump" frame off the wire and resends it
later (a classic ICS attack when encryption/authentication is absent, which
is the Modbus norm) will typically resend the exact bytes, transaction ID
included. Seeing a transaction ID come back with the same function/address/
value payload is a strong replay signature; seeing it come back with a
*different* payload is still a protocol violation worth flagging, just with
lower confidence.

MITRE ATT&CK for ICS: T0855 (Unauthorized Command Message) -- a replayed
command is, from the PLC's perspective, exactly that.
"""
from __future__ import annotations

from collections import defaultdict

from ..alerts import Alert, Severity
from ..events import ModbusEvent


class ReplayDetector:
    name = "replay"

    def analyze(self, events: list[ModbusEvent]) -> list[Alert]:
        # (src_ip, dst_ip, unit_id) -> {transaction_id: (function_code, address, tuple(values))}
        seen: dict[tuple, dict[int, tuple]] = defaultdict(dict)
        alerts = []

        for ev in events:
            if ev.direction != "request" or ev.frame is None or not ev.is_write:
                continue
            session = (ev.src_ip, ev.dst_ip, ev.frame.unit_id)
            signature = (ev.frame.function_code, ev.address, tuple(ev.values))
            prior = seen[session].get(ev.frame.transaction_id)

            if prior is not None:
                exact = prior == signature
                alerts.append(
                    Alert(
                        source=self.name,
                        signature="Replayed Modbus command" if exact else "Reused transaction ID",
                        severity=Severity.HIGH if exact else Severity.MEDIUM,
                        message=(
                            f"{ev.src_ip} reused transaction ID {ev.frame.transaction_id} against "
                            f"{ev.dst_ip} with {'identical' if exact else 'different'} contents -- "
                            + ("consistent with a captured-and-resent command" if exact else "a compliant client would never do this")
                        ),
                        src_ip=ev.src_ip,
                        dst_ip=ev.dst_ip,
                        unit_id=ev.frame.unit_id,
                        function_code=ev.frame.function_code,
                        mitre_ics=["T0855"],
                        timestamp=ev.timestamp,
                        evidence={
                            "transaction_id": ev.frame.transaction_id,
                            "original_payload": prior,
                            "replay_payload": signature,
                            "exact_match": exact,
                        },
                    )
                )
            seen[session][ev.frame.transaction_id] = signature

        return alerts
