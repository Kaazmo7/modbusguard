"""InlineMonitor: a bump-in-the-wire Modbus TCP proxy.

Sits between operator/engineering clients and the real PLC. Every frame in
both directions is parsed into a ModbusEvent, appended to a running session
log, and re-scanned through the full detector engine. In "detect" mode
(IDS) frames are always forwarded and alerts are just reported; in
"prevent" mode (IPS) a request that trips a detector is dropped -- the
monitor answers the client with a Modbus exception instead of relaying it
to the PLC, so a malicious command never reaches the physical process.

This mirrors how real OT security appliances (e.g. an industrial firewall
or a passive-tap IDS upgraded to inline) are deployed: never trusting the
PLC itself to defend against its own protocol.
"""
from __future__ import annotations

import logging
import socket
import struct
import threading
import time
from typing import Callable, Optional

from . import frames as mb
from .alerts import Alert
from .engine import ModbusGuardEngine
from .events import ModbusEvent

logger = logging.getLogger("modbusguard.monitor")


class InlineMonitor:
    def __init__(
        self,
        listen_host: str,
        listen_port: int,
        plc_host: str,
        plc_port: int,
        authorized_ips: set[str],
        mode: str = "detect",  # "detect" (IDS) | "prevent" (IPS)
        on_alert: Optional[Callable[[Alert], None]] = None,
        clock: Callable[[], float] = time.time,
    ):
        assert mode in ("detect", "prevent")
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.plc_host = plc_host
        self.plc_port = plc_port
        self.mode = mode
        self.on_alert = on_alert or (lambda a: logger.warning(a.one_line()))
        self.clock = clock

        self.engine = ModbusGuardEngine(authorized_ips)
        self.events: list[ModbusEvent] = []
        self._seen_alert_keys: set[tuple] = set()
        self._lock = threading.Lock()

        self._server_sock: Optional[socket.socket] = None
        self._stop = threading.Event()

    def start(self) -> None:
        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind((self.listen_host, self.listen_port))
        self.listen_port = self._server_sock.getsockname()[1]  # resolve port=0 -> actual ephemeral port
        self._server_sock.listen(8)
        threading.Thread(target=self._accept_loop, daemon=True).start()
        logger.info("InlineMonitor (%s mode) listening on %s:%d -> PLC %s:%d",
                    self.mode, self.listen_host, self.listen_port, self.plc_host, self.plc_port)

    def stop(self) -> None:
        self._stop.set()
        if self._server_sock:
            try:
                self._server_sock.close()
            except OSError:
                pass

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client_conn, client_addr = self._server_sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle_session, args=(client_conn, client_addr), daemon=True).start()

    def _handle_session(self, client_conn: socket.socket, client_addr) -> None:
        try:
            plc_conn = socket.create_connection((self.plc_host, self.plc_port), timeout=5)
        except OSError:
            logger.error("could not reach PLC at %s:%d", self.plc_host, self.plc_port)
            client_conn.close()
            return

        with client_conn, plc_conn:
            client_conn.settimeout(30)
            while not self._stop.is_set():
                try:
                    raw = mb.read_adu(client_conn)
                except (ConnectionError, OSError, mb.FrameError):
                    return

                event, frame_error = self._decode_event(raw, client_addr[0], self.plc_host, "request")
                new_alerts = self._observe(event)

                if frame_error:
                    # never forward a structurally invalid frame to the PLC -- we can't
                    # know what a real embedded stack would do with it, and we can't
                    # safely predict whether it would even send a response back.
                    tx_id = struct.unpack(">H", raw[:2])[0] if len(raw) >= 2 else 0
                    try:
                        client_conn.sendall(mb.encode_exception(tx_id, 1, 0x00, 0x01))
                    except OSError:
                        return
                    continue

                blocked = self.mode == "prevent" and len(new_alerts) > 0
                if blocked:
                    fc = event.frame.function_code if event.frame else 0
                    tx = event.frame.transaction_id if event.frame else 0
                    reply = mb.encode_exception(tx, 1, fc, 0x01)
                    try:
                        client_conn.sendall(reply)
                    except OSError:
                        return
                    continue

                try:
                    plc_conn.sendall(raw)
                    resp_raw = mb.read_adu(plc_conn)
                except (ConnectionError, OSError, mb.FrameError):
                    return

                resp_event, _ = self._decode_event(resp_raw, self.plc_host, client_addr[0], "response")
                self._observe(resp_event)

                try:
                    client_conn.sendall(resp_raw)
                except OSError:
                    return

    def _decode_event(self, raw: bytes, src_ip: str, dst_ip: str, direction: str) -> tuple[ModbusEvent, bool]:
        ts = self.clock()
        try:
            frame = mb.decode(raw, is_request=(direction == "request"))
            return ModbusEvent(ts, src_ip, dst_ip, direction, frame, raw=raw), False
        except mb.FrameError as e:
            return ModbusEvent(ts, src_ip, dst_ip, direction, None, raw=raw, parse_error=str(e)), True

    def _observe(self, event: ModbusEvent) -> list[Alert]:
        with self._lock:
            self.events.append(event)
            all_alerts = self.engine.run(self.events)
            new_alerts = []
            for a in all_alerts:
                # Deliberately excludes `evidence` from the key: burst-style
                # detectors (e.g. malformed_frame) re-derive the same alert with
                # growing counts as more events arrive in an open session, and we
                # want that to update in place rather than re-notify on every tick.
                # The (source, signature, src_ip, timestamp) tuple stays stable
                # across recomputations because every detector anchors `timestamp`
                # to the first event in whatever it's reporting on.
                key = (a.source, a.signature, a.src_ip, a.timestamp)
                if key not in self._seen_alert_keys:
                    self._seen_alert_keys.add(key)
                    new_alerts.append(a)
        for a in new_alerts:
            self.on_alert(a)
        return new_alerts
