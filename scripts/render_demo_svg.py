#!/usr/bin/env python3
"""Render docs/demo-alerts.svg -- a terminal-style snapshot of `modbusguard
demo` catching a legitimate session plus all five attack scenarios."""
import pathlib
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from rich.console import Console  # noqa: E402

from modbusguard import scenario  # noqa: E402
from modbusguard.__main__ import _print_table  # noqa: E402
from modbusguard.alerts import Alert  # noqa: E402
from modbusguard.monitor import InlineMonitor  # noqa: E402
from modbusguard.plc import PlcSimulator  # noqa: E402

if __name__ == "__main__":
    plc = PlcSimulator(host="127.0.0.1", port=0)
    plc.start()
    time.sleep(0.2)

    collected: list[Alert] = []
    monitor = InlineMonitor(
        listen_host="127.0.0.1",
        listen_port=0,
        plc_host="127.0.0.1",
        plc_port=plc.port,
        authorized_ips={"127.0.0.2"},
        mode="detect",
        on_alert=collected.append,
    )
    monitor.start()
    time.sleep(0.2)

    host, port = "127.0.0.1", monitor.listen_port
    scenario.legitimate_operator_session(host, port, src_ip="127.0.0.2")
    scenario.unauthorized_write_attack(host, port, src_ip="127.0.0.66")
    scenario.unsafe_setpoint_attack(host, port, src_ip="127.0.0.77")
    scenario.telemetry_forgery_attack(host, port, src_ip="127.0.0.78")
    scenario.replay_attack(host, port, src_ip="127.0.0.88")
    scenario.fuzz_attack(host, port, src_ip="127.0.0.99")
    time.sleep(0.3)

    monitor.stop()
    plc.stop()

    alerts = sorted(collected, key=lambda a: a.timestamp or 0.0)
    console = Console(record=True, width=150)
    _print_table(alerts, len(monitor.events), console=console)

    out = ROOT / "docs" / "demo-alerts.svg"
    console.save_svg(str(out), title="modbusguard demo")
    print(f"wrote {out} ({len(alerts)} alerts)")
