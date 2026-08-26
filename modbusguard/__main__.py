"""CLI entrypoint.

    python -m modbusguard demo                 # self-contained end-to-end demo
    python -m modbusguard serve-plc             # run just the PLC simulator
    python -m modbusguard serve-monitor          # run just the inline monitor
"""
from __future__ import annotations

import argparse
import json
import sys
import time

from . import scenario
from .alerts import Alert
from .engine import ModbusGuardEngine
from .monitor import InlineMonitor
from .plc import PlcSimulator

DEFAULT_PLC_PORT = 5020
DEFAULT_MONITOR_PORT = 5021
AUTHORIZED_ENGINEER_IP = "127.0.0.2"


def _print_table(alerts: list[Alert], event_count: int, console=None) -> None:
    try:
        from rich.console import Console
        from rich.table import Table
    except ImportError:
        for a in alerts:
            print(a.one_line())
        return

    console = console or Console()
    table = Table(title=f"ModbusGuard -- {len(alerts)} alert(s) across {event_count} observed transaction(s)")
    table.add_column("Severity", style="bold")
    table.add_column("Signature")
    table.add_column("Source")
    table.add_column("ATT&CK for ICS")
    table.add_column("Detail", overflow="fold")

    style = {"low": "dim", "medium": "yellow", "high": "red", "critical": "bold red"}
    for a in alerts:
        where = f"{a.src_ip or '?'} -> {a.dst_ip or '?'}"
        table.add_row(
            f"[{style.get(a.severity.value, '')}]{a.severity.value.upper()}[/]",
            a.signature,
            where,
            ",".join(a.mitre_ics) or "-",
            a.message,
        )
    console.print(table)


def cmd_demo(args: argparse.Namespace) -> int:
    plc = PlcSimulator(host="127.0.0.1", port=args.plc_port)
    plc.start()
    time.sleep(0.2)

    collected: list[Alert] = []
    monitor = InlineMonitor(
        listen_host="127.0.0.1",
        listen_port=args.monitor_port,
        plc_host="127.0.0.1",
        plc_port=args.plc_port,
        authorized_ips={AUTHORIZED_ENGINEER_IP},
        mode=args.mode,
        on_alert=collected.append,
    )
    monitor.start()
    time.sleep(0.2)

    host, port = "127.0.0.1", args.monitor_port
    print(f"-- legitimate operator session (127.0.0.2, authorized) --", file=sys.stderr)
    scenario.legitimate_operator_session(host, port, src_ip="127.0.0.2")

    print(f"-- attack: unauthorized write from 127.0.0.66 --", file=sys.stderr)
    scenario.unauthorized_write_attack(host, port, src_ip="127.0.0.66")

    print(f"-- attack: unsafe alarm setpoint tampering from 127.0.0.77 --", file=sys.stderr)
    scenario.unsafe_setpoint_attack(host, port, src_ip="127.0.0.77")

    print(f"-- attack: sensor telemetry forgery from 127.0.0.78 --", file=sys.stderr)
    scenario.telemetry_forgery_attack(host, port, src_ip="127.0.0.78")

    print(f"-- attack: replayed command from 127.0.0.88 --", file=sys.stderr)
    scenario.replay_attack(host, port, src_ip="127.0.0.88")

    print(f"-- attack: malformed-frame fuzzing from 127.0.0.99 --", file=sys.stderr)
    scenario.fuzz_attack(host, port, src_ip="127.0.0.99")

    time.sleep(0.3)
    monitor.stop()
    plc.stop()

    alerts = sorted(collected, key=lambda a: a.timestamp or 0.0)
    if args.json:
        for a in alerts:
            print(a.to_json())
    else:
        _print_table(alerts, len(monitor.events))
        summary = ModbusGuardEngine.summarize(alerts)
        print(f"\n{summary['total']} alert(s) from {len(monitor.events)} observed transaction(s).", file=sys.stderr)
        if summary["by_mitre_technique"]:
            techniques = ", ".join(f"{k}x{v}" for k, v in sorted(summary["by_mitre_technique"].items()))
            print(f"MITRE ATT&CK for ICS techniques observed: {techniques}", file=sys.stderr)

    return 1 if alerts else 0


def cmd_serve_plc(args: argparse.Namespace) -> int:
    plc = PlcSimulator(host=args.host, port=args.port)
    plc.start()
    print(f"PlcSimulator running on {args.host}:{args.port} (Ctrl+C to stop)", file=sys.stderr)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    plc.stop()
    return 0


def cmd_serve_monitor(args: argparse.Namespace) -> int:
    authorized = set(args.authorized.split(",")) if args.authorized else {AUTHORIZED_ENGINEER_IP}
    monitor = InlineMonitor(
        listen_host=args.host,
        listen_port=args.port,
        plc_host=args.plc_host,
        plc_port=args.plc_port,
        authorized_ips=authorized,
        mode=args.mode,
    )
    monitor.start()
    print(
        f"InlineMonitor ({args.mode} mode) on {args.host}:{args.port} -> PLC {args.plc_host}:{args.plc_port} "
        f"(Ctrl+C to stop)",
        file=sys.stderr,
    )
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    monitor.stop()
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="modbusguard", description="ICS/OT Modbus TCP security toolkit.")
    sub = p.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="run PLC + monitor + one legitimate session + every attack scenario")
    demo.add_argument("--mode", choices=["detect", "prevent"], default="detect")
    demo.add_argument("--plc-port", type=int, default=DEFAULT_PLC_PORT)
    demo.add_argument("--monitor-port", type=int, default=DEFAULT_MONITOR_PORT)
    demo.add_argument("--json", action="store_true")
    demo.set_defaults(func=cmd_demo)

    serve_plc = sub.add_parser("serve-plc", help="run just the PLC simulator")
    serve_plc.add_argument("--host", default="127.0.0.1")
    serve_plc.add_argument("--port", type=int, default=DEFAULT_PLC_PORT)
    serve_plc.set_defaults(func=cmd_serve_plc)

    serve_monitor = sub.add_parser("serve-monitor", help="run just the inline monitor")
    serve_monitor.add_argument("--host", default="127.0.0.1")
    serve_monitor.add_argument("--port", type=int, default=DEFAULT_MONITOR_PORT)
    serve_monitor.add_argument("--plc-host", default="127.0.0.1")
    serve_monitor.add_argument("--plc-port", type=int, default=DEFAULT_PLC_PORT)
    serve_monitor.add_argument("--mode", choices=["detect", "prevent"], default="detect")
    serve_monitor.add_argument("--authorized", default=AUTHORIZED_ENGINEER_IP, help="comma-separated allowlisted IPs")
    serve_monitor.set_defaults(func=cmd_serve_monitor)

    return p


def main(argv=None) -> int:
    args = build_arg_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
