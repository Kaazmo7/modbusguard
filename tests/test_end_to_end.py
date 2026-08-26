"""Full-stack tests: a real PlcSimulator + a real InlineMonitor talking over
real TCP sockets on loopback, driven by the same scenario scripts the `demo`
CLI command uses. No mocks -- if these pass, the demo works."""
import time

import pytest

from modbusguard import scenario
from modbusguard.alerts import Alert
from modbusguard.monitor import InlineMonitor
from modbusguard.plc import PlcSimulator

AUTHORIZED_IP = "127.0.0.2"


@pytest.fixture
def stack():
    plc = PlcSimulator(host="127.0.0.1", port=0)
    plc.start()
    time.sleep(0.1)

    collected: list[Alert] = []
    monitor = InlineMonitor(
        listen_host="127.0.0.1",
        listen_port=0,
        plc_host="127.0.0.1",
        plc_port=plc.port,
        authorized_ips={AUTHORIZED_IP},
        mode="detect",
        on_alert=collected.append,
    )
    monitor.start()
    time.sleep(0.1)

    yield plc, monitor, collected

    monitor.stop()
    plc.stop()


def test_legitimate_session_raises_no_alerts(stack):
    plc, monitor, collected = stack
    scenario.legitimate_operator_session("127.0.0.1", monitor.listen_port, src_ip=AUTHORIZED_IP)
    time.sleep(0.1)
    assert collected == []
    # and the write actually took effect on the real process
    assert plc.process.coils[0] is True  # COIL_INLET_PUMP


def test_unauthorized_write_is_flagged_and_still_reaches_plc_in_detect_mode(stack):
    plc, monitor, collected = stack
    scenario.unauthorized_write_attack("127.0.0.1", monitor.listen_port, src_ip="127.0.0.66")
    time.sleep(0.1)
    assert any(a.source == "unauthorized_source" for a in collected)
    assert plc.process.coils[0] is True  # detect mode doesn't block


def test_unsafe_setpoint_attack_flagged(stack):
    plc, monitor, collected = stack
    scenario.unsafe_setpoint_attack("127.0.0.1", monitor.listen_port, src_ip="127.0.0.77")
    time.sleep(0.1)
    signatures = {a.signature for a in collected}
    assert "Unsafe alarm setpoint" in signatures
    assert plc.process.holding_registers[1] == 100  # applied -- PLC has no native validation


def test_telemetry_forgery_flagged(stack):
    plc, monitor, collected = stack
    scenario.telemetry_forgery_attack("127.0.0.1", monitor.listen_port, src_ip="127.0.0.78")
    time.sleep(0.1)
    assert any(a.signature == "Sensor telemetry forgery" for a in collected)


def test_replay_attack_flagged(stack):
    plc, monitor, collected = stack
    scenario.replay_attack("127.0.0.1", monitor.listen_port, src_ip="127.0.0.88")
    time.sleep(0.1)
    assert any(a.source == "replay" for a in collected)


def test_fuzz_attack_flagged_and_never_reaches_plc(stack):
    plc, monitor, collected = stack
    before = dict(plc.process.holding_registers)
    scenario.fuzz_attack("127.0.0.1", monitor.listen_port, src_ip="127.0.0.99", frame_count=4)
    time.sleep(0.1)
    assert any(a.source == "malformed_frame" for a in collected)
    # malformed frames are never forwarded -- process state must be untouched
    assert plc.process.holding_registers == before


def test_prevent_mode_blocks_unauthorized_write_before_it_reaches_plc():
    plc = PlcSimulator(host="127.0.0.1", port=0)
    plc.start()
    time.sleep(0.1)
    collected: list[Alert] = []
    monitor = InlineMonitor(
        listen_host="127.0.0.1",
        listen_port=0,
        plc_host="127.0.0.1",
        plc_port=plc.port,
        authorized_ips={AUTHORIZED_IP},
        mode="prevent",
        on_alert=collected.append,
    )
    monitor.start()
    time.sleep(0.1)
    try:
        assert plc.process.coils[0] is False
        scenario.unauthorized_write_attack("127.0.0.1", monitor.listen_port, src_ip="127.0.0.66")
        time.sleep(0.1)
        assert any(a.source == "unauthorized_source" for a in collected)
        assert plc.process.coils[0] is False  # blocked -- never reached the PLC
    finally:
        monitor.stop()
        plc.stop()


def test_full_demo_scenario_trips_every_detector(stack):
    plc, monitor, collected = stack
    scenario.legitimate_operator_session("127.0.0.1", monitor.listen_port, src_ip="127.0.0.2")
    scenario.unauthorized_write_attack("127.0.0.1", monitor.listen_port, src_ip="127.0.0.66")
    scenario.unsafe_setpoint_attack("127.0.0.1", monitor.listen_port, src_ip="127.0.0.77")
    scenario.telemetry_forgery_attack("127.0.0.1", monitor.listen_port, src_ip="127.0.0.78")
    scenario.replay_attack("127.0.0.1", monitor.listen_port, src_ip="127.0.0.88")
    scenario.fuzz_attack("127.0.0.1", monitor.listen_port, src_ip="127.0.0.99")
    time.sleep(0.2)

    sources = {a.source for a in collected}
    assert sources == {"unauthorized_source", "unsafe_setpoint", "replay", "malformed_frame"}

    # the one legitimate write (from the authorized engineer) is never flagged
    assert all(a.src_ip != "127.0.0.2" for a in collected)
