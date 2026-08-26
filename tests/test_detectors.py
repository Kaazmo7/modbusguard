from modbusguard import frames as mb
from modbusguard.detectors import (
    MalformedFrameDetector,
    ReplayDetector,
    UnauthorizedSourceDetector,
    UnsafeSetpointDetector,
)
from modbusguard.events import ModbusEvent
from modbusguard.process import COIL_INLET_PUMP, REG_HIGH_SETPOINT, REG_LOW_SETPOINT, REG_TANK_LEVEL


def _write_reg_event(t, src, addr, value, tx=1):
    frame = mb.decode(mb.encode_write_single(tx, 1, mb.FC_WRITE_SINGLE_REGISTER, addr, value), is_request=True)
    return ModbusEvent(t, src, "10.0.0.5", "request", frame)


def _write_coil_event(t, src, addr, value, tx=1):
    frame = mb.decode(mb.encode_write_single(tx, 1, mb.FC_WRITE_SINGLE_COIL, addr, value), is_request=True)
    return ModbusEvent(t, src, "10.0.0.5", "request", frame)


# --- UnauthorizedSourceDetector -------------------------------------------


def test_flags_write_from_unlisted_ip():
    events = [_write_coil_event(0.0, "10.0.0.99", COIL_INLET_PUMP, 1)]
    alerts = UnauthorizedSourceDetector(authorized_ips={"10.0.0.2"}).analyze(events)
    assert len(alerts) == 1
    assert "T0855" in alerts[0].mitre_ics


def test_allows_write_from_listed_ip():
    events = [_write_coil_event(0.0, "10.0.0.2", COIL_INLET_PUMP, 1)]
    alerts = UnauthorizedSourceDetector(authorized_ips={"10.0.0.2"}).analyze(events)
    assert alerts == []


def test_ignores_reads_regardless_of_source():
    frame = mb.decode(mb.encode_read_request(1, 1, mb.FC_READ_HOLDING_REGISTERS, 0, 1), is_request=True)
    events = [ModbusEvent(0.0, "10.0.0.99", "10.0.0.5", "request", frame)]
    alerts = UnauthorizedSourceDetector(authorized_ips={"10.0.0.2"}).analyze(events)
    assert alerts == []


# --- UnsafeSetpointDetector -------------------------------------------


def test_flags_high_setpoint_outside_safe_range():
    events = [_write_reg_event(0.0, "10.0.0.2", REG_HIGH_SETPOINT, 100)]
    alerts = UnsafeSetpointDetector().analyze(events)
    assert len(alerts) == 1
    assert alerts[0].signature == "Unsafe alarm setpoint"
    assert "T0838" in alerts[0].mitre_ics


def test_allows_setpoint_inside_safe_range():
    events = [_write_reg_event(0.0, "10.0.0.2", REG_HIGH_SETPOINT, 90)]
    alerts = UnsafeSetpointDetector().analyze(events)
    assert alerts == []


def test_flags_direct_write_to_telemetry_register():
    events = [_write_reg_event(0.0, "10.0.0.99", REG_TANK_LEVEL, 50)]
    alerts = UnsafeSetpointDetector().analyze(events)
    assert len(alerts) == 1
    assert alerts[0].signature == "Sensor telemetry forgery"
    assert "T0836" in alerts[0].mitre_ics


def test_coil_write_to_address_zero_is_not_telemetry_forgery():
    """Regression test: coil address 0 (the inlet pump) and holding-register
    address 0 (tank level) are different Modbus address spaces that happen
    to share a number. A normal pump toggle must never be misread as a
    telemetry-forgery write to the level register."""
    events = [_write_coil_event(0.0, "10.0.0.2", COIL_INLET_PUMP, 1)]
    alerts = UnsafeSetpointDetector().analyze(events)
    assert alerts == []


# --- ReplayDetector -------------------------------------------


def test_flags_reused_transaction_id_with_identical_payload():
    events = [
        _write_coil_event(0.0, "10.0.0.99", COIL_INLET_PUMP, 1, tx=7),
        _write_coil_event(1.0, "10.0.0.99", COIL_INLET_PUMP, 1, tx=7),
    ]
    alerts = ReplayDetector().analyze(events)
    assert len(alerts) == 1
    assert alerts[0].evidence["exact_match"] is True
    assert "T0855" in alerts[0].mitre_ics


def test_flags_reused_transaction_id_with_different_payload_at_lower_confidence():
    events = [
        _write_reg_event(0.0, "10.0.0.99", REG_HIGH_SETPOINT, 90, tx=7),
        _write_reg_event(1.0, "10.0.0.99", REG_LOW_SETPOINT, 5, tx=7),
    ]
    alerts = ReplayDetector().analyze(events)
    assert len(alerts) == 1
    assert alerts[0].evidence["exact_match"] is False
    assert alerts[0].severity.value == "medium"


def test_incrementing_transaction_ids_never_alert():
    events = [_write_coil_event(float(i), "10.0.0.2", COIL_INLET_PUMP, 1, tx=i) for i in range(1, 10)]
    alerts = ReplayDetector().analyze(events)
    assert alerts == []


# --- MalformedFrameDetector -------------------------------------------


def test_flags_burst_of_malformed_frames():
    events = [
        ModbusEvent(t, "10.0.0.99", "10.0.0.5", "request", None, parse_error="bad protocol id")
        for t in [0.0, 0.5, 1.0, 1.5]
    ]
    alerts = MalformedFrameDetector().analyze(events)
    assert len(alerts) == 1
    assert alerts[0].evidence["frame_count"] == 4
    assert "T0814" in alerts[0].mitre_ics


def test_single_malformed_frame_is_not_a_burst():
    events = [ModbusEvent(0.0, "10.0.0.99", "10.0.0.5", "request", None, parse_error="bad protocol id")]
    alerts = MalformedFrameDetector().analyze(events)
    assert alerts == []


def test_widely_spaced_malformed_frames_do_not_merge_into_one_burst():
    events = [
        ModbusEvent(t, "10.0.0.99", "10.0.0.5", "request", None, parse_error="bad protocol id")
        for t in [0.0, 100.0, 200.0]
    ]
    alerts = MalformedFrameDetector(window=5.0, threshold=3).analyze(events)
    assert alerts == []
