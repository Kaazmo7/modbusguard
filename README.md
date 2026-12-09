# ModbusGuard

[![CI](https://github.com/Kaazmo7/modbusguard/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaazmo7/modbusguard/actions/workflows/ci.yml)

An ICS/OT security toolkit built around a from-scratch Modbus TCP protocol
implementation: a deliberately-unauthenticated PLC simulator (a water-tank
level controller), and an inline network security monitor that sits between
operators and the PLC, detecting attacks in real time and optionally
blocking them before they reach the physical process.

```
$ python -m modbusguard demo
```

![ModbusGuard catching an unauthorized write, an unsafe setpoint change, telemetry forgery, a replay attack, and frame fuzzing, all against a live PLC](docs/demo-alerts.svg)

## Why this exists

Industrial control systems run the physical world -- water treatment,
power distribution, manufacturing -- on protocols designed in the 1970s-80s
with zero security built in. Modbus has no authentication, no encryption,
and (in most real PLC firmware) minimal input validation: if you can put a
packet on the wire, the PLC will very likely just do what it says. That gap
is why ICS network security monitoring is its own discipline, separate from
patching the PLC. This project builds a small, honest version of that
discipline end to end -- the protocol, the naive device, and the monitor
that has to compensate for it -- rather than depending on a Modbus library
to hide the interesting parts.

## Architecture

```
 ┌──────────────┐   Modbus TCP    ┌───────────────────┐   Modbus TCP   ┌───────────────┐
 │  Operator /   │ ───────────────▶│                    │ ──────────────▶│               │
 │  engineering  │                 │   InlineMonitor     │                │ PlcSimulator   │
 │  workstation  │◀─────────────── │  (bump-in-the-wire) │◀────────────── │ (water tank)   │
 └──────────────┘                  └───────────────────┘                └───────────────┘
                                              │
                                    every frame, both
                                    directions, becomes
                                    a ModbusEvent
                                              │
                                              ▼
                                   ┌────────────────────┐
                                   │  4x Detector         │
                                   │ (modbusguard.detectors)│
                                   └────────────────────┘
                                              │
                                              ▼
                                   list[Alert] (MITRE ATT&CK
                                   for ICS technique IDs)
                                              │
                              ┌───────────────┴───────────────┐
                              ▼                                ▼
                    detect mode: alert only            prevent mode: drop the
                    request still reaches PLC           request, PLC never sees it
```

The PLC and the monitor are both built on
[`modbusguard/frames.py`](modbusguard/frames.py), a ~250-line from-scratch
Modbus TCP ADU (MBAP header + PDU) encoder/decoder -- no `pymodbus`
dependency. Sharing one encode/decode path means the monitor sees exactly
the bytes the PLC would parse, which matters for the fuzzing detector: a
frame that's malformed to the monitor is malformed to the PLC too.

**Simulating distinct hosts on one machine.** The demo runs entirely on
loopback, but the whole `127.0.0.0/8` range routes to `lo` on Linux, so
binding a client socket to e.g. `127.0.0.66` before connecting produces
genuinely distinguishable source IPs -- the monitor's source-IP allowlist
check is real, not mocked. See [`modbusguard/scenario.py`](modbusguard/scenario.py).

## The process being protected

A water tank level-control loop ([`modbusguard/process.py`](modbusguard/process.py)):

| Address | Type | Meaning |
|---|---|---|
| Holding register 0 | `tank_level_pct` | 0-100, PLC-owned sensor telemetry |
| Holding register 1 | `high_level_setpoint` | alarm fires above this level (safe range 70-98) |
| Holding register 2 | `low_level_setpoint` | alarm fires below this level (safe range 2-30) |
| Coil 0 | `inlet_pump` | on = filling |
| Coil 1 | `outlet_valve` | on = draining |
| Coil 2 | `emergency_shutdown` | on = safety trip, stops both pump and valve |

The PLC applies every well-formed request it receives, without judgment --
that's the point. Whether a write is *safe* or *authorized* is a judgment
call made entirely by the monitor watching the wire, which is how a real OT
security architecture has to work when the field devices themselves can't
be hardened or patched on any reasonable timeline.

## What it detects

| Detector | MITRE ATT&CK for ICS | Method |
|---|---|---|
| `unauthorized_source` | [T0855](https://attack.mitre.org/techniques/T0855/) Unauthorized Command Message | flags any write whose source IP isn't on the engineering-workstation allowlist |
| `unsafe_setpoint` | [T0838](https://attack.mitre.org/techniques/T0838/) Modify Alarm Settings / [T0836](https://attack.mitre.org/techniques/T0836/) Modify Parameter | flags alarm setpoints written outside their safe envelope, and any direct write to the PLC-owned telemetry register (process-value forgery) |
| `replay` | [T0855](https://attack.mitre.org/techniques/T0855/) Unauthorized Command Message | flags a Modbus transaction ID reused within a session -- a compliant client never does this; identical reused payload is high confidence, differing payload is flagged at lower confidence |
| `malformed_frame` | [T0814](https://attack.mitre.org/techniques/T0814/) Denial of Service | flags a burst of structurally invalid frames from one source (protocol fuzzing / availability attack against the PLC's TCP stack) |

The unsafe-setpoint pattern is modeled directly on real incidents like the
[2021 Oldsmar, FL water-treatment intrusion](https://en.wikipedia.org/wiki/Oldsmar_water_treatment_plant_cyberattack),
where an attacker remotely changed a chemical dosing setpoint -- the attack
was noticed on-screen, not by any automated system, which is the exact gap
this kind of monitor is meant to close.

## Quickstart

```bash
pip install -r requirements.txt

# self-contained demo: starts a real PLC + monitor, runs one legitimate
# session and all five attack scenarios, prints every alert
python -m modbusguard demo

# same, but the monitor actively blocks malicious commands (IPS mode)
python -m modbusguard demo --mode prevent

# JSON output
python -m modbusguard demo --json

# run the pieces separately, e.g. to poke the PLC by hand with another
# Modbus client pointed at the monitor's port instead of the PLC's
python -m modbusguard serve-plc --port 5020
python -m modbusguard serve-monitor --port 5021 --plc-port 5020 --authorized 127.0.0.2
```

## Testing

30 tests, split between fast protocol/detector unit tests and full-stack
end-to-end tests that spin up a *real* `PlcSimulator` and `InlineMonitor` on
ephemeral loopback ports and drive them with real Modbus TCP traffic --
nothing is mocked.

```bash
pip install -r requirements.txt pytest
python -m pytest tests/ -v
```

Highlights: an ADU round-trip test that pushes two frames through one TCP
stream to prove framing doesn't desync; a regression test proving coil
address 0 (the pump) and holding-register address 0 (tank level) -- the
same number, different Modbus address spaces -- are never confused by the
telemetry-forgery check; and an end-to-end test asserting that in `prevent`
mode, an unauthorized write genuinely never reaches the simulated PLC's
process state.

## Design notes / limitations

- **The PLC's naivety is deliberate**, not a missing feature -- it mirrors
  how most fielded Modbus devices actually behave. Security lives in the
  monitor, which is the realistic place to put it on an OT network you
  don't get to re-flash.
- **`prevent` mode is a real IPS**, not a simulated one: a blocked request
  never reaches the PLC's socket, verified by asserting on the PLC's actual
  in-memory process state after the attack runs.
- **Detection is per-transaction / short-window**, not a full stateful
  Modbus session model -- it doesn't track multi-step attack chains across
  arbitrarily long time horizons, which is a reasonable next step (e.g. a
  slow-and-low setpoint drift instead of one bad write).
- **One protocol.** Real ICS environments mix Modbus, DNP3, EtherNet/IP,
  BACnet, and proprietary vendor protocols; this project goes deep on one to
  get the full stack (protocol → device → monitor → attack → test) right,
  rather than wide and shallow across several.

## Responsible use

Everything here runs against a simulated PLC on loopback -- there is no code
path that talks to a real industrial device. The attack scenarios in
[`modbusguard/scenario.py`](modbusguard/scenario.py) exist to generate known-bad
traffic for the detectors to catch, the same role a red team plays for a
blue team. Pointing any of this at a Modbus device you don't own or have
explicit written authorization to test would be a different, and illegal,
thing to do.

## Project layout

```
modbusguard/
  frames.py       from-scratch Modbus TCP ADU encode/decode
  process.py       the simulated tank process + safety envelope constants
  plc.py            PlcSimulator: naive Modbus TCP server
  events.py           ModbusEvent: normalized transaction record
  monitor.py           InlineMonitor: bump-in-the-wire proxy + detect/prevent modes
  engine.py              runs the full detector suite over an event log
  scenario.py              scripted legitimate + attack traffic (demo + tests share this)
  detectors/
    unauthorized_source.py   allowlist-based command authorization
    unsafe_setpoint.py         safety-envelope + telemetry-forgery checks
    replay.py                    transaction-ID reuse detection
    malformed_frame.py             fuzzing / malformed-frame burst detection
tests/                            30 tests (protocol, detectors, full-stack)
docs/demo-alerts.svg                rendered terminal output for this README
```

## License

MIT
