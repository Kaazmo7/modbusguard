"""ModbusGuard: an ICS/OT security toolkit built around a from-scratch
Modbus TCP protocol implementation.

Ships three pieces that work together over real sockets (not mocks):

  1. plc.py     -- PlcSimulator: a small Modbus TCP server modeling a water
                    tank level-control process (coils for pump/valve/E-stop,
                    holding registers for level + alarm setpoints). Like most
                    real-world PLCs, it has NO built-in authorization -- it
                    faithfully executes whatever a client asks it to do.
  2. monitor.py -- InlineMonitor: a bump-in-the-wire TCP proxy that sits
                    between operators and the PLC, parses every Modbus frame,
                    runs it through the detector suite, and can either just
                    alert (IDS mode) or drop the frame before it reaches the
                    PLC (IPS mode).
  3. detectors/ -- stateless analyzers over a list of ModbusEvent, each
                    tagged with a MITRE ATT&CK for ICS technique ID.

The demo topology simulates distinct hosts on one machine by binding
different loopback addresses (the whole 127.0.0.0/8 range routes to `lo`),
so "attacker" and "engineer" traffic is genuinely distinguishable by source
IP without needing real network hardware.
"""

__version__ = "1.0.0"
