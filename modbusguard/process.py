"""The simulated physical process: a water tank level-control loop.

This is the shared "ground truth" both the PLC simulator and the
unsafe-setpoint detector are written against -- the PLC applies whatever a
client asks (real PLCs rarely validate input), while the detector is the
part of the system that actually knows what's safe.

Register / coil map (Modbus addresses, all in unit 1):

    Holding register 0   tank_level_pct        0-100, PLC-owned telemetry
    Holding register 1   high_level_setpoint   alarm fires above this level
    Holding register 2   low_level_setpoint    alarm fires below this level
    Coil 0                inlet_pump            on = filling the tank
    Coil 1                outlet_valve          on = draining the tank
    Coil 2                emergency_shutdown    on = safety trip, stops both
"""
from __future__ import annotations

import threading
import time

REG_TANK_LEVEL = 0
REG_HIGH_SETPOINT = 1
REG_LOW_SETPOINT = 2

COIL_INLET_PUMP = 0
COIL_OUTLET_VALVE = 1
COIL_EMERGENCY_SHUTDOWN = 2

# The envelope a *safe* configuration must stay inside. The PLC does not
# enforce these -- they exist for the monitor's unsafe-setpoint detector.
SAFE_HIGH_SETPOINT_RANGE = (70, 98)
SAFE_LOW_SETPOINT_RANGE = (2, 30)

DEFAULT_HIGH_SETPOINT = 90
DEFAULT_LOW_SETPOINT = 10


class TankProcess:
    """Thread-safe register/coil store with a simple background physics
    loop, so a live demo shows the level actually moving."""

    def __init__(self):
        self._lock = threading.Lock()
        self.holding_registers = {
            REG_TANK_LEVEL: 50,
            REG_HIGH_SETPOINT: DEFAULT_HIGH_SETPOINT,
            REG_LOW_SETPOINT: DEFAULT_LOW_SETPOINT,
        }
        self.coils = {
            COIL_INLET_PUMP: False,
            COIL_OUTLET_VALVE: False,
            COIL_EMERGENCY_SHUTDOWN: False,
        }
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # --- Modbus-facing accessors -------------------------------------
    def read_holding_registers(self, address: int, quantity: int) -> list[int]:
        with self._lock:
            return [self.holding_registers.get(address + i, 0) for i in range(quantity)]

    def read_coils(self, address: int, quantity: int) -> list[bool]:
        with self._lock:
            return [self.coils.get(address + i, False) for i in range(quantity)]

    def write_register(self, address: int, value: int) -> None:
        with self._lock:
            self.holding_registers[address] = max(0, min(65535, value))

    def write_coil(self, address: int, value: bool) -> None:
        with self._lock:
            self.coils[address] = bool(value)
            if address == COIL_EMERGENCY_SHUTDOWN and value:
                self.coils[COIL_INLET_PUMP] = False
                self.coils[COIL_OUTLET_VALVE] = False

    # --- background physics -------------------------------------------
    def start(self, tick_seconds: float = 0.5) -> None:
        self._thread = threading.Thread(target=self._run, args=(tick_seconds,), daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)

    def _run(self, tick_seconds: float) -> None:
        while not self._stop.wait(tick_seconds):
            with self._lock:
                if self.coils[COIL_EMERGENCY_SHUTDOWN]:
                    continue
                level = self.holding_registers[REG_TANK_LEVEL]
                if self.coils[COIL_INLET_PUMP]:
                    level += 1
                if self.coils[COIL_OUTLET_VALVE]:
                    level -= 1
                self.holding_registers[REG_TANK_LEVEL] = max(0, min(100, level))
