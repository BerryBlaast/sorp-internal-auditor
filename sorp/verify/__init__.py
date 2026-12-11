"""Phase 4 — authenticated access verification.

The package is stdlib-first; impacket is imported lazily inside
:mod:`sorp.verify.transport`. Offline tests inject a fake transport, so importing
this package never opens a socket.

Public names are resolved lazily so this module can be written and imported before
its siblings exist (the Phase 4 write order defines the package surface first).
"""

from __future__ import annotations

from typing import Any

__all__ = [
    "CalibrationCapture",
    "CalibrationReport",
    "CanaryTracker",
    "CleanupError",
    "Observation",
    "PrinterProbeOutcome",
    "ProbeOutcome",
    "SMBTransport",
    "TransportDenied",
    "TransportError",
    "VerificationEngine",
    "VerificationResult",
    "VerifyError",
    "capture_live",
    "load_capture",
    "run_calibration",
]

_LAZY = {
    "Observation": ("sorp.models", "Observation"),
    "CalibrationCapture": ("sorp.verify.calibrate", "CalibrationCapture"),
    "CalibrationReport": ("sorp.verify.calibrate", "CalibrationReport"),
    "capture_live": ("sorp.verify.calibrate", "capture_live"),
    "load_capture": ("sorp.verify.calibrate", "load_capture"),
    "run_calibration": ("sorp.verify.calibrate", "run_calibration"),
    "CanaryTracker": ("sorp.verify.cleanup", "CanaryTracker"),
    "CleanupError": ("sorp.verify.cleanup", "CleanupError"),
    "ProbeOutcome": ("sorp.verify.probes", "ProbeOutcome"),
    "PrinterProbeOutcome": ("sorp.verify.probes", "PrinterProbeOutcome"),
    "SMBTransport": ("sorp.verify.transport", "SMBTransport"),
    "TransportDenied": ("sorp.verify.transport", "TransportDenied"),
    "TransportError": ("sorp.verify.transport", "TransportError"),
    "VerificationEngine": ("sorp.verify.engine", "VerificationEngine"),
    "VerificationResult": ("sorp.verify.engine", "VerificationResult"),
    "VerifyError": ("sorp.verify.engine", "VerifyError"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attribute = target
    from importlib import import_module

    module = import_module(module_name)
    value = getattr(module, attribute)
    globals()[name] = value
    return value
