"""
tibet-edge — IoT Firmware Sealer
=================================

Full provenance chain verification for firmware updates on edge devices.
Not just hash verification — FULL provenance: who built it, from what
source, on what build server, why this version.

Every step from developer -> git -> CI -> build -> sign -> OTA -> device
is recorded as a TIBET token. Missing step? REJECT update.

Usage::

    from tibet_edge import FirmwareSealer, BuildStep

    sealer = FirmwareSealer(actor="ci-pipeline-prod")
    sealer.add_build_step(BuildStep(
        name="compile",
        actor="ci-server-04",
        input_hash="abc123...",
        output_hash="def456...",
        tool="GCC 13.2",
        environment="Ubuntu 24.04",
    ))

    envelope = sealer.seal("firmware.bin", version="3.1.7")
    result = sealer.verify(envelope)
    if not result.valid:
        print(f"REJECTED: {result.missing_steps}")

Authors: J. van de Meent & R. AI (Root AI)
License: MIT — Humotica / J. van de Meent 2025
"""

from .sealer import FirmwareSealer, FirmwareEnvelope, BuildStep, VerificationResult
from .provenance import EdgeProvenance

__version__ = "0.1.0"

__all__ = [
    "FirmwareSealer",
    "FirmwareEnvelope",
    "BuildStep",
    "VerificationResult",
    "EdgeProvenance",
]
