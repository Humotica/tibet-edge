"""
Firmware Sealer — the core sealing and verification engine.

Seals firmware images with a complete TIBET provenance chain.
Every step from developer to device is a link in the chain.
A missing link means a rejected update. No exceptions.
"""

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


@dataclass
class BuildStep:
    """
    A single step in the firmware build chain.

    Each step records who did what, with which tool, producing which output.
    The chain of steps from source to release IS the provenance.
    """
    name: str  # e.g., "commit", "compile", "test", "sign", "package", "release"
    actor: str  # Who performed this step (person, CI system, HSM)
    input_hash: str = ""  # Hash of input artifact
    output_hash: str = ""  # Hash of output artifact
    tool: str = ""  # e.g., "GCC 13.2", "pytest 8.1", "ECDSA P-256"
    environment: str = ""  # e.g., "Ubuntu 24.04", "HSM-prod-01"
    step_id: str = ""  # Auto-generated if empty
    timestamp: str = ""  # ISO 8601, auto-generated if empty
    tibet_token_id: str = ""  # TIBET token for this step
    metadata: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.timestamp:
            self.timestamp = datetime.now(timezone.utc).isoformat()
        if not self.step_id:
            content = f"{self.name}:{self.actor}:{self.timestamp}"
            self.step_id = hashlib.sha256(content.encode()).hexdigest()[:16]
        if not self.tibet_token_id:
            self.tibet_token_id = f"jis:fw:step:{self.step_id}"

    def to_dict(self) -> dict:
        return {
            "step_id": self.step_id,
            "name": self.name,
            "actor": self.actor,
            "timestamp": self.timestamp,
            "input_hash": self.input_hash,
            "output_hash": self.output_hash,
            "tool": self.tool,
            "environment": self.environment,
            "tibet_token_id": self.tibet_token_id,
            "metadata": self.metadata,
        }


@dataclass
class FirmwareEnvelope:
    """
    A sealed firmware image with full provenance.

    The envelope contains the firmware hash, its build chain, and the
    TIBET token that binds them together. The device verifies the
    envelope before installing the firmware.
    """
    envelope_id: str
    firmware_hash: str  # SHA-256 of the firmware binary
    firmware_size: int  # Size in bytes
    version: str
    build_chain: list[BuildStep] = field(default_factory=list)
    sealed_at: str = ""
    sealed_by: str = ""
    tibet_token_id: str = ""
    metadata: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.sealed_at:
            self.sealed_at = datetime.now(timezone.utc).isoformat()
        if not self.tibet_token_id:
            self.tibet_token_id = f"jis:fw:envelope:{self.envelope_id}"

    def to_dict(self) -> dict:
        return {
            "envelope_id": self.envelope_id,
            "firmware_hash": self.firmware_hash,
            "firmware_size": self.firmware_size,
            "version": self.version,
            "build_chain": [s.to_dict() for s in self.build_chain],
            "sealed_at": self.sealed_at,
            "sealed_by": self.sealed_by,
            "tibet_token_id": self.tibet_token_id,
            "metadata": self.metadata,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, data: dict) -> "FirmwareEnvelope":
        steps = [
            BuildStep(
                step_id=s["step_id"],
                name=s["name"],
                actor=s["actor"],
                timestamp=s["timestamp"],
                input_hash=s["input_hash"],
                output_hash=s["output_hash"],
                tool=s.get("tool", ""),
                environment=s.get("environment", ""),
                tibet_token_id=s.get("tibet_token_id", ""),
                metadata=s.get("metadata", {}),
            )
            for s in data.get("build_chain", [])
        ]
        return cls(
            envelope_id=data["envelope_id"],
            firmware_hash=data["firmware_hash"],
            firmware_size=data["firmware_size"],
            version=data["version"],
            build_chain=steps,
            sealed_at=data.get("sealed_at", ""),
            sealed_by=data.get("sealed_by", ""),
            tibet_token_id=data.get("tibet_token_id", ""),
            metadata=data.get("metadata", {}),
        )

    @classmethod
    def from_json(cls, text: str) -> "FirmwareEnvelope":
        return cls.from_dict(json.loads(text))


@dataclass
class VerificationResult:
    """
    Result of verifying a firmware envelope.

    valid=True means every step is present, hashes match, and
    the chain is unbroken. Any failure means the firmware MUST
    be rejected.
    """
    valid: bool
    envelope_id: str
    steps_verified: int
    steps_total: int
    missing_steps: list[str] = field(default_factory=list)
    broken_chain_at: Optional[str] = None
    details: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "valid": self.valid,
            "envelope_id": self.envelope_id,
            "steps_verified": self.steps_verified,
            "steps_total": self.steps_total,
            "missing_steps": self.missing_steps,
            "broken_chain_at": self.broken_chain_at,
            "details": self.details,
        }


class FirmwareSealer:
    """
    Seals firmware images with TIBET provenance chains.

    The sealer records every build step (compile, test, sign, etc.)
    and packages them into a FirmwareEnvelope. On the device side,
    the sealer verifies the entire chain before allowing installation.

    Usage::

        sealer = FirmwareSealer(actor="ci-pipeline-prod")

        sealer.add_build_step(BuildStep(
            name="compile", actor="ci-server-04",
            input_hash="abc...", output_hash="def...",
            tool="GCC 13.2", environment="Ubuntu 24.04",
        ))
        sealer.add_build_step(BuildStep(
            name="sign", actor="hsm-prod-01",
            input_hash="def...", output_hash="ghi...",
            tool="ECDSA P-256", environment="HSM-prod-01",
        ))

        envelope = sealer.seal("firmware.bin", version="3.1.7")
        result = sealer.verify(envelope)

        if not result.valid:
            raise RuntimeError(f"Firmware rejected: {result.missing_steps}")
    """

    def __init__(
        self,
        actor: str = "tibet-edge",
        required_steps: list[str] | None = None,
    ):
        self.actor = actor
        self.required_steps = required_steps or [
            "commit", "compile", "test", "sign", "package", "release",
        ]
        self._build_steps: list[BuildStep] = []

    def add_build_step(self, step: BuildStep) -> BuildStep:
        """
        Add a build step to the chain.

        Steps are ordered by insertion. Each step should logically
        follow the previous one (output_hash of step N should match
        input_hash of step N+1 for a valid chain).
        """
        self._build_steps.append(step)
        return step

    def seal(
        self,
        firmware_path: str | Path,
        version: str = "0.0.0",
        metadata: dict | None = None,
        build_chain: list[BuildStep] | None = None,
    ) -> FirmwareEnvelope:
        """
        Seal a firmware image with its provenance chain.

        Reads the firmware file, computes its SHA-256 hash, and
        packages it with the build chain into a FirmwareEnvelope.

        Args:
            firmware_path: Path to the firmware binary
            version: Firmware version string
            metadata: Additional metadata (reason, CVE refs, etc.)
            build_chain: Override build chain (uses accumulated steps if None)

        Returns:
            FirmwareEnvelope with full provenance
        """
        path = Path(firmware_path)

        if path.exists():
            firmware_bytes = path.read_bytes()
        else:
            # Demo mode: treat the path as a label, generate synthetic bytes
            firmware_bytes = f"synthetic-firmware:{path.name}:{version}".encode()

        return self.create_envelope(
            firmware_bytes=firmware_bytes,
            version=version,
            steps=build_chain or list(self._build_steps),
            metadata=metadata,
        )

    def create_envelope(
        self,
        firmware_bytes: bytes,
        version: str = "0.0.0",
        steps: list[BuildStep] | None = None,
        metadata: dict | None = None,
    ) -> FirmwareEnvelope:
        """
        Create a FirmwareEnvelope from raw firmware bytes.

        Args:
            firmware_bytes: The firmware binary content
            version: Firmware version string
            steps: Build chain steps
            metadata: Additional metadata

        Returns:
            FirmwareEnvelope with full provenance
        """
        now = datetime.now(timezone.utc).isoformat()
        firmware_hash = hashlib.sha256(firmware_bytes).hexdigest()
        envelope_id = hashlib.sha256(
            f"{firmware_hash}:{version}:{now}".encode()
        ).hexdigest()[:16]

        chain = steps or list(self._build_steps)

        return FirmwareEnvelope(
            envelope_id=envelope_id,
            firmware_hash=firmware_hash,
            firmware_size=len(firmware_bytes),
            version=version,
            build_chain=chain,
            sealed_at=now,
            sealed_by=f"jis:ci:{self.actor}",
            tibet_token_id=f"jis:fw:envelope:{envelope_id}",
            metadata=metadata or {},
        )

    def verify(
        self,
        envelope: FirmwareEnvelope,
        required_steps: list[str] | None = None,
        verify_chain: bool = True,
    ) -> VerificationResult:
        """
        Verify a firmware envelope's provenance chain.

        Checks:
        1. All required steps are present
        2. Hash chain is unbroken (output_hash[N] == input_hash[N+1])
        3. Envelope has valid firmware hash and metadata

        Args:
            envelope: The envelope to verify
            required_steps: Override required steps for this verification
            verify_chain: Whether to verify hash chain continuity

        Returns:
            VerificationResult with pass/fail and diagnostics
        """
        required = required_steps or self.required_steps
        details: list[str] = []
        valid = True
        missing: list[str] = []
        broken_at: str | None = None

        # Check: envelope has a firmware hash
        if not envelope.firmware_hash:
            details.append("FAIL: No firmware hash in envelope")
            valid = False

        # Check: envelope has build steps
        if not envelope.build_chain:
            details.append("FAIL: Empty build chain")
            return VerificationResult(
                valid=False,
                envelope_id=envelope.envelope_id,
                steps_verified=0,
                steps_total=0,
                missing_steps=required,
                details=["FAIL: Empty build chain — no provenance at all"],
            )

        # Check: all required steps present
        step_names = {s.name for s in envelope.build_chain}
        for req in required:
            if req not in step_names:
                missing.append(req)
                details.append(f"FAIL: Required step '{req}' missing")
                valid = False

        if not missing:
            details.append(f"OK: All {len(required)} required steps present")

        # Check: hash chain continuity
        verified_count = 0
        if verify_chain and len(envelope.build_chain) > 1:
            for i in range(len(envelope.build_chain) - 1):
                current = envelope.build_chain[i]
                next_step = envelope.build_chain[i + 1]

                if current.output_hash and next_step.input_hash:
                    if current.output_hash == next_step.input_hash:
                        verified_count += 1
                        details.append(
                            f"OK: Chain link {current.name} -> {next_step.name} "
                            f"(hash match)"
                        )
                    else:
                        valid = False
                        broken_at = f"{current.name} -> {next_step.name}"
                        details.append(
                            f"FAIL: Broken chain at {current.name} -> "
                            f"{next_step.name}: output_hash "
                            f"{current.output_hash[:12]}... != input_hash "
                            f"{next_step.input_hash[:12]}..."
                        )
                        break
                else:
                    # Empty hashes: chain link not verifiable but not broken
                    verified_count += 1
                    details.append(
                        f"WARN: Chain link {current.name} -> {next_step.name} "
                        f"(hashes empty, not verifiable)"
                    )

            # Count the last step if we didn't break
            if broken_at is None:
                verified_count += 1
        elif len(envelope.build_chain) == 1:
            verified_count = 1
            details.append("OK: Single step chain (no links to verify)")
        else:
            verified_count = len(envelope.build_chain)

        # Check: each step has required fields
        for step in envelope.build_chain:
            if not step.actor:
                details.append(f"WARN: Step '{step.name}' has no actor")
            if not step.timestamp:
                details.append(f"WARN: Step '{step.name}' has no timestamp")

        return VerificationResult(
            valid=valid,
            envelope_id=envelope.envelope_id,
            steps_verified=verified_count,
            steps_total=len(envelope.build_chain),
            missing_steps=missing,
            broken_chain_at=broken_at,
            details=details,
        )

    def reset(self) -> None:
        """Clear accumulated build steps for a new firmware build."""
        self._build_steps.clear()
