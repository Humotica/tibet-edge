"""
tibet-edge CLI — IoT Firmware Sealer.

Usage::

    tibet-edge info        Concept overview
    tibet-edge demo        Seal, verify, and tamper detection demo
    tibet-edge profiles    Show sector profiles
    tibet-edge seal [f]    Seal a firmware file (demo mode if no file)
    tibet-edge verify [e]  Verify a firmware envelope
"""

import argparse
import json
import sys
from pathlib import Path

from .sealer import FirmwareSealer, FirmwareEnvelope, BuildStep
from .profiles import all_profiles


def cmd_info(args: argparse.Namespace) -> int:
    print()
    print("=" * 65)
    print("  TIBET-EDGE — IoT Firmware Sealer")
    print("=" * 65)
    print()
    print("  The Problem: Hashes Are Not Enough")
    print()
    print("    Everyone verifies firmware hashes. But a hash only proves")
    print("    'the binary hasn't changed.' It doesn't prove:")
    print()
    print("    - WHO compiled it (intern or senior engineer?)")
    print("    - WHAT source code (which git commit?)")
    print("    - WHERE it was built (CI server or compromised laptop?)")
    print("    - WHY this version (security patch or backdoor?)")
    print()
    print("  The Firmware Envelope:")
    print()
    print("  +-------------------------------------------------------+")
    print("  | FIRMWARE ENVELOPE                                     |")
    print("  |                                                       |")
    print("  |  +--------------------------------------------------+ |")
    print("  |  | FIRMWARE BINARY                                   | |")
    print("  |  | SHA-256: a1b2c3...  Size: 2.4MB  Version: 3.1.7 | |")
    print("  |  +--------------------------------------------------+ |")
    print("  |                                                       |")
    print("  |  +-- BUILD CHAIN (every step = TIBET token) --------+ |")
    print("  |  |                                                   | |")
    print("  |  |  [1] commit   dev@company    git:abc123          | |")
    print("  |  |       |                                           | |")
    print("  |  |  [2] compile  ci-server-04   GCC 13.2            | |")
    print("  |  |       |                                           | |")
    print("  |  |  [3] test     ci-server-04   pytest 8.1          | |")
    print("  |  |       |                                           | |")
    print("  |  |  [4] sign     hsm-prod-01    ECDSA P-256         | |")
    print("  |  |       |                                           | |")
    print("  |  |  [5] package  ci-server-04   fwtools 2.0         | |")
    print("  |  |       |                                           | |")
    print("  |  |  [6] release  release-mgr    approved            | |")
    print("  |  |                                                   | |")
    print("  |  +---------------------------------------------------+ |")
    print("  |                                                       |")
    print("  |  Missing step? -> REJECT UPDATE                       |")
    print("  |  Broken chain? -> REJECT UPDATE                       |")
    print("  |  Unknown actor? -> REJECT UPDATE                      |")
    print("  +-------------------------------------------------------+")
    print()
    print("  How tibet-edge works:")
    print("    1. Record each build step as a TIBET token")
    print("    2. Seal the firmware binary with its build chain")
    print("    3. Device receives envelope, verifies EVERY step")
    print("    4. Missing step or broken chain = REJECT update")
    print("    5. Full audit trail via TIBET provenance")
    print()
    print("  Use cases:")
    print("    - Automotive OTA (Tesla, VW): tampered ECU = fatal at 120km/h")
    print("    - Medical devices (insulin pumps): wrong firmware = wrong dosage")
    print("    - Consumer IoT: Mirai botnet infected 600K devices")
    print("    - Industrial SCADA: Stuxnet targeted PLC firmware")
    print()
    print("  EU Cyber Resilience Act compliance built in.")
    print()
    print("=" * 65)
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    print()
    print("=" * 65)
    print("  tibet-edge Demo: Firmware Seal + Verify + Tamper Detection")
    print("=" * 65)

    # --- Phase 1: Build a legitimate firmware ---
    print()
    print("  Phase 1: Sealing legitimate firmware")
    print("  " + "-" * 50)
    print()

    sealer = FirmwareSealer(actor="ci-pipeline-prod")

    steps = [
        BuildStep(
            name="commit",
            actor="dev@company.com",
            input_hash="0000000000000000",
            output_hash="a1b2c3d4e5f60001",
            tool="git 2.43",
            environment="developer-laptop",
        ),
        BuildStep(
            name="compile",
            actor="ci-server-04",
            input_hash="a1b2c3d4e5f60001",
            output_hash="b2c3d4e5f6a70002",
            tool="GCC 13.2",
            environment="Ubuntu 24.04 LTS",
        ),
        BuildStep(
            name="test",
            actor="ci-server-04",
            input_hash="b2c3d4e5f6a70002",
            output_hash="c3d4e5f6a7b80003",
            tool="pytest 8.1 + hardware-in-loop",
            environment="Ubuntu 24.04 LTS",
        ),
        BuildStep(
            name="sign",
            actor="hsm-prod-01",
            input_hash="c3d4e5f6a7b80003",
            output_hash="d4e5f6a7b8c90004",
            tool="ECDSA P-256",
            environment="HSM-prod-01 (FIPS 140-3)",
        ),
        BuildStep(
            name="package",
            actor="ci-server-04",
            input_hash="d4e5f6a7b8c90004",
            output_hash="e5f6a7b8c9da0005",
            tool="fwtools 2.0",
            environment="Ubuntu 24.04 LTS",
        ),
        BuildStep(
            name="release",
            actor="release-manager@company.com",
            input_hash="e5f6a7b8c9da0005",
            output_hash="f6a7b8c9daeb0006",
            tool="release-gate v1.2",
            environment="release-server-01",
        ),
    ]

    for step in steps:
        sealer.add_build_step(step)
        print(f"    [{step.name:<10}] {step.actor:<30} {step.tool}")

    envelope = sealer.seal(
        firmware_path="thermostat-v3.1.7.bin",
        version="3.1.7",
        metadata={"reason": "Security patch CVE-2026-1234"},
    )

    print()
    print(f"    Envelope ID:    {envelope.envelope_id}")
    print(f"    Firmware hash:  {envelope.firmware_hash[:32]}...")
    print(f"    Firmware size:  {envelope.firmware_size} bytes")
    print(f"    Version:        {envelope.version}")
    print(f"    Build steps:    {len(envelope.build_chain)}")
    print(f"    TIBET token:    {envelope.tibet_token_id}")
    print(f"    Sealed by:      {envelope.sealed_by}")

    # --- Phase 2: Verify the legitimate firmware ---
    print()
    print("  Phase 2: Verifying legitimate firmware")
    print("  " + "-" * 50)
    print()

    result = sealer.verify(envelope)

    print(f"    Valid:           {result.valid}")
    print(f"    Steps verified:  {result.steps_verified}/{result.steps_total}")
    print(f"    Missing steps:   {result.missing_steps or 'none'}")
    print(f"    Broken chain at: {result.broken_chain_at or 'none'}")
    print()
    for detail in result.details:
        print(f"      {detail}")

    # --- Phase 3: Tampered firmware (missing step) ---
    print()
    print("  Phase 3: Tampered firmware (missing 'test' step)")
    print("  " + "-" * 50)
    print()

    tampered_sealer = FirmwareSealer(actor="attacker-laptop")
    tampered_steps = [s for s in steps if s.name != "test"]
    for step in tampered_steps:
        tampered_sealer.add_build_step(step)

    tampered_envelope = tampered_sealer.seal(
        firmware_path="thermostat-v3.1.7-TAMPERED.bin",
        version="3.1.7",
    )

    # Verify with the LEGITIMATE sealer (knows required steps)
    tampered_result = sealer.verify(tampered_envelope)

    print(f"    Valid:           {tampered_result.valid}")
    print(f"    Steps verified:  {tampered_result.steps_verified}/{tampered_result.steps_total}")
    print(f"    Missing steps:   {tampered_result.missing_steps}")
    print()
    for detail in tampered_result.details:
        print(f"      {detail}")

    # --- Phase 4: Broken chain (hash mismatch) ---
    print()
    print("  Phase 4: Broken chain (hash mismatch at compile -> test)")
    print("  " + "-" * 50)
    print()

    broken_sealer = FirmwareSealer(actor="ci-pipeline-compromised")
    broken_steps = []
    for step in steps:
        if step.name == "test":
            # Attacker injected different binary after compile
            broken_step = BuildStep(
                name="test",
                actor="ci-server-04",
                input_hash="DEADBEEF00000000",  # Does NOT match compile output
                output_hash="c3d4e5f6a7b80003",
                tool="pytest 8.1",
                environment="Ubuntu 24.04 LTS",
            )
            broken_steps.append(broken_step)
        else:
            broken_steps.append(step)

    for step in broken_steps:
        broken_sealer.add_build_step(step)

    broken_envelope = broken_sealer.seal(
        firmware_path="thermostat-v3.1.7-INJECTED.bin",
        version="3.1.7",
    )

    broken_result = sealer.verify(broken_envelope)

    print(f"    Valid:           {broken_result.valid}")
    print(f"    Broken chain at: {broken_result.broken_chain_at or 'none'}")
    print()
    for detail in broken_result.details:
        print(f"      {detail}")

    # --- Summary ---
    print()
    print("  " + "=" * 50)
    print("  Summary:")
    print(f"    Legitimate firmware:  {'ACCEPTED' if result.valid else 'REJECTED'}")
    print(f"    Missing test step:   {'ACCEPTED' if tampered_result.valid else 'REJECTED'}")
    print(f"    Broken hash chain:   {'ACCEPTED' if broken_result.valid else 'REJECTED'}")
    print("  " + "=" * 50)
    print()
    return 0


def cmd_profiles(args: argparse.Namespace) -> int:
    profiles = all_profiles()

    if args.json:
        data = [p.to_dict() for p in profiles]
        print(json.dumps(data, indent=2))
    else:
        print()
        print(
            f"  {'Profile':<14} {'Sector':<22} {'Trust':<7} "
            f"{'Dual Sign':<11} {'Max Age':<9} {'Steps'}"
        )
        print("  " + "-" * 95)
        for p in profiles:
            dual = "YES" if p.requires_dual_sign else "no"
            steps = ", ".join(p.required_steps)
            print(
                f"  {p.name:<14} {p.sector:<22} {p.min_trust_score:<7.2f} "
                f"{dual:<11} {p.max_firmware_age_days:>4}d     {steps}"
            )
        print()

    return 0


def cmd_seal(args: argparse.Namespace) -> int:
    path = args.file
    sealer = FirmwareSealer(actor="tibet-edge-cli")

    # In demo mode (no file or file doesn't exist), create demo steps
    demo_mode = not path or not Path(path).exists()

    if demo_mode:
        label = path or "demo-firmware.bin"
        print(f"\n  [demo mode] Sealing synthetic firmware: {label}\n")
        demo_steps = [
            BuildStep(name="commit", actor="developer", input_hash="0" * 16,
                      output_hash="a" * 16, tool="git", environment="local"),
            BuildStep(name="compile", actor="ci-server", input_hash="a" * 16,
                      output_hash="b" * 16, tool="GCC 13.2", environment="Ubuntu 24.04"),
            BuildStep(name="test", actor="ci-server", input_hash="b" * 16,
                      output_hash="c" * 16, tool="pytest 8.1", environment="Ubuntu 24.04"),
            BuildStep(name="sign", actor="hsm-prod", input_hash="c" * 16,
                      output_hash="d" * 16, tool="ECDSA P-256", environment="HSM"),
            BuildStep(name="package", actor="ci-server", input_hash="d" * 16,
                      output_hash="e" * 16, tool="fwtools 2.0", environment="Ubuntu 24.04"),
            BuildStep(name="release", actor="release-mgr", input_hash="e" * 16,
                      output_hash="f" * 16, tool="release-gate", environment="release-server"),
        ]
        for step in demo_steps:
            sealer.add_build_step(step)
        envelope = sealer.seal(label, version="1.0.0")
    else:
        print(f"\n  Sealing firmware: {path}\n")
        print("  NOTE: In production, build steps should be provided via CI pipeline.")
        print("        Using minimal demo steps for CLI seal.\n")
        demo_steps = [
            BuildStep(name="compile", actor="tibet-edge-cli",
                      input_hash="0" * 16, output_hash="a" * 16,
                      tool="manual", environment="cli"),
            BuildStep(name="sign", actor="tibet-edge-cli",
                      input_hash="a" * 16, output_hash="b" * 16,
                      tool="manual", environment="cli"),
            BuildStep(name="release", actor="tibet-edge-cli",
                      input_hash="b" * 16, output_hash="c" * 16,
                      tool="manual", environment="cli"),
        ]
        for step in demo_steps:
            sealer.add_build_step(step)
        envelope = sealer.seal(path, version=args.version or "0.0.0")

    # Output
    if args.json:
        print(envelope.to_json(indent=2))
    else:
        print(f"  Envelope ID:    {envelope.envelope_id}")
        print(f"  Firmware hash:  {envelope.firmware_hash}")
        print(f"  Firmware size:  {envelope.firmware_size} bytes")
        print(f"  Version:        {envelope.version}")
        print(f"  Build steps:    {len(envelope.build_chain)}")
        print(f"  TIBET token:    {envelope.tibet_token_id}")
        print(f"  Sealed by:      {envelope.sealed_by}")
        print(f"  Sealed at:      {envelope.sealed_at}")
        print()

    # Write envelope to file if requested
    if args.output:
        out_path = Path(args.output)
        out_path.write_text(envelope.to_json(indent=2))
        print(f"  Envelope written to: {out_path}")
        print()

    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    path = args.envelope

    if not path:
        print("\n  Error: No envelope file specified.")
        print("  Usage: tibet-edge verify envelope.json\n")
        return 1

    p = Path(path)
    if not p.exists():
        print(f"\n  Error: File not found: {path}\n")
        return 1

    try:
        envelope = FirmwareEnvelope.from_json(p.read_text())
    except (json.JSONDecodeError, KeyError) as exc:
        print(f"\n  Error: Invalid envelope format: {exc}\n")
        return 1

    sealer = FirmwareSealer(actor="tibet-edge-cli")
    result = sealer.verify(envelope)

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        status = "VALID" if result.valid else "REJECTED"
        print()
        print(f"  Verification: {status}")
        print(f"  Envelope ID:    {result.envelope_id}")
        print(f"  Steps verified: {result.steps_verified}/{result.steps_total}")
        print(f"  Missing steps:  {result.missing_steps or 'none'}")
        print(f"  Broken chain:   {result.broken_chain_at or 'none'}")
        print()
        for detail in result.details:
            print(f"    {detail}")
        print()

    return 0 if result.valid else 2


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="tibet-edge",
        description="IoT Firmware Sealer — full provenance chain for firmware updates",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("info", help="Concept overview")
    sub.add_parser("demo", help="Seal, verify, and tamper detection demo")

    p_prof = sub.add_parser("profiles", help="Show sector profiles")
    p_prof.add_argument("-j", "--json", action="store_true")

    p_seal = sub.add_parser("seal", help="Seal a firmware file")
    p_seal.add_argument("file", nargs="?", default=None, help="Path to firmware binary")
    p_seal.add_argument("-v", "--version", default=None, help="Firmware version")
    p_seal.add_argument("-o", "--output", default=None, help="Write envelope to file")
    p_seal.add_argument("-j", "--json", action="store_true", help="Output as JSON")

    p_verify = sub.add_parser("verify", help="Verify a firmware envelope")
    p_verify.add_argument("envelope", nargs="?", default=None, help="Path to envelope JSON")
    p_verify.add_argument("-j", "--json", action="store_true", help="Output as JSON")

    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        sys.exit(0)

    commands = {
        "info": cmd_info,
        "demo": cmd_demo,
        "profiles": cmd_profiles,
        "seal": cmd_seal,
        "verify": cmd_verify,
    }
    sys.exit(commands[args.command](args))
