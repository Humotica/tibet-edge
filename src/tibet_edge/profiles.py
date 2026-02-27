"""
Sector profiles for firmware sealing.

Each sector has different requirements for provenance depth,
trust thresholds, and compliance needs. An automotive OTA update
needs dual-signing and rollback firmware. A smart lightbulb
needs at minimum: compile, sign, release.
"""

from dataclasses import dataclass, field


@dataclass
class SectorProfile:
    """
    A sector-specific profile defining firmware provenance requirements.

    The profile tells the sealer what steps are mandatory, what trust
    level is needed, and what compliance frameworks apply.
    """
    name: str
    description: str
    sector: str
    required_steps: list[str] = field(default_factory=list)
    min_trust_score: float = 0.80
    requires_dual_sign: bool = False
    max_firmware_age_days: int = 90
    compliance: list[str] = field(default_factory=list)
    notes: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "sector": self.sector,
            "required_steps": self.required_steps,
            "min_trust_score": self.min_trust_score,
            "requires_dual_sign": self.requires_dual_sign,
            "max_firmware_age_days": self.max_firmware_age_days,
            "compliance": self.compliance,
            "notes": self.notes,
        }


_PROFILES: dict[str, SectorProfile] = {}


def _register(p: SectorProfile) -> None:
    _PROFILES[p.name] = p


def get_profile(name: str) -> SectorProfile:
    if name not in _PROFILES:
        raise ValueError(
            f"Unknown profile: {name}. Available: {list(_PROFILES.keys())}"
        )
    return _PROFILES[name]


def list_profiles() -> list[str]:
    return list(_PROFILES.keys())


def all_profiles() -> list[SectorProfile]:
    return list(_PROFILES.values())


# --- Automotive ---
_register(SectorProfile(
    name="automotive",
    description="Automotive OTA — ECU firmware for vehicles",
    sector="Automotive",
    required_steps=[
        "commit", "compile", "test", "sign", "package", "release",
    ],
    min_trust_score=0.95,
    requires_dual_sign=True,
    max_firmware_age_days=90,
    compliance=[
        "UNECE WP.29 R155/R156",
        "ISO/SAE 21434",
        "ISO 26262",
        "EU Cyber Resilience Act",
    ],
    notes=(
        "Strict: all steps required, dual-sign mandatory, rollback firmware "
        "included. Tesla, VW, BMW — a tampered ECU update at 120km/h is fatal."
    ),
))

# --- Medical ---
_register(SectorProfile(
    name="medical",
    description="Medical device firmware — implants, pumps, monitors",
    sector="Medical Devices",
    required_steps=[
        "commit", "compile", "test", "clinical_review",
        "sign", "fda_submit", "release",
    ],
    min_trust_score=0.99,
    requires_dual_sign=True,
    max_firmware_age_days=365,
    compliance=[
        "FDA 21 CFR Part 820",
        "IEC 62304",
        "EU MDR 2017/745",
        "ISO 14971",
    ],
    notes=(
        "Critical: FDA compliance fields mandatory, clinical trial reference "
        "required. Insulin pumps, pacemakers — wrong firmware = wrong dosage = death."
    ),
))

# --- Industrial ---
_register(SectorProfile(
    name="industrial",
    description="Industrial control systems — OT, SCADA, PLCs",
    sector="Industrial / OT",
    required_steps=[
        "commit", "compile", "test", "sign", "release",
    ],
    min_trust_score=0.90,
    requires_dual_sign=False,
    max_firmware_age_days=180,
    compliance=[
        "IEC 62443",
        "NIST SP 800-82",
        "EU NIS2 Directive",
        "EU Cyber Resilience Act",
    ],
    notes=(
        "Standard: OT/SCADA specific fields, air-gap compatible verification. "
        "Stuxnet proved PLC firmware is a weapon. Every update must be traceable."
    ),
))

# --- Consumer IoT ---
_register(SectorProfile(
    name="consumer_iot",
    description="Consumer IoT — cameras, routers, smart home",
    sector="Consumer Electronics",
    required_steps=[
        "compile", "sign", "release",
    ],
    min_trust_score=0.70,
    requires_dual_sign=False,
    max_firmware_age_days=30,
    compliance=[
        "EU Cyber Resilience Act",
        "ETSI EN 303 645",
        "NIST IR 8259",
    ],
    notes=(
        "Basic: minimum viable provenance. Even cheap IoT devices must prove "
        "their firmware came from a legitimate build pipeline. Mirai botnet "
        "infected 600K devices via default credentials and unsigned firmware."
    ),
))
