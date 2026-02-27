"""
TIBET provenance for firmware sealing decisions.

Every seal, every verification, every rejection is recorded
as a TIBET token. The four layers capture the full context:
  ERIN      = the firmware itself (version, hash, size)
  ERAAN     = how it was built (build chain, git commit)
  EROMHEEN  = where it was built (build server, compiler, OS)
  ERACHTER  = why it was built ("Security patch CVE-xxxx")
"""

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional


@dataclass
class EdgeToken:
    """
    A TIBET provenance token for a firmware-related event.

    Each token captures the four TIBET layers for one event
    in the firmware lifecycle: seal, verify, reject, deploy.
    """
    token_id: str
    timestamp: str
    action: str  # "seal", "verify", "reject", "deploy"
    firmware_id: str
    version: str
    erin: dict = field(default_factory=dict)
    eraan: dict = field(default_factory=dict)
    eromheen: dict = field(default_factory=dict)
    erachter: dict = field(default_factory=dict)
    parent_id: Optional[str] = None
    content_hash: str = ""

    def to_dict(self) -> dict:
        return {
            "token_id": self.token_id,
            "timestamp": self.timestamp,
            "type": "firmware_provenance",
            "action": self.action,
            "firmware_id": self.firmware_id,
            "version": self.version,
            "erin": self.erin,
            "eraan": self.eraan,
            "eromheen": self.eromheen,
            "erachter": self.erachter,
            "parent_id": self.parent_id,
            "content_hash": self.content_hash,
        }


class EdgeProvenance:
    """
    TIBET provenance chain for firmware operations.

    Maintains an ordered list of tokens covering the full
    lifecycle of firmware from build to deployment. Each
    action (seal, verify, reject) produces a new token
    linked to its parent.

    Usage::

        prov = EdgeProvenance(actor="ci-pipeline-prod")

        token = prov.record_seal(
            firmware_hash="a1b2c3...",
            firmware_size=2457600,
            version="3.1.7",
            build_steps=["commit", "compile", "test", "sign"],
            git_commit="abc123",
            build_server="ci-server-04",
            compiler="GCC 13.2",
            build_os="Ubuntu 24.04",
            intent="Security patch CVE-2026-1234",
        )

        for t in prov.chain():
            print(t["action"], t["erin"]["firmware_hash"][:12])
    """

    def __init__(self, actor: str = "tibet-edge"):
        self.actor = actor
        self.tokens: list[EdgeToken] = []
        self._last_id: str | None = None

    def record_seal(
        self,
        firmware_hash: str,
        firmware_size: int,
        version: str,
        build_steps: list[str] | None = None,
        git_commit: str = "",
        build_server: str = "",
        compiler: str = "",
        build_os: str = "",
        intent: str = "",
        metadata: dict | None = None,
    ) -> EdgeToken:
        """Record a firmware seal event."""
        return self._create_token(
            action="seal",
            firmware_hash=firmware_hash,
            firmware_size=firmware_size,
            version=version,
            build_steps=build_steps,
            git_commit=git_commit,
            build_server=build_server,
            compiler=compiler,
            build_os=build_os,
            intent=intent,
            metadata=metadata,
        )

    def record_verify(
        self,
        firmware_hash: str,
        firmware_size: int,
        version: str,
        valid: bool,
        steps_verified: int = 0,
        missing_steps: list[str] | None = None,
        intent: str = "",
    ) -> EdgeToken:
        """Record a firmware verification event."""
        return self._create_token(
            action="verify",
            firmware_hash=firmware_hash,
            firmware_size=firmware_size,
            version=version,
            intent=intent or ("Verification passed" if valid else "Verification FAILED"),
            metadata={
                "valid": valid,
                "steps_verified": steps_verified,
                "missing_steps": missing_steps or [],
            },
        )

    def record_reject(
        self,
        firmware_hash: str,
        firmware_size: int,
        version: str,
        reason: str,
    ) -> EdgeToken:
        """Record a firmware rejection event."""
        return self._create_token(
            action="reject",
            firmware_hash=firmware_hash,
            firmware_size=firmware_size,
            version=version,
            intent=f"REJECTED: {reason}",
        )

    def _create_token(
        self,
        action: str,
        firmware_hash: str,
        firmware_size: int,
        version: str,
        build_steps: list[str] | None = None,
        git_commit: str = "",
        build_server: str = "",
        compiler: str = "",
        build_os: str = "",
        intent: str = "",
        metadata: dict | None = None,
    ) -> EdgeToken:
        now = datetime.now(timezone.utc).isoformat()

        # ERIN: the firmware itself
        erin = {
            "firmware_hash": firmware_hash,
            "firmware_size": firmware_size,
            "version": version,
        }

        # ERAAN: how it was built
        eraan = {
            "build_steps": build_steps or [],
            "git_commit": git_commit,
            "parent_token": self._last_id,
            "firmware_jis": f"jis:fw:{firmware_hash[:12]}",
        }

        # EROMHEEN: where it was built
        eromheen = {
            "build_server": build_server or os.uname().nodename,
            "compiler": compiler,
            "build_os": build_os,
            "timestamp": now,
            "actor": self.actor,
        }

        # ERACHTER: why it was built
        erachter = {
            "intent": intent,
            "action": action,
            "metadata": metadata or {},
        }

        content = json.dumps({"erin": erin}, sort_keys=True)
        token_id = hashlib.sha256(
            f"{firmware_hash}:{version}:{action}:{now}".encode()
        ).hexdigest()[:16]
        content_hash = hashlib.sha256(content.encode()).hexdigest()[:32]

        token = EdgeToken(
            token_id=token_id,
            timestamp=now,
            action=action,
            firmware_id=f"jis:fw:{firmware_hash[:12]}",
            version=version,
            erin=erin,
            eraan=eraan,
            eromheen=eromheen,
            erachter=erachter,
            parent_id=self._last_id,
            content_hash=content_hash,
        )
        self.tokens.append(token)
        self._last_id = token.token_id
        return token

    def chain(self) -> list[dict]:
        """Return the full provenance chain as dicts."""
        return [t.to_dict() for t in self.tokens]
