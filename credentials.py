"""
credentials.py — Module 4: Verifiable Credentials
==================================================
A Verifiable Credential (VC) is a tamper-proof digital certificate
signed with ML-DSA by an Issuer and verifiable by anyone using
the blockchain — no central authority needed.

Real-world analogy:
  - Paper degree certificate    → Verifiable Credential
  - University stamp/signature  → ML-DSA signature
  - Checking the university     → Resolving the DID from chain
  - Fake certificate detection  → Signature verification fails

W3C Verifiable Credentials spec: https://www.w3.org/TR/vc-data-model/

Flow:
  1. ISSUE   : Issuer signs a claim about a Subject → VC created
  2. STORE   : VC hash anchored on blockchain
  3. PRESENT : Subject presents VC to a Verifier
  4. VERIFY  : Verifier checks ML-DSA signature via chain
  5. RESULT  : Valid / Invalid / Expired / Revoked
"""

import json
import time
import hashlib
from dataclasses import dataclass, asdict, field
from typing      import Optional, List

from pqc_engine  import sign_message, verify_signature, hash_dict
from blockchain  import Blockchain
from did_registry import DIDRegistry, Identity


# ── Verifiable Credential ─────────────────────────────────────────────────────

@dataclass
class VerifiableCredential:
    """
    A signed, verifiable claim made by an Issuer about a Subject.

    Fields:
        vc_id          : unique credential ID  (vc:pqc:<hash>)
        type           : what kind of credential  e.g. "UniversityDegree"
        subject_did    : WHO the claim is about
        issuer_did     : WHO is making the claim
        claims         : the actual data  e.g. {"degree": "BSc CS"}
        issued_at      : Unix timestamp
        expires_at     : Unix timestamp (0 = never expires)
        signature_hex  : ML-DSA signature by the Issuer
        status         : "active" | "revoked"
    """
    vc_id:         str
    type:          str
    subject_did:   str
    issuer_did:    str
    claims:        dict
    issued_at:     float
    expires_at:    float
    signature_hex: str
    status:        str = "active"

    def to_dict(self) -> dict:
        return asdict(self)

    def to_block_data(self) -> dict:
        d = self.to_dict()
        d["type"] = "CREDENTIAL_ISSUE"
        d["vc_type"] = self.type
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "VerifiableCredential":
        d = {k: v for k, v in d.items()
             if k not in ("type", "vc_type")}
        return cls(**d)

    def signable_payload(self) -> str:
        """
        The exact string that was signed by the Issuer.
        Must be deterministic — same VC always gives same string.
        Excludes signature_hex and status (added after signing).
        """
        payload = {
            "vc_id":       self.vc_id,
            "type":        self.type,
            "subject_did": self.subject_did,
            "issuer_did":  self.issuer_did,
            "claims":      self.claims,
            "issued_at":   self.issued_at,
            "expires_at":  self.expires_at,
        }
        return json.dumps(payload, sort_keys=True)

    def is_expired(self) -> bool:
        """Returns True if credential has passed its expiry date."""
        if self.expires_at == 0:
            return False
        return time.time() > self.expires_at

    def display(self):
        """Pretty-print the credential."""
        print(f"\n  Verifiable Credential")
        print(f"  {'─'*52}")
        print(f"  ID       : {self.vc_id}")
        print(f"  Type     : {self.type}")
        print(f"  Subject  : {self.subject_did}")
        print(f"  Issuer   : {self.issuer_did}")
        print(f"  Status   : {self.status}")
        if self.expires_at > 0:
            exp = time.strftime('%Y-%m-%d', time.localtime(self.expires_at))
            print(f"  Expires  : {exp}")
        else:
            print(f"  Expires  : Never")
        print(f"  Claims   :")
        for k, v in self.claims.items():
            print(f"    {k:<18}: {v}")
        print(f"  Signature: {self.signature_hex[:48]}...")
        print(f"  {'─'*52}\n")


# ── Verification Result ───────────────────────────────────────────────────────

@dataclass
class VerificationResult:
    """
    Result of verifying a credential.

    Fields:
        is_valid       : True only if ALL checks pass
        vc_id          : which credential was checked
        checks         : individual check results
        reason         : human-readable summary
    """
    is_valid: bool
    vc_id:    str
    checks:   dict
    reason:   str

    def display(self):
        icon = "VALID" if self.is_valid else "INVALID"
        print(f"\n  Verification Result  [{icon}]")
        print(f"  {'─'*52}")
        print(f"  Credential : {self.vc_id}")
        print(f"  Conclusion : {self.reason}")
        print(f"  Checks     :")
        for check, passed in self.checks.items():
            mark = "PASS" if passed else "FAIL"
            print(f"    [{mark}]  {check}")
        print(f"  {'─'*52}\n")


# ── Credential Service ────────────────────────────────────────────────────────

class CredentialService:
    """
    Issues, stores, and verifies Verifiable Credentials.

    Works together with DIDRegistry — credentials reference DIDs,
    and verification resolves DIDs from the chain to get public keys.

    Usage:
        svc = CredentialService(registry)

        # University issues a degree to Alice
        vc = svc.issue(
            issuer    = university_identity,
            subject_did = alice.did,
            vc_type   = "UniversityDegree",
            claims    = {"degree": "BSc CS", "grade": "First"},
            valid_days = 3650   # 10 years
        )

        # Employer verifies
        result = svc.verify(vc)
        print(result.is_valid)
    """

    def __init__(self, registry: DIDRegistry):
        self.registry = registry
        self.chain    = registry.chain

    # ── Issue ──────────────────────────────────────────────────────────────

    def issue(self,
              issuer:      Identity,
              subject_did: str,
              vc_type:     str,
              claims:      dict,
              valid_days:  int = 0) -> VerifiableCredential:
        """
        Issue a new Verifiable Credential.

        Steps:
          1. Verify issuer and subject DIDs exist on-chain
          2. Create credential payload
          3. Sign with issuer's ML-DSA private key
          4. Anchor credential hash on blockchain
          5. Return the signed VC

        Args:
            issuer      : the Identity issuing this credential
            subject_did : the DID of who this credential is about
            vc_type     : type of credential e.g. "UniversityDegree"
            claims      : dict of claims e.g. {"degree": "BSc CS"}
            valid_days  : days until expiry (0 = never expires)

        Returns:
            Signed VerifiableCredential

        Example:
            vc = svc.issue(
                issuer      = university,
                subject_did = alice.did,
                vc_type     = "UniversityDegree",
                claims      = {"degree": "BSc CS", "grade": "First"},
                valid_days  = 3650
            )
        """
        # Check issuer DID exists on chain
        issuer_doc = self.registry.resolve(issuer.did)
        if issuer_doc is None:
            raise ValueError(f"Issuer DID {issuer.did} not found on chain")
        if issuer_doc.status == "revoked":
            raise ValueError(f"Issuer DID {issuer.did} has been revoked")

        # Check subject DID exists
        subject_doc = self.registry.resolve(subject_did)
        if subject_doc is None:
            raise ValueError(f"Subject DID {subject_did} not found on chain")

        # Build VC
        issued_at  = time.time()
        expires_at = (issued_at + valid_days * 86400) if valid_days > 0 else 0

        # Generate unique VC ID from content hash
        vc_content = {
            "issuer":     issuer.did,
            "subject":    subject_did,
            "type":       vc_type,
            "claims":     claims,
            "issued_at":  issued_at
        }
        vc_id = "vc:pqc:" + hash_dict(vc_content)[:16]

        vc = VerifiableCredential(
            vc_id        = vc_id,
            type         = vc_type,
            subject_did  = subject_did,
            issuer_did   = issuer.did,
            claims       = claims,
            issued_at    = issued_at,
            expires_at   = expires_at,
            signature_hex= ""       # filled in after signing
        )

        # Sign the payload with issuer's ML-DSA private key
        payload    = vc.signable_payload()
        sig_result = sign_message(payload, issuer.private_key_hex)
        vc.signature_hex = sig_result.signature_hex

        # Anchor on blockchain (store hash + metadata, not the full VC)
        print(f"\n  Issuing credential: {vc_type}")
        print(f"  Issuer : {issuer.did}")
        print(f"  Subject: {subject_did}")
        self.chain.add_block(vc.to_block_data())

        return vc

    # ── Verify ─────────────────────────────────────────────────────────────

    def verify(self, vc: VerifiableCredential) -> VerificationResult:
        """
        Verify a Verifiable Credential.

        Runs 5 checks:
          1. Issuer DID exists on chain
          2. Issuer DID is not revoked
          3. Credential is not expired
          4. Credential is not revoked on-chain
          5. ML-DSA signature is valid

        All 5 must pass for is_valid = True.

        Args:
            vc: the VerifiableCredential to verify

        Returns:
            VerificationResult with detailed check breakdown
        """
        checks = {}

        # Check 1: Issuer DID exists
        issuer_doc = self.registry.resolve(vc.issuer_did)
        checks["issuer_did_exists"] = issuer_doc is not None

        # Check 2: Issuer not revoked
        checks["issuer_not_revoked"] = (
            issuer_doc is not None and issuer_doc.status == "active"
        )

        # Check 3: Not expired
        checks["not_expired"] = not vc.is_expired()

        # Check 4: Not revoked on-chain
        revoked_block = self.chain.find_block("revoked_vc_id", vc.vc_id)
        checks["not_revoked"] = revoked_block is None

        # Check 5: Signature valid
        if issuer_doc and issuer_doc.status == "active":
            payload = vc.signable_payload()
            checks["signature_valid"] = verify_signature(
                payload,
                vc.signature_hex,
                issuer_doc.public_key_hex
            )
        else:
            checks["signature_valid"] = False

        # Overall result
        is_valid = all(checks.values())

        # Build reason string
        if is_valid:
            reason = "All checks passed — credential is authentic"
        else:
            failed = [k for k, v in checks.items() if not v]
            reason = f"Failed: {', '.join(failed)}"

        return VerificationResult(
            is_valid = is_valid,
            vc_id    = vc.vc_id,
            checks   = checks,
            reason   = reason
        )

    # ── Revoke Credential ──────────────────────────────────────────────────

    def revoke_credential(self, vc_id: str,
                          reason: str = "Revoked by issuer") -> bool:
        """
        Revoke a credential on-chain.

        Once revoked, verification will fail check 4 (not_revoked).
        Use this when a credential was issued in error or is outdated.

        Args:
            vc_id : the credential ID to revoke
            reason: why it's being revoked

        Returns:
            True if revocation recorded, False otherwise
        """
        print(f"\n  Revoking credential: {vc_id}")
        self.chain.add_block({
            "type":         "CREDENTIAL_REVOKE",
            "revoked_vc_id": vc_id,
            "reason":        reason,
            "revoked_at":    time.time()
        })
        print(f"  Credential revocation recorded on-chain.")
        return True

    # ── List ───────────────────────────────────────────────────────────────

    def get_credentials_for(self, subject_did: str) -> List[dict]:
        """Get all credentials issued to a subject DID."""
        cred_blocks = self.chain.get_blocks_by_type("CREDENTIAL_ISSUE")
        results = []
        for block in cred_blocks:
            if block.data.get("subject_did") == subject_did:
                results.append({
                    "vc_id":    block.data.get("vc_id"),
                    "vc_type":  block.data.get("vc_type"),
                    "issuer":   block.data.get("issuer_did"),
                    "issued_at": block.data.get("issued_at")
                })
        return results
