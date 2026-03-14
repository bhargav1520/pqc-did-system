"""
did_registry.py — Module 3: DID Registry
=========================================
Decentralized Identity (DID) registry anchored on the blockchain.

What is a DID?
  A DID (Decentralized Identifier) is a globally unique ID that:
    - Is owned and controlled by the user (no central authority)
    - Is anchored on a blockchain (tamper-proof)
    - Contains the user's public key (so anyone can verify their signatures)
    - Follows the W3C DID specification (industry standard)

Format:  did:pqc:<16-char-hash>
Example: did:pqc:a3f9bc2e14d87c01

How it works:
  1. User generates an ML-DSA keypair (pqc_engine.py)
  2. User registers their public key → stored on-chain as a DID Document
  3. Anyone can resolve a DID → get the public key from the chain
  4. Anyone can verify signatures using that public key
"""

import json
import time
from dataclasses import dataclass, asdict
from typing import Optional

from pqc_engine  import (generate_signing_keypair, sign_message,
                          verify_signature, hash_data, KeyPair)
from blockchain  import Blockchain


# ── DID Document ───────────────────────────────────────────────────────────────

@dataclass
class DIDDocument:
    """
    A W3C-compatible DID Document.

    This is what gets stored on-chain for every registered identity.
    It contains the public key needed to verify any signature by this user.

    W3C DID spec: https://www.w3.org/TR/did-core/

    Fields:
        did             : the unique identifier  e.g. did:pqc:a3f9bc2e14d87c01
        owner_name      : human-readable name (optional, for display)
        public_key_hex  : ML-DSA public key — used to verify signatures
        algorithm       : the PQC algorithm used
        created_at      : Unix timestamp when registered
        status          : "active" or "revoked"
    """
    did:            str
    owner_name:     str
    public_key_hex: str
    algorithm:      str
    created_at:     float
    status:         str = "active"

    def to_dict(self) -> dict:
        return asdict(self)

    def to_block_data(self) -> dict:
        """Format for storing on-chain as a block payload."""
        d = self.to_dict()
        d["type"] = "DID_REGISTER"
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "DIDDocument":
        d = {k: v for k, v in d.items() if k != "type"}
        return cls(**d)

    def display(self):
        """Pretty print the DID Document."""
        print(f"\n  DID Document")
        print(f"  {'─'*48}")
        print(f"  DID        : {self.did}")
        print(f"  Owner      : {self.owner_name}")
        print(f"  Algorithm  : {self.algorithm}")
        print(f"  Status     : {self.status}")
        print(f"  Created    : {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(self.created_at))}")
        print(f"  Public key : {self.public_key_hex[:48]}...")
        print(f"  {'─'*48}\n")


# ── Identity ───────────────────────────────────────────────────────────────────

@dataclass
class Identity:
    """
    A user's full identity — DID Document + private key.

    The DID Document is public (stored on-chain).
    The private key is secret (kept by the user only).

    In a real system, the private key would be stored in a
    hardware wallet or encrypted keystore — never on the chain.
    """
    did_document:    DIDDocument
    private_key_hex: str          # NEVER stored on-chain

    @property
    def did(self) -> str:
        return self.did_document.did

    @property
    def public_key_hex(self) -> str:
        return self.did_document.public_key_hex

    def sign(self, message: str):
        """Sign a message using this identity's private key."""
        return sign_message(message, self.private_key_hex)


# ── DID Registry ───────────────────────────────────────────────────────────────

class DIDRegistry:
    """
    The on-chain DID Registry.

    Manages registration and resolution of DIDs on the blockchain.
    Any user can register a DID. Any user can resolve (look up) any DID.
    No central authority — the blockchain is the source of truth.

    Usage:
        registry = DIDRegistry()

        # Register a new identity
        alice = registry.register("Alice")

        # Resolve a DID to get the public key
        doc = registry.resolve(alice.did)
        print(doc.public_key_hex)
    """

    def __init__(self, chain: Blockchain = None):
        """
        Args:
            chain: existing Blockchain instance, or None to create new one
        """
        self.chain = chain if chain else Blockchain()

    # ── Registration ───────────────────────────────────────────────────────

    def register(self, owner_name: str,
                 keypair: KeyPair = None) -> Identity:
        """
        Register a new identity on the blockchain.

        Steps:
          1. Generate an ML-DSA keypair (or use provided one)
          2. Derive the DID from the public key hash
          3. Create a DID Document
          4. Store the DID Document on-chain (mine a block)
          5. Return the Identity (DID Doc + private key)

        Args:
            owner_name : display name for this identity
            keypair    : optional — provide existing keypair,
                         otherwise a fresh one is generated

        Returns:
            Identity with DID Document and private key

        Example:
            alice = registry.register("Alice")
            print(alice.did)  # did:pqc:a3f9bc2e14d87c01
        """
        # Step 1: Generate keypair
        if keypair is None:
            keypair = generate_signing_keypair()

        # Step 2: Derive DID from public key
        # Hash the public key → take first 16 chars → prefix with did:pqc:
        did = "did:pqc:" + hash_data(keypair.public_key_hex)[:16]

        # Check if DID already exists
        if self.resolve(did) is not None:
            raise ValueError(f"DID {did} is already registered")

        # Step 3: Create DID Document
        did_doc = DIDDocument(
            did            = did,
            owner_name     = owner_name,
            public_key_hex = keypair.public_key_hex,
            algorithm      = keypair.algorithm,
            created_at     = time.time(),
            status         = "active"
        )

        # Step 4: Store on-chain
        print(f"\n  Registering DID for {owner_name}...")
        print(f"  DID: {did}")
        self.chain.add_block(did_doc.to_block_data())

        # Step 5: Return identity (private key stays with user)
        return Identity(
            did_document    = did_doc,
            private_key_hex = keypair.private_key_hex
        )

    # ── Resolution ─────────────────────────────────────────────────────────

    def resolve(self, did: str) -> Optional[DIDDocument]:
        """
        Resolve a DID — look up its DID Document from the blockchain.

        This is how any verifier gets the public key for a DID.
        No central server needed — the chain is the directory.

        Args:
            did: the DID to look up  e.g. "did:pqc:a3f9bc2e14d87c01"

        Returns:
            DIDDocument if found and active, None if not found

        Example:
            doc = registry.resolve("did:pqc:a3f9bc2e14d87c01")
            if doc:
                print(doc.public_key_hex)
        """
        block = self.chain.find_block("did", did)
        if block is None:
            return None

        doc = DIDDocument.from_dict(block.data)

        # Check for revocation — find the latest status update
        revocation_block = self.chain.find_block("revoked_did", did)
        if revocation_block is not None:
            doc.status = "revoked"

        return doc

    def resolve_public_key(self, did: str) -> Optional[str]:
        """
        Shortcut — resolve a DID and return just the public key hex.

        Returns None if DID not found or revoked.
        """
        doc = self.resolve(did)
        if doc is None or doc.status == "revoked":
            return None
        return doc.public_key_hex

    # ── Verification ───────────────────────────────────────────────────────

    def verify_did_signature(self, did: str,
                              message: str,
                              signature_hex: str) -> bool:
        """
        Verify that a message was signed by the owner of a DID.

        This is the core verification flow:
          1. Resolve the DID → get public key from chain
          2. Verify the ML-DSA signature using that public key

        No need to trust the signer — the blockchain is the authority.

        Args:
            did          : the claimed signer's DID
            message      : the message that was signed
            signature_hex: the ML-DSA signature

        Returns:
            True if signature is valid for this DID, False otherwise
        """
        pub_key = self.resolve_public_key(did)
        if pub_key is None:
            return False
        return verify_signature(message, signature_hex, pub_key)

    # ── Revocation ─────────────────────────────────────────────────────────

    def revoke(self, did: str, reason: str = "Revoked by owner") -> bool:
        """
        Revoke a DID — mark it as invalid on the blockchain.

        Once revoked, the DID can no longer be used to verify signatures.
        Revocation is permanent and stored on-chain.

        Args:
            did   : the DID to revoke
            reason: why it was revoked

        Returns:
            True if successfully revoked, False if DID not found
        """
        doc = self.resolve(did)
        if doc is None:
            print(f"  DID {did} not found — cannot revoke")
            return False

        print(f"\n  Revoking DID: {did}")
        self.chain.add_block({
            "type":        "DID_REVOKE",
            "revoked_did": did,
            "reason":      reason,
            "revoked_at":  time.time()
        })
        print(f"  Revocation recorded on-chain.")
        return True

    # ── List ───────────────────────────────────────────────────────────────

    def list_dids(self) -> list:
        """Return all registered DIDs with their status."""
        did_blocks = self.chain.get_blocks_by_type("DID_REGISTER")
        results    = []
        for block in did_blocks:
            did = block.data.get("did")
            doc = self.resolve(did)
            if doc:
                results.append({
                    "did":    doc.did,
                    "owner":  doc.owner_name,
                    "status": doc.status
                })
        return results

    def print_registry(self):
        """Pretty-print all registered DIDs."""
        dids = self.list_dids()
        print(f"\n  DID Registry  ({len(dids)} identities)")
        print(f"  {'─'*54}")
        for d in dids:
            status_icon = "ACTIVE" if d["status"] == "active" else "REVOKED"
            print(f"  [{status_icon}]  {d['owner']:<15}  {d['did']}")
        print(f"  {'─'*54}\n")
