"""
pqc_engine.py — Post-Quantum Cryptography Engine
=================================================
Uses pure-Python PQC libraries (no C compiler needed on Windows):
  - dilithium-py  : ML-DSA (Dilithium3) — digital signatures
  - kyber-py      : ML-KEM (Kyber768)   — key encapsulation

Same algorithms as NIST FIPS 203/204 — just different Python bindings.
"""

import hashlib
import json
import os
from dataclasses import dataclass, asdict

# ML-DSA (Dilithium3 = security level 3, same as ML-DSA-65)
from dilithium_py.dilithium import Dilithium3

# ML-KEM (Kyber768 = security level 3, same as ML-KEM-768)
from kyber_py.kyber import Kyber768


# ── Algorithm constants ────────────────────────────────────────────────────────
SIGNATURE_ALGORITHM = "ML-DSA-65 (Dilithium3)"
KEM_ALGORITHM       = "ML-KEM-768 (Kyber768)"


# ── Data classes ───────────────────────────────────────────────────────────────

@dataclass
class KeyPair:
    algorithm:       str
    public_key_hex:  str   # safe to share / store on-chain
    private_key_hex: str   # never share this

    def to_dict(self):
        return asdict(self)

    def public_only(self):
        return {"algorithm": self.algorithm,
                "public_key_hex": self.public_key_hex}


@dataclass
class SignatureResult:
    message_hex:          str
    signature_hex:        str
    algorithm:            str
    signer_public_key_hex: str

    def to_dict(self):
        return asdict(self)


@dataclass
class KEMKeyPair:
    algorithm:       str
    public_key_hex:  str
    private_key_hex: str


@dataclass
class EncapsulationResult:
    shared_secret_hex: str   # use this as an encryption key
    ciphertext_hex:    str   # send this to the recipient


# ── Signature functions (ML-DSA / Dilithium3) ─────────────────────────────────

def generate_signing_keypair() -> KeyPair:
    """
    Generate a fresh ML-DSA keypair.

    Returns public + private keys as hex strings.
    Public key  → store on-chain in the DID document.
    Private key → keep secret on the user's device.

    Example:
        kp = generate_signing_keypair()
        print(kp.public_key_hex)    # share this
        print(kp.private_key_hex)   # keep secret
    """
    pk_bytes, sk_bytes = Dilithium3.keygen()
    return KeyPair(
        algorithm=SIGNATURE_ALGORITHM,
        public_key_hex=pk_bytes.hex(),
        private_key_hex=sk_bytes.hex()
    )


def sign_message(message: str, private_key_hex: str) -> SignatureResult:
    """
    Sign a string message with ML-DSA (Dilithium3).

    The message is UTF-8 encoded before signing.
    Signature is deterministic — same input always gives same output.

    Args:
        message        : any string (credential JSON, block hash, etc.)
        private_key_hex: signer's private key as hex

    Returns:
        SignatureResult with signature_hex and original message_hex

    Example:
        result = sign_message("Alice has a CS degree", kp.private_key_hex)
    """
    message_bytes   = message.encode("utf-8")
    sk_bytes        = bytes.fromhex(private_key_hex)

    signature_bytes = Dilithium3.sign(sk_bytes, message_bytes)

    # Derive public key from private key for the result
    pub_hex = _derive_public_key(private_key_hex)

    return SignatureResult(
        message_hex=message_bytes.hex(),
        signature_hex=signature_bytes.hex(),
        algorithm=SIGNATURE_ALGORITHM,
        signer_public_key_hex=pub_hex
    )


def sign_bytes(data: bytes, private_key_hex: str) -> str:
    """Sign raw bytes (e.g. a block hash). Returns signature as hex."""
    sk_bytes        = bytes.fromhex(private_key_hex)
    signature_bytes = Dilithium3.sign(sk_bytes, data)
    return signature_bytes.hex()


def verify_signature(message: str,
                     signature_hex: str,
                     public_key_hex: str) -> bool:
    """
    Verify an ML-DSA signature.

    Returns True  → message is authentic, signed by owner of public_key_hex.
    Returns False → message was tampered OR wrong key OR forged signature.

    A quantum computer cannot produce a valid signature without the
    private key — this is the core security guarantee of ML-DSA.

    Example:
        ok = verify_signature("Alice has a CS degree",
                              result.signature_hex,
                              kp.public_key_hex)
    """
    try:
        message_bytes   = message.encode("utf-8")
        signature_bytes = bytes.fromhex(signature_hex)
        pk_bytes        = bytes.fromhex(public_key_hex)
        return Dilithium3.verify(pk_bytes, message_bytes, signature_bytes)
    except Exception:
        return False


def verify_bytes(data: bytes,
                 signature_hex: str,
                 public_key_hex: str) -> bool:
    """Verify a signature over raw bytes."""
    try:
        signature_bytes = bytes.fromhex(signature_hex)
        pk_bytes        = bytes.fromhex(public_key_hex)
        return Dilithium3.verify(pk_bytes, data, signature_bytes)
    except Exception:
        return False


# ── Key Encapsulation (ML-KEM / Kyber768) ────────────────────────────────────

def generate_kem_keypair() -> KEMKeyPair:
    """
    Generate a fresh ML-KEM keypair for key encapsulation.

    Used to establish a shared encryption key between two parties
    without ever transmitting the key itself (quantum-safe ECDH).

    Example:
        bob = generate_kem_keypair()
        # Bob shares bob.public_key_hex with Alice
    """
    pk_bytes, sk_bytes = Kyber768.keygen()
    return KEMKeyPair(
        algorithm=KEM_ALGORITHM,
        public_key_hex=pk_bytes.hex(),
        private_key_hex=sk_bytes.hex()
    )


def encapsulate(recipient_public_key_hex: str) -> EncapsulationResult:
    """
    Encapsulate a shared secret using the recipient's public key.

    Alice calls this with Bob's public key.
    She gets a shared_secret and a ciphertext.
    She sends the ciphertext to Bob — he recovers the same secret.
    The shared secret is NEVER transmitted — quantum-safe!

    Returns:
        EncapsulationResult(shared_secret_hex, ciphertext_hex)
    """
    pk_bytes = bytes.fromhex(recipient_public_key_hex)
    shared_secret_bytes, ciphertext_bytes = Kyber768.encaps(pk_bytes)
    return EncapsulationResult(
        shared_secret_hex=shared_secret_bytes.hex(),
        ciphertext_hex=ciphertext_bytes.hex()
    )


def decapsulate(ciphertext_hex: str, private_key_hex: str) -> str:
    """
    Recover the shared secret from a ciphertext using the private key.

    Bob calls this with Alice's ciphertext and his own private key.
    Returns the same shared_secret_hex Alice got from encapsulate().

    Returns:
        shared_secret_hex as string
    """
    ciphertext_bytes    = bytes.fromhex(ciphertext_hex)
    sk_bytes            = bytes.fromhex(private_key_hex)
    shared_secret_bytes = Kyber768.decaps(sk_bytes, ciphertext_bytes)
    return shared_secret_bytes.hex()


# ── Utility / Hashing ─────────────────────────────────────────────────────────

def hash_data(data: str) -> str:
    """SHA3-256 hash of a string. Used for DID identifiers + block hashes."""
    return hashlib.sha3_256(data.encode("utf-8")).hexdigest()


def hash_bytes(data: bytes) -> str:
    """SHA3-256 hash of raw bytes."""
    return hashlib.sha3_256(data).hexdigest()


def hash_dict(data: dict) -> str:
    """
    Deterministic SHA3-256 hash of a dict.
    Keys are sorted so same dict always gives same hash.
    """
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
    return hash_data(canonical)


def get_algorithm_info() -> dict:
    """Metadata about the PQC algorithms in use."""
    return {
        "signature": {
            "name": "ML-DSA-65 (Dilithium3)",
            "standard": "NIST FIPS 204",
            "security_level": 3,
            "public_key_bytes": 1952,
            "private_key_bytes": 4000,
            "signature_bytes": 3293,
            "quantum_safe": True
        },
        "kem": {
            "name": "ML-KEM-768 (Kyber768)",
            "standard": "NIST FIPS 203",
            "security_level": 3,
            "public_key_bytes": 1184,
            "private_key_bytes": 2400,
            "ciphertext_bytes": 1088,
            "quantum_safe": True
        }
    }


# ── Internal helpers ──────────────────────────────────────────────────────────

def _derive_public_key(private_key_hex: str) -> str:
    """
    Extract the public key embedded inside a Dilithium3 private key.
    Dilithium stores pk inside sk at bytes [2528:2528+1952].
    """
    sk_bytes = bytes.fromhex(private_key_hex)
    # Dilithium3 secret key layout: rho(32) + K(32) + tr(64) + s1 + s2 + t0 + pk
    # Public key is the last 1952 bytes of the secret key
    pk_bytes = sk_bytes[-1952:]
    return pk_bytes.hex()
