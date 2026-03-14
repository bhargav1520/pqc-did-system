"""
test_pqc_engine.py — Run this to verify your setup
===================================================
Run with:  python test_pqc_engine.py
Expected:  All 6 tests pass.
"""

import sys
import time

from pqc_engine import (
    generate_signing_keypair,
    sign_message,
    verify_signature,
    generate_kem_keypair,
    encapsulate,
    decapsulate,
    hash_data,
    hash_dict,
    get_algorithm_info,
)


def sep(title):
    print(f"\n{'='*55}")
    print(f"  {title}")
    print(f"{'='*55}")


def test_1_algorithm_info():
    sep("1. Algorithm Info")
    info = get_algorithm_info()
    sig  = info["signature"]
    kem  = info["kem"]
    print(f"  Signature : {sig['name']}")
    print(f"  Standard  : {sig['standard']}")
    print(f"  Sec level : {sig['security_level']}  (≈ AES-192)")
    print(f"  PK size   : {sig['public_key_bytes']} bytes")
    print(f"  Sig size  : {sig['signature_bytes']} bytes")
    print(f"  KEM       : {kem['name']}")
    print(f"  Standard  : {kem['standard']}")
    print("  PASS")


def test_2_keygen():
    sep("2. ML-DSA Keypair Generation")
    t0  = time.time()
    kp  = generate_signing_keypair()
    ms  = (time.time() - t0) * 1000
    print(f"  Algorithm : {kp.algorithm}")
    print(f"  PK prefix : {kp.public_key_hex[:40]}...")
    print(f"  SK prefix : {kp.private_key_hex[:40]}...")
    print(f"  Time      : {ms:.1f} ms")
    assert len(kp.public_key_hex) > 0
    assert kp.public_key_hex != kp.private_key_hex
    print("  PASS")
    return kp


def test_3_sign_verify(kp):
    sep("3. Sign & Verify (ML-DSA)")
    msg = "Alice has a Bachelor of Computer Science — issued by MIT"
    print(f"  Message   : '{msg[:50]}...'")

    # Sign
    t0  = time.time()
    res = sign_message(msg, kp.private_key_hex)
    ms  = (time.time() - t0) * 1000
    print(f"  Signature : {res.signature_hex[:40]}...")
    print(f"  Sign time : {ms:.1f} ms")

    # Valid verification
    t0    = time.time()
    valid = verify_signature(msg, res.signature_hex, kp.public_key_hex)
    ms    = (time.time() - t0) * 1000
    print(f"  Valid sig : {valid}  (expected True)   [{ms:.1f} ms]")
    assert valid is True

    # Tampered message
    tampered = msg + " TAMPERED"
    bad1 = verify_signature(tampered, res.signature_hex, kp.public_key_hex)
    print(f"  Tampered  : {bad1}  (expected False)")
    assert bad1 is False

    # Wrong public key
    other = generate_signing_keypair()
    bad2  = verify_signature(msg, res.signature_hex, other.public_key_hex)
    print(f"  Wrong key : {bad2}  (expected False)")
    assert bad2 is False

    print("  PASS")
    return res


def test_4_kem():
    sep("4. ML-KEM Key Encapsulation")

    print("  Bob generates KEM keypair...")
    bob = generate_kem_keypair()
    print(f"  Bob PK    : {bob.public_key_hex[:40]}...")

    print("  Alice encapsulates secret to Bob...")
    t0     = time.time()
    alice  = encapsulate(bob.public_key_hex)
    ms     = (time.time() - t0) * 1000
    print(f"  Alice SS  : {alice.shared_secret_hex[:40]}...")
    print(f"  Ctext     : {alice.ciphertext_hex[:40]}...")
    print(f"  Encap time: {ms:.1f} ms")

    print("  Bob decapsulates...")
    t0        = time.time()
    bob_ss    = decapsulate(alice.ciphertext_hex, bob.private_key_hex)
    ms        = (time.time() - t0) * 1000
    print(f"  Bob SS    : {bob_ss[:40]}...")
    print(f"  Decap time: {ms:.1f} ms")

    match = alice.shared_secret_hex == bob_ss
    print(f"  SS match  : {match}  (expected True)")
    assert match, "Shared secrets must match!"
    print("  PASS")


def test_5_hashing():
    sep("5. SHA3-256 Hashing")
    h1 = hash_data("did:pqc:alice")
    h2 = hash_data("did:pqc:alice")
    h3 = hash_data("did:pqc:bob")
    print(f"  hash(alice) : {h1[:40]}...")
    print(f"  Deterministic: {h1 == h2}  (expected True)")
    print(f"  Different IDs: {h1 != h3}  (expected True)")
    d  = {"name": "Alice", "degree": "CS", "year": 2024}
    dh = hash_dict(d)
    print(f"  hash(dict)  : {dh[:40]}...")
    assert h1 == h2
    assert h1 != h3
    print("  PASS")


def test_6_real_world():
    sep("6. Real Scenario — University issues credential to Alice")

    print("  Generating keypairs for Alice and University...")
    alice      = generate_signing_keypair()
    university = generate_signing_keypair()

    alice_did = "did:pqc:" + hash_data(alice.public_key_hex)[:16]
    uni_did   = "did:pqc:" + hash_data(university.public_key_hex)[:16]

    import json
    credential = {
        "type": "UniversityDegreeCredential",
        "subject_did": alice_did,
        "claim": "Bachelor of Computer Science",
        "issued_by": uni_did,
        "issued_at": "2024-01-15",
        "grade": "First Class"
    }
    cred_json = json.dumps(credential, sort_keys=True)
    print(f"  Credential  : {cred_json[:60]}...")

    # University signs
    sig = sign_message(cred_json, university.private_key_hex)
    print(f"  Signed by university: {sig.signature_hex[:32]}...")

    # Verifier checks against university's PUBLIC key (on-chain)
    valid = verify_signature(cred_json, sig.signature_hex,
                             university.public_key_hex)
    print(f"  Verifier    : {valid}  (credential is authentic)")

    # Alice tries to forge — must fail
    fake     = sign_message(cred_json, alice.private_key_hex)
    is_forged = verify_signature(cred_json, fake.signature_hex,
                                 university.public_key_hex)
    print(f"  Forge attempt: {is_forged}  (must be False)")

    assert valid     is True
    assert is_forged is False
    print("  PASS")


def main():
    print("\n  PQC-DID — Module 1: Crypto Engine")
    print("  ML-DSA (dilithium-py) + ML-KEM (kyber-py)\n")
    try:
        test_1_algorithm_info()
        kp = test_2_keygen()
        test_3_sign_verify(kp)
        test_4_kem()
        test_5_hashing()
        test_6_real_world()

        sep("ALL 6 TESTS PASSED")
        print("  ML-DSA signatures  : working (quantum-safe)")
        print("  ML-KEM encapsulation: working (quantum-safe)")
        print("  SHA3-256 hashing   : working")
        print("\n  Ready for Module 2 — Blockchain Layer!\n")

    except AssertionError as e:
        print(f"\n  FAILED: {e}")
        sys.exit(1)
    except ImportError as e:
        print(f"\n  IMPORT ERROR: {e}")
        print("  Run: pip install dilithium-py kyber-py")
        sys.exit(1)


if __name__ == "__main__":
    main()
