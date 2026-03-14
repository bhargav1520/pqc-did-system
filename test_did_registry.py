"""
test_did_registry.py — Run this to verify Module 3
===================================================
Run with:  python test_did_registry.py
Expected:  All 7 tests pass.
"""

import sys
import os
import json

from blockchain   import Blockchain, CHAIN_FILE
from did_registry import DIDRegistry, DIDDocument, Identity


def sep(title):
    print(f"\n{'='*55}")
    print(f"  {title}")
    print(f"{'='*55}")


def cleanup():
    if os.path.exists(CHAIN_FILE):
        os.remove(CHAIN_FILE)


def test_1_register():
    sep("1. Register a DID")
    cleanup()

    registry = DIDRegistry()
    alice    = registry.register("Alice")

    print(f"  DID format  : {alice.did}")
    print(f"  Starts with : {alice.did.startswith('did:pqc:')}  (must be True)")
    print(f"  DID length  : {len(alice.did)} chars")
    print(f"  Has priv key: {len(alice.private_key_hex) > 0}  (must be True)")
    print(f"  Has pub key : {len(alice.public_key_hex) > 0}  (must be True)")

    assert alice.did.startswith("did:pqc:")
    assert len(alice.did)             == 24   # did:pqc: + 16 chars
    assert len(alice.private_key_hex) >  0
    assert len(alice.public_key_hex)  >  0

    alice.did_document.display()
    print("  PASS")
    return registry, alice


def test_2_resolve(registry, alice):
    sep("2. Resolve a DID from Chain")

    doc = registry.resolve(alice.did)

    print(f"  Found       : {doc is not None}  (must be True)")
    print(f"  DID matches : {doc.did == alice.did}  (must be True)")
    print(f"  Owner       : {doc.owner_name}")
    print(f"  Status      : {doc.status}  (must be active)")
    print(f"  PK matches  : {doc.public_key_hex == alice.public_key_hex}  (must be True)")

    # Resolve unknown DID
    not_found = registry.resolve("did:pqc:doesnotexist00")
    print(f"  Unknown DID : {not_found is None}  (must be True — not found)")

    assert doc is not None
    assert doc.did            == alice.did
    assert doc.owner_name     == "Alice"
    assert doc.status         == "active"
    assert doc.public_key_hex == alice.public_key_hex
    assert not_found          is None
    print("  PASS")
    return registry, alice


def test_3_multiple_dids(registry, alice):
    sep("3. Register Multiple DIDs")

    bob      = registry.register("Bob")
    uni      = registry.register("MIT University")

    print(f"\n  Alice DID   : {alice.did}")
    print(f"  Bob DID     : {bob.did}")
    print(f"  MIT DID     : {uni.did}")
    print(f"  All unique  : {len({alice.did, bob.did, uni.did}) == 3}  (must be True)")

    assert alice.did != bob.did
    assert bob.did   != uni.did

    registry.print_registry()
    print("  PASS")
    return registry, alice, bob, uni


def test_4_verify_did_signature(registry, alice, bob):
    sep("4. Verify Signature via DID (on-chain lookup)")

    message = "I, Alice, agree to these terms and conditions."
    print(f"  Message     : '{message[:45]}...'")

    # Alice signs the message
    sig = alice.sign(message)
    print(f"  Signed by   : {alice.did}")
    print(f"  Signature   : {sig.signature_hex[:32]}...")

    # Verifier checks — looks up Alice's public key FROM THE CHAIN
    valid = registry.verify_did_signature(
        alice.did,
        message,
        sig.signature_hex
    )
    print(f"  Valid sig   : {valid}  (expected True)")
    assert valid is True

    # Bob tries to claim it was his signature — must fail
    wrong = registry.verify_did_signature(
        bob.did,          # Bob's DID
        message,
        sig.signature_hex # Alice's signature
    )
    print(f"  Bob claims  : {wrong}  (expected False — wrong DID)")
    assert wrong is False

    # Unknown DID — must fail
    unknown = registry.verify_did_signature(
        "did:pqc:fakefakefakefake",
        message,
        sig.signature_hex
    )
    print(f"  Unknown DID : {unknown}  (expected False)")
    assert unknown is False

    print("  PASS")
    return registry, alice, bob


def test_5_revocation(registry, alice, bob):
    sep("5. DID Revocation")

    # Alice's DID is active
    before = registry.resolve(alice.did)
    print(f"  Before revoke: {before.status}  (must be active)")
    assert before.status == "active"

    # Revoke Alice's DID (e.g. key was compromised)
    result = registry.revoke(alice.did, reason="Private key compromised")
    assert result is True

    # After revocation — DID is still resolvable but status = revoked
    after = registry.resolve(alice.did)
    print(f"  After revoke : {after.status}  (must be revoked)")
    assert after.status == "revoked"

    # Signature verification must now FAIL for revoked DID
    msg = "Some important message"
    sig = alice.sign(msg)
    valid = registry.verify_did_signature(alice.did, msg, sig.signature_hex)
    print(f"  Revoked sig  : {valid}  (must be False — DID revoked)")
    assert valid is False

    # Bob's DID is unaffected
    bob_doc = registry.resolve(bob.did)
    print(f"  Bob unaffected: {bob_doc.status}  (must be active)")
    assert bob_doc.status == "active"

    print("  PASS")
    return registry, bob


def test_6_persistence(registry, bob):
    sep("6. Registry Persists Across Restarts")

    bob_did      = bob.did
    chain_length = len(registry.chain.chain)
    print(f"  Chain length : {chain_length} blocks saved")

    # Simulate restart — create new registry from saved chain
    registry2 = DIDRegistry()
    print(f"  After restart: {len(registry2.chain.chain)} blocks loaded")

    doc = registry2.resolve(bob_did)
    print(f"  Bob resolved : {doc is not None}  (must be True)")
    print(f"  Bob status   : {doc.status}  (must be active)")
    print(f"  Bob owner    : {doc.owner_name}")

    assert doc is not None
    assert doc.status     == "active"
    assert doc.owner_name == "Bob"
    assert len(registry2.chain.chain) == chain_length
    print("  PASS")
    return registry2, bob


def test_7_full_flow(registry, bob):
    sep("7. Full Real-World Flow")
    print("  Scenario: Bob signs a document, Verifier checks it")
    print("            using ONLY the DID (no direct key exchange)\n")

    document = json.dumps({
        "contract": "Service Agreement",
        "party":    bob.did,
        "date":     "2024-01-15",
        "terms":    "Bob agrees to provide services for 12 months"
    }, sort_keys=True)

    # Step 1: Bob signs
    print(f"  Step 1: Bob signs contract")
    sig = bob.sign(document)
    print(f"  Signature   : {sig.signature_hex[:32]}...")

    # Step 2: Verifier only has Bob's DID — looks up key from chain
    print(f"\n  Step 2: Verifier resolves {bob.did}")
    doc = registry.resolve(bob.did)
    print(f"  Public key  : {doc.public_key_hex[:32]}...")

    # Step 3: Verify
    print(f"\n  Step 3: Verifier checks signature")
    valid = registry.verify_did_signature(bob.did, document, sig.signature_hex)
    print(f"  Result      : {valid}  (contract is authentic)")

    # Step 4: Tampered contract — must fail
    tampered = document + " TAMPERED"
    invalid  = registry.verify_did_signature(bob.did, tampered, sig.signature_hex)
    print(f"  Tampered    : {invalid}  (must be False)")

    assert valid   is True
    assert invalid is False
    print("\n  PASS")


def main():
    print("\n  PQC-DID — Module 3: DID Registry\n")
    try:
        registry, alice              = test_1_register()
        registry, alice              = test_2_resolve(registry, alice)
        registry, alice, bob, uni    = test_3_multiple_dids(registry, alice)
        registry, alice, bob         = test_4_verify_did_signature(registry, alice, bob)
        registry, bob                = test_5_revocation(registry, alice, bob)
        registry2, bob               = test_6_persistence(registry, bob)
        test_7_full_flow(registry2, bob)

        sep("ALL 7 TESTS PASSED")
        print("  DID registration   : working")
        print("  DID resolution     : working")
        print("  On-chain signature : working")
        print("  DID revocation     : working")
        print("  Chain persistence  : working")
        print("  Full identity flow : working")
        print("\n  Ready for Module 4 — Verifiable Credentials!\n")
        cleanup()

    except AssertionError as e:
        print(f"\n  FAILED: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"\n  ERROR: {e}")
        import traceback; traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
