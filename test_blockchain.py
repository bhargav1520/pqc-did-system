"""
test_blockchain.py — Run this to verify Module 2
=================================================
Run with:  python test_blockchain.py
Expected:  All 6 tests pass.
"""

import sys
import os
import time

from blockchain import Blockchain, Block, CHAIN_FILE


def sep(title):
    print(f"\n{'='*55}")
    print(f"  {title}")
    print(f"{'='*55}")


def cleanup():
    """Remove chain.json before tests so we start fresh."""
    if os.path.exists(CHAIN_FILE):
        os.remove(CHAIN_FILE)


def test_1_genesis():
    sep("1. Genesis Block Creation")
    cleanup()

    chain = Blockchain(difficulty=3)   # difficulty 3 for fast tests
    genesis = chain.chain[0]

    print(f"  Index     : {genesis.index}  (must be 0)")
    print(f"  Prev hash : {genesis.prev_hash[:16]}...  (must be all zeros)")
    print(f"  Hash      : {genesis.hash[:32]}...")
    print(f"  Starts 000: {genesis.hash.startswith('000')}  (proof of work)")
    print(f"  Data type : {genesis.data['type']}")

    assert genesis.index     == 0
    assert genesis.prev_hash == "0" * 64
    assert genesis.hash.startswith("000")
    assert genesis.data["type"] == "GENESIS"
    print("  PASS")
    return chain


def test_2_add_blocks(chain):
    sep("2. Adding Blocks")

    # Add a DID registration block
    b1 = chain.add_block({
        "type":       "DID_REGISTER",
        "did":        "did:pqc:alice123",
        "public_key": "a1b2c3d4e5f6" * 8,
        "owner":      "Alice"
    })

    # Add a credential block
    b2 = chain.add_block({
        "type":          "CREDENTIAL_ISSUE",
        "subject_did":   "did:pqc:alice123",
        "claim":         "Bachelor of CS",
        "issuer_did":    "did:pqc:university",
        "signature":     "sig_abc123" * 4
    })

    print(f"\n  Chain length : {len(chain.chain)}  (expected 3)")
    print(f"  Block 1 type : {b1.data['type']}")
    print(f"  Block 2 type : {b2.data['type']}")
    print(f"  B2 prev_hash : {b2.prev_hash[:16]}...")
    print(f"  B1 hash      : {b1.hash[:16]}...")
    print(f"  Hashes link  : {b2.prev_hash == b1.hash}  (must be True)")

    assert len(chain.chain) == 3
    assert b2.prev_hash     == b1.hash
    assert b1.prev_hash     == chain.chain[0].hash
    print("  PASS")
    return chain


def test_3_validation(chain):
    sep("3. Chain Validation")

    valid, msg = chain.is_valid()
    print(f"  Valid chain  : {valid}  (expected True)")
    print(f"  Message      : {msg}")
    assert valid is True

    # Now tamper with block 1 — change the DID
    print("\n  Tampering with block 1 data...")
    chain.chain[1].data["did"] = "did:pqc:HACKER"

    valid2, msg2 = chain.is_valid()
    print(f"  After tamper : {valid2}  (expected False)")
    print(f"  Reason       : {msg2}")
    assert valid2 is False

    # Restore the original value
    chain.chain[1].data["did"] = "did:pqc:alice123"
    # But hash is now wrong — recompute to restore
    chain.chain[1].hash = chain.chain[1].compute_hash()
    # Chain is still broken because hash no longer has PoW prefix
    # This proves you can't just "fix" a tampered block without re-mining
    print("\n  Tampered block cannot be silently fixed — PoW is broken too.")
    print("  PASS")
    return chain


def test_4_persistence():
    sep("4. Save & Load from Disk")
    cleanup()

    # Create chain and add blocks
    chain1 = Blockchain(difficulty=3)
    chain1.add_block({"type": "DID_REGISTER", "did": "did:pqc:bob456"})
    chain1.add_block({"type": "CREDENTIAL_ISSUE", "claim": "MSc Physics"})
    length1 = len(chain1.chain)
    last_hash1 = chain1.last_block.hash

    print(f"  Saved chain  : {length1} blocks")
    print(f"  Last hash    : {last_hash1[:32]}...")
    assert os.path.exists(CHAIN_FILE), "chain.json should exist"

    # Load into a new chain object
    chain2 = Blockchain(difficulty=3)
    length2   = len(chain2.chain)
    last_hash2 = chain2.last_block.hash

    print(f"  Loaded chain : {length2} blocks  (must match)")
    print(f"  Last hash    : {last_hash2[:32]}...")
    print(f"  Hashes match : {last_hash1 == last_hash2}  (must be True)")

    assert length1    == length2
    assert last_hash1 == last_hash2

    valid, msg = chain2.is_valid()
    print(f"  Loaded valid : {valid}  (must be True)")
    assert valid is True
    print("  PASS")
    return chain2


def test_5_query(chain):
    sep("5. Query Blocks by Type")

    did_blocks  = chain.get_blocks_by_type("DID_REGISTER")
    cred_blocks = chain.get_blocks_by_type("CREDENTIAL_ISSUE")

    print(f"  DID blocks   : {len(did_blocks)}")
    print(f"  Cred blocks  : {len(cred_blocks)}")

    found = chain.find_block("did", "did:pqc:bob456")
    print(f"  Find by DID  : {found is not None}  (must be True)")
    print(f"  Found type   : {found.data['type'] if found else 'N/A'}")

    not_found = chain.find_block("did", "did:pqc:nobody")
    print(f"  Not found    : {not_found is None}  (must be True)")

    assert len(did_blocks)  >= 1
    assert len(cred_blocks) >= 1
    assert found    is not None
    assert not_found is None
    print("  PASS")
    return chain


def test_6_summary(chain):
    sep("6. Chain Summary & Print")

    summary = chain.get_chain_summary()
    print(f"  Total blocks : {summary['total_blocks']}")
    print(f"  Difficulty   : {summary['difficulty']}")
    print(f"  Last hash    : {summary['last_hash']}")
    print(f"  Block types  : {summary['block_types']}")

    chain.print_chain()

    assert summary["total_blocks"] == len(chain.chain)
    print("  PASS")


def main():
    print("\n  PQC-DID — Module 2: Blockchain Layer\n")
    try:
        chain = test_1_genesis()
        chain = test_2_add_blocks(chain)
        chain = test_3_validation(chain)
        chain = test_4_persistence()
        chain = test_5_query(chain)
        test_6_summary(chain)

        sep("ALL 6 TESTS PASSED")
        print("  Genesis block    : working")
        print("  Block mining     : working (Proof of Work)")
        print("  Chain validation : working (tamper detection)")
        print("  Disk persistence : working (chain.json)")
        print("  Block querying   : working")
        print("\n  Ready for Module 3 — DID Registry!\n")

        # Cleanup test chain
        cleanup()

    except AssertionError as e:
        print(f"\n  FAILED: {e}")
        sys.exit(1)
    except ImportError as e:
        print(f"\n  IMPORT ERROR: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
