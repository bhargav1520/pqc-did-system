"""
test_credentials.py — Run this to verify Module 4
==================================================
Run with:  python test_credentials.py
Expected:  All 7 tests pass.
"""

import sys
import os
import time

from blockchain   import Blockchain, CHAIN_FILE
from did_registry import DIDRegistry
from credentials  import CredentialService, VerifiableCredential


def sep(title):
    print(f"\n{'='*55}")
    print(f"  {title}")
    print(f"{'='*55}")


def cleanup():
    if os.path.exists(CHAIN_FILE):
        os.remove(CHAIN_FILE)


def setup():
    """Create registry with Alice, Bob, and MIT University."""
    cleanup()
    registry  = DIDRegistry()
    svc       = CredentialService(registry)

    print("  Setting up identities...")
    alice = registry.register("Alice")
    bob   = registry.register("Bob")
    mit   = registry.register("MIT University")
    gov   = registry.register("Government ID Office")
    print(f"  Alice : {alice.did}")
    print(f"  Bob   : {bob.did}")
    print(f"  MIT   : {mit.did}")
    print(f"  Gov   : {gov.did}")
    return registry, svc, alice, bob, mit, gov


def test_1_issue(svc, mit, alice):
    sep("1. Issue a Verifiable Credential")

    vc = svc.issue(
        issuer      = mit,
        subject_did = alice.did,
        vc_type     = "UniversityDegree",
        claims      = {
            "degree":      "Bachelor of Computer Science",
            "grade":       "First Class Honours",
            "graduated":   "2024-05-15",
            "student_id":  "CS2024001"
        },
        valid_days = 3650   # 10 years
    )

    print(f"\n  VC ID      : {vc.vc_id}")
    print(f"  Type       : {vc.type}")
    print(f"  Subject    : {vc.subject_did}")
    print(f"  Issuer     : {vc.issuer_did}")
    print(f"  Signature  : {vc.signature_hex[:32]}...")
    print(f"  Has expiry : {vc.expires_at > 0}  (must be True)")
    print(f"  Expired    : {vc.is_expired()}  (must be False)")

    assert vc.vc_id.startswith("vc:pqc:")
    assert vc.type         == "UniversityDegree"
    assert vc.subject_did  == alice.did
    assert vc.issuer_did   == mit.did
    assert len(vc.signature_hex) > 0
    assert not vc.is_expired()

    vc.display()
    print("  PASS")
    return vc


def test_2_verify_valid(svc, vc):
    sep("2. Verify a Valid Credential")

    result = svc.verify(vc)
    result.display()

    print(f"  is_valid            : {result.is_valid}  (must be True)")
    print(f"  issuer_did_exists   : {result.checks['issuer_did_exists']}")
    print(f"  issuer_not_revoked  : {result.checks['issuer_not_revoked']}")
    print(f"  not_expired         : {result.checks['not_expired']}")
    print(f"  not_revoked         : {result.checks['not_revoked']}")
    print(f"  signature_valid     : {result.checks['signature_valid']}")

    assert result.is_valid is True
    assert all(result.checks.values())
    print("  PASS")


def test_3_tamper_detection(svc, vc):
    sep("3. Tamper Detection")

    # Tamper with the claims
    print("  Tampering: changing grade to 'Third Class'...")
    import copy
    tampered_vc = copy.deepcopy(vc)
    tampered_vc.claims["grade"] = "Third Class"

    result = svc.verify(tampered_vc)
    result.display()

    print(f"  is_valid        : {result.is_valid}  (must be False)")
    print(f"  signature_valid : {result.checks['signature_valid']}  (must be False)")
    assert result.is_valid is False
    assert result.checks["signature_valid"] is False

    # Tamper with subject DID
    print("  Tampering: changing subject DID...")
    tampered_vc2 = copy.deepcopy(vc)
    tampered_vc2.subject_did = "did:pqc:fakefakefakefake"

    result2 = svc.verify(tampered_vc2)
    print(f"  Wrong subject   : {result2.is_valid}  (must be False)")
    assert result2.is_valid is False
    print("  PASS")


def test_4_multiple_credentials(svc, registry, alice, bob, mit, gov):
    sep("4. Multiple Credential Types")

    # Government ID for Alice
    id_vc = svc.issue(
        issuer      = gov,
        subject_did = alice.did,
        vc_type     = "GovernmentID",
        claims      = {
            "full_name":    "Alice Smith",
            "dob":          "2000-03-14",
            "nationality":  "Indian",
            "id_number":    "ID2024XYZ"
        },
        valid_days = 1825   # 5 years
    )

    # Professional cert for Bob
    cert_vc = svc.issue(
        issuer      = mit,
        subject_did = bob.did,
        vc_type     = "ProfessionalCertificate",
        claims      = {
            "certification": "AWS Solutions Architect",
            "level":         "Professional",
            "issued":        "2024-01-15"
        },
        valid_days = 730    # 2 years
    )

    # Verify both
    r1 = svc.verify(id_vc)
    r2 = svc.verify(cert_vc)

    print(f"\n  Gov ID valid    : {r1.is_valid}  (must be True)")
    print(f"  Cert valid      : {r2.is_valid}  (must be True)")

    # List all credentials for Alice
    alice_creds = svc.get_credentials_for(alice.did)
    print(f"\n  Alice's creds   : {len(alice_creds)}  (must be >= 2)")
    for c in alice_creds:
        print(f"    [{c['vc_type']}]  from {c['issuer'][:24]}...")

    assert r1.is_valid is True
    assert r2.is_valid is True
    assert len(alice_creds) >= 2
    print("  PASS")
    return id_vc, cert_vc


def test_5_expiry(svc, mit, alice):
    sep("5. Credential Expiry")

    # Issue a credential that expired yesterday
    print("  Issuing already-expired credential (expires_at = past)...")
    vc = svc.issue(
        issuer      = mit,
        subject_did = alice.did,
        vc_type     = "ShortTermAccess",
        claims      = {"access": "Lab 101", "level": "Visitor"},
        valid_days  = 1
    )
    # Manually set expired timestamp for test
    vc.expires_at = time.time() - 1   # 1 second in the past

    result = svc.verify(vc)
    result.display()

    print(f"  is_valid     : {result.is_valid}  (must be False — expired)")
    print(f"  not_expired  : {result.checks['not_expired']}  (must be False)")
    assert result.is_valid              is False
    assert result.checks["not_expired"] is False

    # Never-expiring credential
    print("  Issuing never-expiring credential (valid_days=0)...")
    vc2 = svc.issue(
        issuer      = mit,
        subject_did = alice.did,
        vc_type     = "LifetimeAward",
        claims      = {"award": "Distinguished Alumni"},
        valid_days  = 0    # never expires
    )
    r2 = svc.verify(vc2)
    print(f"  No expiry valid: {r2.is_valid}  (must be True)")
    assert r2.is_valid is True
    print("  PASS")
    return vc2


def test_6_revoke_credential(svc, mit, alice):
    sep("6. Revoke a Credential")

    # Issue a credential
    vc = svc.issue(
        issuer      = mit,
        subject_did = alice.did,
        vc_type     = "EmploymentRecord",
        claims      = {"position": "Research Assistant", "dept": "CS"},
    )

    # Verify it's valid
    r1 = svc.verify(vc)
    print(f"  Before revoke : {r1.is_valid}  (must be True)")
    assert r1.is_valid is True

    # Revoke it
    svc.revoke_credential(vc.vc_id, reason="Employment ended")

    # Verify again — must now fail
    r2 = svc.verify(vc)
    result_display = r2
    result_display.display()
    print(f"  After revoke  : {r2.is_valid}  (must be False)")
    print(f"  not_revoked   : {r2.checks['not_revoked']}  (must be False)")
    assert r2.is_valid             is False
    assert r2.checks["not_revoked"] is False
    print("  PASS")


def test_7_full_portfolio_scenario(svc, registry, alice, mit, gov):
    sep("7. Full Portfolio Scenario")
    print("  Alice applies for a job at TechCorp.")
    print("  She presents her degree and government ID.")
    print("  TechCorp verifies both using ONLY the blockchain.\n")

    # Issue degree and ID
    degree_vc = svc.issue(
        issuer      = mit,
        subject_did = alice.did,
        vc_type     = "UniversityDegree",
        claims      = {"degree": "BSc AI", "grade": "Distinction"},
        valid_days  = 3650
    )
    id_vc = svc.issue(
        issuer      = gov,
        subject_did = alice.did,
        vc_type     = "GovernmentID",
        claims      = {"name": "Alice Smith", "dob": "2000-03-14"},
        valid_days  = 1825
    )

    # TechCorp verifies Alice's credentials
    print("  TechCorp verifying Alice's credentials...\n")
    credentials_to_check = [
        ("University Degree", degree_vc),
        ("Government ID",     id_vc),
    ]

    all_valid = True
    for label, vc in credentials_to_check:
        result = svc.verify(vc)
        status = "ACCEPTED" if result.is_valid else "REJECTED"
        print(f"  [{status}]  {label}")
        print(f"            Issuer : {vc.issuer_did[:32]}...")
        print(f"            Reason : {result.reason}\n")
        if not result.is_valid:
            all_valid = False

    print(f"  Overall decision: {'HIRED' if all_valid else 'REJECTED'}")
    assert all_valid is True
    print("  PASS")


def main():
    print("\n  PQC-DID — Module 4: Verifiable Credentials\n")
    try:
        registry, svc, alice, bob, mit, gov = setup()

        vc              = test_1_issue(svc, mit, alice)
        test_2_verify_valid(svc, vc)
        test_3_tamper_detection(svc, vc)
        test_4_multiple_credentials(svc, registry, alice, bob, mit, gov)
        lifetime_vc     = test_5_expiry(svc, mit, alice)
        test_6_revoke_credential(svc, mit, alice)
        test_7_full_portfolio_scenario(svc, registry, alice, mit, gov)

        sep("ALL 7 TESTS PASSED")
        print("  Issue credentials   : working")
        print("  Verify signatures   : working")
        print("  Tamper detection    : working")
        print("  Multiple VC types   : working")
        print("  Expiry checking     : working")
        print("  Credential revoke   : working")
        print("  Full hire scenario  : working")
        print("\n  Ready for Module 5 — CLI Demo!\n")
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
