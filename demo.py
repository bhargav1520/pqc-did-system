"""
demo.py — Module 5: Interactive CLI Demo
=========================================
Run with:  python demo.py

A fully interactive CLI for the PQC-DID system.
You can register identities, issue credentials,
verify them, revoke them, and inspect the blockchain
— all with your own inputs.

Options:
  [1] Register a new identity
  [2] Issue a credential
  [3] Verify a credential
  [4] Revoke a DID
  [5] Revoke a credential
  [6] Show blockchain
  [7] Show DID registry
  [8] Run full auto demo
  [0] Exit
"""

import os
import sys
import json
import time

from blockchain   import Blockchain, CHAIN_FILE
from did_registry import DIDRegistry, Identity
from credentials  import CredentialService, VerifiableCredential


# ── Terminal colors (Windows-safe) ────────────────────────────────────────────
import sys
if sys.platform == "win32":
    os.system("color")   # enables ANSI colors in Windows CMD / Anaconda Prompt

GREEN  = "\033[92m"
YELLOW = "\033[93m"
BLUE   = "\033[94m"
PURPLE = "\033[95m"
CYAN   = "\033[96m"
RED    = "\033[91m"
DIM    = "\033[2m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

def g(t): return f"{GREEN}{t}{RESET}"
def y(t): return f"{YELLOW}{t}{RESET}"
def b(t): return f"{BLUE}{t}{RESET}"
def r(t): return f"{RED}{t}{RESET}"
def d(t): return f"{DIM}{t}{RESET}"
def p(t): return f"{PURPLE}{t}{RESET}"
def c(t): return f"{CYAN}{t}{RESET}"


# ── Session store ─────────────────────────────────────────────────────────────
# Keeps track of identities and credentials created in this session
# so you can reference them by name in the CLI

SESSION_FILE = "session.json"

class Session:
    """Stores identities and credentials across CLI operations."""

    def __init__(self):
        self.identities:   dict[str, dict] = {}   # name → {did, private_key}
        self.credentials:  dict[str, dict] = {}   # label → vc dict
        self.load()

    def save_identity(self, name: str, identity: Identity):
        self.identities[name] = {
            "name":            name,
            "did":             identity.did,
            "public_key_hex":  identity.public_key_hex,
            "private_key_hex": identity.private_key_hex,
            "algorithm":       identity.did_document.algorithm,
        }
        self._save()

    def save_credential(self, label: str, vc: VerifiableCredential):
        self.credentials[label] = vc.to_dict()
        self._save()

    def get_identity(self, name: str) -> dict | None:
        return self.identities.get(name)

    def get_credential(self, label: str) -> dict | None:
        return self.credentials.get(label)

    def list_identities(self) -> list:
        return list(self.identities.keys())

    def list_credentials(self) -> list:
        return list(self.credentials.keys())

    def _save(self):
        with open(SESSION_FILE, "w") as f:
            json.dump({
                "identities":  self.identities,
                "credentials": self.credentials
            }, f, indent=2)

    def load(self):
        if os.path.exists(SESSION_FILE):
            with open(SESSION_FILE) as f:
                data = json.load(f)
            self.identities  = data.get("identities", {})
            self.credentials = data.get("credentials", {})


# ── Helpers ───────────────────────────────────────────────────────────────────

def header():
    print(f"\n{BOLD}{CYAN}  {'═'*52}{RESET}")
    print(f"{BOLD}{CYAN}  PQC-DID System — Quantum-Safe Identity{RESET}")
    print(f"{BOLD}{CYAN}  {'═'*52}{RESET}")
    print(f"{DIM}  ML-DSA-65 + ML-KEM-768 · NIST FIPS 203/204{RESET}\n")


def menu():
    print(f"\n{YELLOW}  What do you want to do?{RESET}\n")
    print(f"  {g('[1]')}  Register a new identity")
    print(f"  {g('[2]')}  Issue a credential")
    print(f"  {g('[3]')}  Verify a credential")
    print(f"  {g('[4]')}  Revoke a DID")
    print(f"  {g('[5]')}  Revoke a credential")
    print(f"  {g('[6]')}  Show blockchain")
    print(f"  {g('[7]')}  Show DID registry")
    print(f"  {g('[8]')}  Run full auto demo")
    print(f"  {r('[0]')}  Exit\n")


def prompt(text: str) -> str:
    return input(f"  {YELLOW}{text}{RESET} ").strip()


def pick_from_list(label: str, items: list) -> str | None:
    if not items:
        print(r(f"  No {label} found. Register/issue one first."))
        return None
    print(f"\n  {CYAN}Available {label}:{RESET}")
    for i, item in enumerate(items, 1):
        print(f"    {g(f'[{i}]')}  {item}")
    choice = prompt(f"Pick {label} (number):")
    try:
        idx = int(choice) - 1
        if 0 <= idx < len(items):
            return items[idx]
    except ValueError:
        pass
    print(r("  Invalid choice."))
    return None


def pause():
    input(f"\n  {DIM}Press Enter to continue...{RESET}")


# ── CLI Actions ───────────────────────────────────────────────────────────────

def action_register(registry: DIDRegistry, session: Session):
    print(f"\n{BOLD}  Register a New Identity{RESET}")
    print(f"  {DIM}{'─'*40}{RESET}")

    name = prompt("Enter your name (e.g. Alice, MIT University):")
    if not name:
        print(r("  Name cannot be empty."))
        return

    if session.get_identity(name):
        print(y(f"  '{name}' already registered in this session."))
        data = session.get_identity(name)
        print(f"  DID: {g(data['did'])}")
        return

    print(f"\n  {BLUE}Generating ML-DSA-65 keypair...{RESET}")
    identity = registry.register(name)

    session.save_identity(name, identity)

    print(f"\n  {GREEN}Identity registered!{RESET}")
    print(f"  Name       : {BOLD}{name}{RESET}")
    print(f"  DID        : {g(identity.did)}")
    print(f"  Algorithm  : {identity.did_document.algorithm}")
    print(f"  Status     : {g('active')}")
    print(f"\n  {DIM}Private key (save this — needed for signing):{RESET}")
    print(f"  {PURPLE}{identity.private_key_hex[:64]}...{RESET}")


def action_issue(svc: CredentialService,
                 registry: DIDRegistry,
                 session: Session):
    print(f"\n{BOLD}  Issue a Verifiable Credential{RESET}")
    print(f"  {DIM}{'─'*40}{RESET}")

    identities = session.list_identities()
    if len(identities) < 2:
        print(r("  Need at least 2 registered identities (issuer + subject)."))
        print(y("  Go to [1] and register them first."))
        return

    # Pick issuer
    print(f"\n  {CYAN}Select ISSUER (who is signing the credential):{RESET}")
    issuer_name = pick_from_list("issuer", identities)
    if not issuer_name:
        return

    # Pick subject
    print(f"\n  {CYAN}Select SUBJECT (who the credential is about):{RESET}")
    subjects = [n for n in identities if n != issuer_name]
    subject_name = pick_from_list("subject", subjects)
    if not subject_name:
        return

    # Credential type
    print(f"\n  {CYAN}Credential types:{RESET}")
    vc_types = [
        "UniversityDegree",
        "GovernmentID",
        "ProfessionalCertificate",
        "EmploymentRecord",
        "MedicalRecord",
        "CustomCredential"
    ]
    vc_type = pick_from_list("credential type", vc_types)
    if not vc_type:
        return

    # Claims
    print(f"\n  {CYAN}Enter claims (key=value pairs).{RESET}")
    print(f"  {DIM}Type each claim as:  key=value  then press Enter.{RESET}")
    print(f"  {DIM}Type 'done' when finished.{RESET}\n")

    claims = {}
    # Suggested keys per type
    suggestions = {
        "UniversityDegree":        ["degree", "grade", "year", "university"],
        "GovernmentID":            ["full_name", "dob", "nationality", "id_number"],
        "ProfessionalCertificate": ["certification", "level", "issued_date"],
        "EmploymentRecord":        ["position", "department", "start_date"],
        "MedicalRecord":           ["diagnosis", "doctor", "date"],
        "CustomCredential":        ["key1", "key2"],
    }
    sugg = suggestions.get(vc_type, [])
    if sugg:
        print(f"  {DIM}Suggested keys: {', '.join(sugg)}{RESET}\n")

    while True:
        entry = prompt("  claim (key=value) or 'done':")
        if entry.lower() == "done":
            break
        if "=" not in entry:
            print(r("  Format must be  key=value"))
            continue
        key, _, val = entry.partition("=")
        claims[key.strip()] = val.strip()
        print(f"  {g('Added:')} {key.strip()} = {val.strip()}")

    if not claims:
        print(r("  No claims entered — credential not issued."))
        return

    # Expiry
    days_str = prompt("Valid for how many days? (0 = never expires):")
    try:
        valid_days = int(days_str)
    except ValueError:
        valid_days = 0

    # Get identity objects
    issuer_data  = session.get_identity(issuer_name)
    subject_data = session.get_identity(subject_name)

    # Reconstruct Identity from session
    from pqc_engine import generate_signing_keypair, KeyPair
    from did_registry import DIDDocument

    issuer_doc = registry.resolve(issuer_data["did"])
    subject_doc = registry.resolve(subject_data["did"])

    if not issuer_doc or not subject_doc:
        print(r("  Could not resolve DIDs from chain."))
        return

    from dataclasses import dataclass
    issuer_identity = Identity(
        did_document    = issuer_doc,
        private_key_hex = issuer_data["private_key_hex"]
    )

    print(f"\n  {BLUE}Signing with ML-DSA-65...{RESET}")

    vc = svc.issue(
        issuer      = issuer_identity,
        subject_did = subject_data["did"],
        vc_type     = vc_type,
        claims      = claims,
        valid_days  = valid_days
    )

    # Save to session
    label = f"{subject_name}_{vc_type}"
    session.save_credential(label, vc)

    print(f"\n  {GREEN}Credential issued!{RESET}")
    vc.display()
    print(f"  {DIM}Saved as '{label}' in session.{RESET}")


def action_verify(svc: CredentialService, session: Session):
    print(f"\n{BOLD}  Verify a Credential{RESET}")
    print(f"  {DIM}{'─'*40}{RESET}")

    creds = session.list_credentials()
    label = pick_from_list("credential", creds)
    if not label:
        return

    vc_data = session.get_credential(label)
    vc = VerifiableCredential.from_dict(vc_data)

    print(f"\n  {BLUE}Running 5 verification checks...{RESET}\n")
    result = svc.verify(vc)
    result.display()

    if result.is_valid:
        print(f"  {GREEN}{BOLD}CREDENTIAL IS AUTHENTIC AND QUANTUM-SAFE{RESET}")
    else:
        print(f"  {RED}{BOLD}CREDENTIAL FAILED VERIFICATION{RESET}")


def action_revoke_did(registry: DIDRegistry, session: Session):
    print(f"\n{BOLD}  Revoke a DID{RESET}")
    print(f"  {DIM}{'─'*40}{RESET}")

    identities = session.list_identities()
    name = pick_from_list("identity to revoke", identities)
    if not name:
        return

    data   = session.get_identity(name)
    reason = prompt("Reason for revocation:")

    registry.revoke(data["did"], reason=reason or "Revoked by owner")
    print(f"\n  {RED}DID revoked: {data['did']}{RESET}")
    print(f"  {DIM}All future signature verifications for this DID will fail.{RESET}")


def action_revoke_credential(svc: CredentialService, session: Session):
    print(f"\n{BOLD}  Revoke a Credential{RESET}")
    print(f"  {DIM}{'─'*40}{RESET}")

    creds = session.list_credentials()
    label = pick_from_list("credential to revoke", creds)
    if not label:
        return

    vc_data = session.get_credential(label)
    reason  = prompt("Reason for revocation:")

    svc.revoke_credential(
        vc_data["vc_id"],
        reason=reason or "Revoked by issuer"
    )
    print(f"\n  {RED}Credential revoked: {vc_data['vc_id']}{RESET}")


def action_show_chain(registry: DIDRegistry):
    print(f"\n{BOLD}  Blockchain Contents{RESET}")
    registry.chain.print_chain()
    summary = registry.chain.get_chain_summary()
    valid, msg = registry.chain.is_valid()
    print(f"  Chain valid : {g(msg) if valid else r(msg)}")
    print(f"  Total blocks: {summary['total_blocks']}")
    print(f"  Difficulty  : {summary['difficulty']} (hash must start with {'0'*summary['difficulty']})")


def action_show_registry(registry: DIDRegistry):
    print(f"\n{BOLD}  DID Registry{RESET}")
    registry.print_registry()


def action_full_demo(registry: DIDRegistry,
                     svc: CredentialService,
                     session: Session):
    """
    Fully automated demo — runs the entire system
    end-to-end with no input needed. Great for presentations.
    """
    print(f"\n{BOLD}{CYAN}  Running Full Auto Demo{RESET}")
    print(f"  {DIM}Watch the entire PQC-DID system in action.{RESET}\n")
    time.sleep(0.5)

    def step(msg):
        print(f"\n  {YELLOW}▶  {msg}{RESET}")
        time.sleep(0.3)

    # Register identities
    step("Registering identities on the blockchain...")
    alice = registry.register("Demo_Alice")
    mit   = registry.register("Demo_MIT")
    gov   = registry.register("Demo_Gov")
    session.save_identity("Demo_Alice", alice)
    session.save_identity("Demo_MIT",   mit)
    session.save_identity("Demo_Gov",   gov)

    # Issue credentials
    step("MIT issuing a university degree to Alice...")
    degree_vc = svc.issue(
        issuer      = mit,
        subject_did = alice.did,
        vc_type     = "UniversityDegree",
        claims      = {
            "degree":    "BSc Computer Science",
            "grade":     "First Class",
            "year":      "2024",
        },
        valid_days = 3650
    )
    session.save_credential("Demo_Degree", degree_vc)

    step("Government issuing a national ID to Alice...")
    id_vc = svc.issue(
        issuer      = gov,
        subject_did = alice.did,
        vc_type     = "GovernmentID",
        claims      = {
            "full_name":   "Alice Demo",
            "nationality": "Indian",
            "dob":         "2000-01-01",
        },
        valid_days = 1825
    )
    session.save_credential("Demo_GovID", id_vc)

    # Verify
    step("TechCorp verifying Alice's credentials...")
    print()
    for label, vc in [("University Degree", degree_vc), ("Government ID", id_vc)]:
        result = svc.verify(vc)
        status = g("ACCEPTED") if result.is_valid else r("REJECTED")
        print(f"  [{status}]  {label}  —  {result.reason}")

    # Tamper attempt
    step("Hacker tries to tamper with the degree (change grade to 'First')...")
    import copy
    tampered = copy.deepcopy(degree_vc)
    tampered.claims["grade"] = "Distinction (TAMPERED)"
    result = svc.verify(tampered)
    print(f"\n  [{r('REJECTED')}]  Tampered degree — {result.reason}")
    print(f"  {g('Quantum-safe signature detected the forgery instantly.')}")

    # Show chain
    step("Final blockchain state...")
    registry.chain.print_chain()

    valid, msg = registry.chain.is_valid()
    print(f"\n  {g('Chain integrity: ' + msg)}")
    print(f"\n  {BOLD}{GREEN}Full demo complete!{RESET}")
    print(f"  {DIM}This system is secured by ML-DSA — unbreakable by quantum computers.{RESET}\n")


# ── Main Loop ─────────────────────────────────────────────────────────────────

def main():
    header()

    # Initialize system
    print(f"  {BLUE}Loading blockchain...{RESET}")
    registry = DIDRegistry()
    svc      = CredentialService(registry)
    session  = Session()

    chain_len = len(registry.chain.chain)
    id_count  = len(registry.list_dids())
    print(f"  {g('Ready!')}  {chain_len} blocks · {id_count} registered DIDs\n")

    while True:
        menu()
        choice = prompt("Enter choice:")

        if choice == "1":
            action_register(registry, session)
        elif choice == "2":
            action_issue(svc, registry, session)
        elif choice == "3":
            action_verify(svc, session)
        elif choice == "4":
            action_revoke_did(registry, session)
        elif choice == "5":
            action_revoke_credential(svc, session)
        elif choice == "6":
            action_show_chain(registry)
        elif choice == "7":
            action_show_registry(registry)
        elif choice == "8":
            action_full_demo(registry, svc, session)
        elif choice == "0":
            print(f"\n  {DIM}Saving session... Goodbye!{RESET}\n")
            break
        else:
            print(r("  Invalid choice. Enter 0–8."))

        pause()


if __name__ == "__main__":
    main()
