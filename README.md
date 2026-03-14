# Quantum-Safe Decentralized Identity System (PQC-DID)

A blockchain-based digital identity system secured with **Post-Quantum Cryptography** — resistant to attacks from quantum computers.

Built using NIST-standardised algorithms: **ML-DSA (FIPS 204)** for signatures and **ML-KEM (FIPS 203)** for key encapsulation.

---

## What is this?

Current identity systems (passports, certificates, login tokens) rely on ECDSA/RSA — algorithms that a sufficiently powerful quantum computer can break using **Shor's algorithm**. This project replaces those with quantum-safe alternatives and anchors identity on an immutable blockchain.

**Core idea:** A user registers their ML-DSA public key as a DID (Decentralized Identifier) on a blockchain. Any organisation can issue them a signed Verifiable Credential. Any verifier can check that credential is authentic by resolving the DID from the chain — no central authority, no password, no quantum vulnerability.

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                   User / CLI (demo.py)                  │
└───────────────────────┬─────────────────────────────────┘
                        │
┌───────────────────────▼─────────────────────────────────┐
│              DID Registry  (did_registry.py)            │
│         register · resolve · verify · revoke            │
└───────────┬───────────────────────────┬─────────────────┘
            │                           │
┌───────────▼──────────┐   ┌────────────▼────────────────┐
│  Credential Service  │   │    Blockchain (blockchain.py)│
│   (credentials.py)   │   │  blocks · PoW · chain.json  │
│ issue·verify·revoke  │   └────────────┬────────────────┘
└───────────┬──────────┘                │
            │                           │
┌───────────▼───────────────────────────▼────────────────┐
│              PQC Crypto Engine  (pqc_engine.py)         │
│    ML-DSA-65 sign/verify  ·  ML-KEM-768 encapsulate     │
│         dilithium-py            kyber-py                │
└─────────────────────────────────────────────────────────┘
```

---

## PQC Algorithms Used

| Algorithm | Standard | Purpose | Security Level |
|---|---|---|---|
| ML-DSA-65 (Dilithium3) | NIST FIPS 204 | Digital signatures | Level 3 (~AES-192) |
| ML-KEM-768 (Kyber768) | NIST FIPS 203 | Key encapsulation | Level 3 (~AES-192) |
| SHA3-256 | NIST FIPS 202 | Block hashing | — |

---

## Project Structure

```
pqc-did-system/
├── pqc_engine.py        # Module 1: ML-DSA + ML-KEM crypto primitives
├── blockchain.py        # Module 2: Block, chain, PoW, persistence
├── did_registry.py      # Module 3: DID register, resolve, revoke
├── credentials.py       # Module 4: Issue, verify, revoke VCs
├── demo.py              # Module 5: Interactive CLI demo
├── chain.json           # Live blockchain (auto-generated)
├── session.json         # CLI session state (auto-generated)
└── test_*.py            # Test files for each module
```

---

## Setup

### Requirements
- Python 3.11
- Miniconda (recommended for Windows)

### Install

```bash
# Create environment
conda create -n pqc-did python=3.11 -y
conda activate pqc-did

# Install dependencies
conda install -c conda-forge liboqs -y
pip install dilithium-py kyber-py fastapi uvicorn python-dotenv
```

### Run

```bash
# Interactive CLI
python demo.py

# Run individual module tests
python test_pqc_engine.py
python test_blockchain.py
python test_did_registry.py
python test_credentials.py
```

---

## Demo Walkthrough

```
[1] Register identity   → generates ML-DSA keypair, anchors DID on-chain
[2] Issue credential    → issuer signs a claim about a subject with ML-DSA
[3] Verify credential   → runs 5 checks including quantum-safe signature verify
[4] Revoke DID          → marks identity as revoked on-chain
[5] Revoke credential   → marks credential as revoked on-chain
[6] Show blockchain     → inspect all blocks and their contents
[7] Show DID registry   → list all registered identities
[8] Full auto demo      → runs entire flow automatically
```

---

## Verification Checks

Every `verify(vc)` call runs 5 independent checks:

```
[PASS]  issuer_did_exists     ← issuer registered on blockchain
[PASS]  issuer_not_revoked    ← issuer's identity is still active
[PASS]  not_expired           ← credential within validity period
[PASS]  not_revoked           ← credential not explicitly revoked
[PASS]  signature_valid       ← ML-DSA signature is cryptographically valid
```

All 5 must pass. A quantum computer **cannot** forge check 5.

---

## Why This Project is Unique

- Almost every DID project uses **ECDSA** — broken by quantum computers
- This project uses **NIST-standardised PQC algorithms** (finalised 2024)
- Combines blockchain immutability with post-quantum cryptography
- Fully self-contained — no cloud, no central server, no trust authority
- Implements the **W3C DID specification** format

---

## Modules Built

| Module | File | What it does |
|---|---|---|
| 1 | `pqc_engine.py` | ML-DSA keypair generation, sign, verify, ML-KEM |
| 2 | `blockchain.py` | Blocks, SHA3 chaining, Proof of Work, persistence |
| 3 | `did_registry.py` | DID register, resolve, revoke on-chain |
| 4 | `credentials.py` | Issue, verify (5 checks), expiry, revoke |
| 5 | `demo.py` | Interactive CLI with full user input |

---

## Author

Built as a Semester 6 Blockchain project demonstrating the intersection of post-quantum cryptography and decentralized identity systems.
