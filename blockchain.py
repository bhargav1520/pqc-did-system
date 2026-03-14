"""
blockchain.py — Module 2: Mini Blockchain
==========================================
A simple but complete blockchain that stores DID documents
and credentials. Each block is SHA3-256 chained to the previous one.

Features:
  - Genesis block auto-creation
  - Proof of Work mining (difficulty = 4 leading zeros)
  - Full chain validation
  - Save chain to disk (chain.json)
  - Load chain from disk
  - Tamper detection
"""

import hashlib
import json
import time
import os
from dataclasses import dataclass, asdict, field
from typing import List, Optional


# ── Constants ──────────────────────────────────────────────────────────────────
DIFFICULTY    = 4          # number of leading zeros required in hash
CHAIN_FILE    = "chain.json"


# ── Block ──────────────────────────────────────────────────────────────────────

@dataclass
class Block:
    """
    A single block in the chain.

    Fields:
        index      : position in the chain (0 = genesis)
        timestamp  : Unix time when block was created
        data       : the payload — any dict (DID doc, credential, etc.)
        prev_hash  : hash of the previous block — this is what chains them
        nonce      : number incremented during mining until hash meets difficulty
        hash       : SHA3-256 of all above fields combined
    """
    index:      int
    timestamp:  float
    data:       dict
    prev_hash:  str
    nonce:      int  = 0
    hash:       str  = ""

    def compute_hash(self) -> str:
        """
        Compute SHA3-256 hash of this block's contents.
        The hash covers ALL fields except the hash itself.
        Changing ANY field produces a completely different hash.
        """
        block_content = {
            "index":     self.index,
            "timestamp": self.timestamp,
            "data":      self.data,
            "prev_hash": self.prev_hash,
            "nonce":     self.nonce,
        }
        block_string = json.dumps(block_content, sort_keys=True)
        return hashlib.sha3_256(block_string.encode("utf-8")).hexdigest()

    def mine(self, difficulty: int = DIFFICULTY) -> None:
        """
        Proof of Work: keep incrementing nonce until hash
        starts with `difficulty` zeros.

        Example with difficulty=4: hash must start with "0000"
        This makes adding a block computationally expensive,
        preventing spam and making the chain tamper-resistant.
        """
        target = "0" * difficulty
        self.nonce = 0
        self.hash  = self.compute_hash()
        while not self.hash.startswith(target):
            self.nonce += 1
            self.hash = self.compute_hash()

    def is_valid_proof(self, difficulty: int = DIFFICULTY) -> bool:
        """Check if this block's hash meets the difficulty requirement."""
        return (self.hash.startswith("0" * difficulty) and
                self.hash == self.compute_hash())

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Block":
        return cls(**d)


# ── Blockchain ─────────────────────────────────────────────────────────────────

class Blockchain:
    """
    The main blockchain — a linked list of Blocks.

    How it works:
      1. First block is the Genesis block (no previous hash)
      2. Every new block stores the previous block's hash
      3. To add a block, you must mine it (Proof of Work)
      4. Any tampering breaks the hash chain → detected instantly
    """

    def __init__(self, difficulty: int = DIFFICULTY):
        self.difficulty: int    = difficulty
        self.chain:      List[Block] = []

        # Load from disk if exists, otherwise create genesis block
        if os.path.exists(CHAIN_FILE):
            self.load_from_disk()
            print(f"  Loaded existing chain ({len(self.chain)} blocks) from {CHAIN_FILE}")
        else:
            self._create_genesis_block()
            print(f"  New chain created with genesis block.")

    # ── Chain building ──────────────────────────────────────────────────────

    def _create_genesis_block(self) -> None:
        """
        Genesis block = block 0. It has no previous block
        so prev_hash is all zeros. Every blockchain starts here.
        """
        genesis = Block(
            index     = 0,
            timestamp = time.time(),
            data      = {
                "type":    "GENESIS",
                "message": "PQC-DID Blockchain — Genesis Block",
                "version": "1.0"
            },
            prev_hash = "0" * 64   # no previous block
        )
        genesis.mine(self.difficulty)
        self.chain.append(genesis)

    @property
    def last_block(self) -> Block:
        """Returns the most recently added block."""
        return self.chain[-1]

    def add_block(self, data: dict) -> Block:
        """
        Create, mine, and append a new block to the chain.

        Args:
            data: any dict — a DID document, credential, revocation, etc.

        Returns:
            The newly mined block

        Example:
            block = chain.add_block({"type": "DID_REGISTER", "did": "did:pqc:abc"})
        """
        new_block = Block(
            index     = len(self.chain),
            timestamp = time.time(),
            data      = data,
            prev_hash = self.last_block.hash
        )
        print(f"  Mining block {new_block.index}...", end=" ", flush=True)
        t0 = time.time()
        new_block.mine(self.difficulty)
        ms = (time.time() - t0) * 1000
        print(f"mined in {ms:.0f}ms  hash: {new_block.hash[:16]}...")
        self.chain.append(new_block)
        self.save_to_disk()
        return new_block

    # ── Validation ──────────────────────────────────────────────────────────

    def is_valid(self) -> tuple[bool, str]:
        """
        Validate the entire chain.

        Checks:
          1. Every block's hash is correctly computed
          2. Every block's prev_hash matches the actual previous block's hash
          3. Every block's hash meets the difficulty requirement

        Returns:
            (True, "Chain is valid") or (False, "reason for failure")
        """
        for i in range(1, len(self.chain)):
            current  = self.chain[i]
            previous = self.chain[i - 1]

            # Check 1: hash is correctly computed
            if current.hash != current.compute_hash():
                return False, f"Block {i} hash is invalid — data was tampered"

            # Check 2: prev_hash links correctly
            if current.prev_hash != previous.hash:
                return False, f"Block {i} prev_hash doesn't match block {i-1} hash — chain broken"

            # Check 3: proof of work is valid
            if not current.is_valid_proof(self.difficulty):
                return False, f"Block {i} does not meet difficulty requirement"

        return True, "Chain is valid"

    # ── Query ───────────────────────────────────────────────────────────────

    def get_blocks_by_type(self, block_type: str) -> List[Block]:
        """
        Find all blocks where data["type"] == block_type.

        Example:
            did_blocks = chain.get_blocks_by_type("DID_REGISTER")
        """
        return [b for b in self.chain
                if b.data.get("type") == block_type]

    def find_block(self, key: str, value: str) -> Optional[Block]:
        """
        Find the first block where data[key] == value.

        Example:
            block = chain.find_block("did", "did:pqc:abc123")
        """
        for block in self.chain:
            if block.data.get(key) == value:
                return block
        return None

    def get_chain_summary(self) -> dict:
        """Returns a summary of the chain for display."""
        return {
            "total_blocks": len(self.chain),
            "difficulty":   self.difficulty,
            "last_hash":    self.last_block.hash[:16] + "...",
            "block_types":  list({b.data.get("type", "UNKNOWN")
                                  for b in self.chain}),
        }

    # ── Persistence ─────────────────────────────────────────────────────────

    def save_to_disk(self) -> None:
        """Save the entire chain to chain.json."""
        data = {
            "difficulty": self.difficulty,
            "chain":      [b.to_dict() for b in self.chain]
        }
        with open(CHAIN_FILE, "w") as f:
            json.dump(data, f, indent=2)

    def load_from_disk(self) -> None:
        """Load chain from chain.json."""
        with open(CHAIN_FILE, "r") as f:
            data = json.load(f)
        self.difficulty = data["difficulty"]
        self.chain      = [Block.from_dict(b) for b in data["chain"]]

    def print_chain(self) -> None:
        """Pretty-print all blocks in the chain."""
        print(f"\n  {'='*54}")
        print(f"  Blockchain  ({len(self.chain)} blocks, difficulty={self.difficulty})")
        print(f"  {'='*54}")
        for block in self.chain:
            print(f"\n  Block #{block.index}")
            print(f"    Hash      : {block.hash[:32]}...")
            print(f"    Prev hash : {block.prev_hash[:32]}...")
            print(f"    Nonce     : {block.nonce}")
            print(f"    Type      : {block.data.get('type', 'UNKNOWN')}")
            if block.data.get("type") != "GENESIS":
                for k, v in block.data.items():
                    if k != "type":
                        val = str(v)
                        print(f"    {k:<10}: {val[:48]}")
        print(f"\n  {'='*54}\n")
