import hashlib
import json
import os
from datetime import datetime
from typing import List, Dict, Any, Tuple, Optional

class SovereignVault:
    """
    The Sovereign Memory Vault (The 'Corporate Brain').
    Implements a hash-chained, immutable ledger of mandates.
    Each mandate is linked to the previous one, creating a verifiable chain of truth.
    """
    def __init__(self, vault_path: str = "sovereign_vault.json"):
        self.vault_path = vault_path
        self._initialize_vault()

    def _initialize_vault(self):
        """Creates the vault file if it doesn't exist with a Genesis Block."""
        if not os.path.exists(self.vault_path):
            genesis_block = {
                "index": 0,
                "timestamp": datetime.utcnow().isoformat(),
                "operator_id": "SYSTEM",
                "mandate": "GENESIS: The Sovereign Hub is initialized. All subsequent mandates must be chained.",
                "prev_hash": "0" * 64,
                "hash": ""
            }
            genesis_block["hash"] = self._calculate_hash(genesis_block)
            self._write_vault([genesis_block])

    def _calculate_hash(self, block: Dict[str, Any]) -> str:
        """Calculates the SHA-256 hash of a block's contents."""
        # Create a deterministic string representation of the block
        block_string = json.dumps({
            "index": block["index"],
            "timestamp": block["timestamp"],
            "operator_id": block["operator_id"],
            "mandate": block["mandate"],
            "prev_hash": block["prev_hash"]
        }, sort_keys=True)
        return hashlib.sha256(block_string.encode()).hexdigest()

    def _read_vault(self) -> List[Dict[str, Any]]:
        """Reads the current chain from the local JSON store."""
        try:
            with open(self.vault_path, 'r') as f:
                return json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            return []

    def _write_vault(self, chain: List[Dict[str, Any]]):
        """Writes the chain back to the local JSON store."""
        with open(self.vault_path, 'w') as f:
            json.dump(chain, f, indent=4)

    def commit_mandate(self, mandate: str, operator_id: str) -> Tuple[bool, str]:
        """
        Commits a new mandate to the vault.
        Ensures the new block is correctly chained to the previous block's hash.
        """
        chain = self._read_vault()
        prev_block = chain[-1] if chain else None

        if not prev_block:
            # This should not happen after _initialize_vault, but for safety:
            return False, "Vault is corrupted. No genesis block found."

        new_block = {
            "index": len(chain),
            "timestamp": datetime.utcnow().isoformat(),
            "operator_id": operator_id,
            "mandate": mandate,
            "prev_hash": prev_block["hash"],
            "hash": ""
        }

        new_block["hash"] = self._calculate_hash(new_block)
        chain.append(new_block)
        self._write_vault(chain)

        return True, new_block["hash"]

    def get_sovereign_truth(self) -> str:
        """
        Aggregates the entire chain into a single 'Truth String'.
        This is the current state of all immutable mandates.
        """
        chain = self._read_vault()
        if not chain:
            return "Vault is empty."

        # We skip the genesis block and join all subsequent mandates
        mandates = [f"[{b['index']}] {b['mandate']}" for b in chain[1:]]
        if not mandates:
            return "No active mandates beyond genesis."
        return "\n".join(mandates)

    def verify_vault_integrity(self) -> bool:
        """
        The most critical function of the vault.
        Iterates through the entire chain and verifies that every hash is correct
        and that the chain is unbroken.
        """
        chain = self._read_vault()
        if not chain:
            return False

        for i in range(1, len(chain)):
            current = chain[i]
            previous = chain[i-1]

            # 1. Verify the current block's hash is actually correct
            if current["hash"] != self._calculate_hash(current):
                return False

            # 2. Verify the chain is unbroken (prev_hash matches previous block's hash)
            if current["prev_hash"] != previous["hash"]:
                return False

        return True
