import hashlib
import json
import os
from datetime import datetime
from typing import List, Dict, Optional, Tuple

class SovereignVault:
    """
    The 'Corporate Brain' - Implements immutable memory tiers with SHA-256 hash-chaining.
    Protects core mandates from 'Context Rot'.
    """
    def __init__(self, storage_path: Optional[str] = None):
        if storage_path is None:
            # Use /tmp for cloud deployments (Railway/Heroku) to avoid permission crashes
            storage_path = "/tmp/sovereign_vault.json" if os.environ.get("RAILWAY_ENVIRONMENT") else "sovereign_vault.json"
        self.storage_path = storage_path
        self.vault = self._load_vault()

    def _load_vault(self) -> Dict:
        if os.path.exists(self.storage_path):
            with open(self.storage_path, 'r') as f:
                return json.load(f)
        return {
            "cold_layer": [], # Immutable Mandates
            "warm_layer": {}, # Working Context
            "ephemeral_layer": {} # Session Data
        }

    def _save_vault(self):
        with open(self.storage_path, 'w') as f:
            json.dump(self.vault, f, indent=4)

    def _calculate_hash(self, data: str, prev_hash: str = "") -> str:
        payload = f"{prev_hash}{data}".encode('utf-8')
        return hashlib.sha256(payload).hexdigest()

    def commit_mandate(self, mandate: str, operator_id: str) -> Tuple[bool, str]:
        """
        Commits a core mandate to the Cold Layer.
        Immutable: Once written, it can only be appended to, never edited.
        """
        prev_hash = self.vault["cold_layer"][-1]["hash"] if self.vault["cold_layer"] else "GENESIS"
        new_hash = self._calculate_hash(mandate, prev_hash)

        entry = {
            "timestamp": datetime.utcnow().isoformat(),
            "operator": operator_id,
            "mandate": mandate,
            "hash": new_hash,
            "prev_hash": prev_hash
        }

        self.vault["cold_layer"].append(entry)
        self._save_vault()
        return True, new_hash

    def get_sovereign_truth(self) -> List[str]:
        """Returns all immutable mandates for agent context injection."""
        return [entry["mandate"] for entry in self.vault["cold_layer"]]

    def update_working_memory(self, key: str, value: str, tier: str = "warm"):
        """Updates the fluid layers of the brain."""
        if tier == "warm":
            self.vault["warm_layer"][key] = value
        else:
            self.vault["ephemeral_layer"][key] = value
        self._save_vault()

    def verify_vault_integrity(self) -> bool:
        """
        Performs a full hash-chain audit.
        If any mandate was tampered with, the chain breaks.
        """
        prev_hash = "GENESIS"
        for entry in self.vault["cold_layer"]:
            # Re-calculate the hash of the current mandate using the PREVIOUS entry's hash
            actual_hash = self._calculate_hash(entry["mandate"], prev_hash)

            if actual_hash != entry["hash"]:
                return False # TAMPERED

            prev_hash = entry["hash"]

        return True
        return True
