import os
import secrets
import hashlib
from datetime import datetime, timedelta
from typing import Optional

class IdentityManager:
    """
    Handles the generation and verification of Sovereign IDs and API Keys.
    """
    def __init__(self):
        # In production, these would be stored in a secure encrypted DB
        # For now, we use a local mapping for the demonstration
        self._key_store = {} # email -> api_key

    def generate_sov_id(self, email: str) -> str:
        """
        Generates a deterministic, cryptographically tied operator identity.
        Format: SOV-XXXX-XXXX-XXXX
        """
        email = email.lower().strip()
        hash_digest = hashlib.sha256(email.encode()).hexdigest().upper()
        # Create a structured ID: SOV-First4-Mid4-Last4
        return f"SOV-{hash_digest[0:4]}-{hash_digest[4:8]}-{hash_digest[8:12]}"

    def create_api_key(self, email: str) -> str:
        """
        Generates a secure, random API key for an agent.
        """
        email = email.lower().strip()
        api_key = f"sk_sov_{secrets.token_urlsafe(32)}"
        self._key_store[email] = api_key
        return api_key

    def verify_api_key(self, email: str, provided_key: str) -> bool:
        """
        Verifies if the provided API key matches the stored key for the email.
        """
        email = email.lower().strip()
        stored_key = self._key_store.get(email)
        if not stored_key:
            return False
        return secrets.compare_digest(stored_key, provided_key)

    def get_id_for_email(self, email: str) -> str:
        return self.generate_sov_id(email)

id_manager = IdentityManager()
