import hashlib
import uuid
from typing import Dict

class IdentityManager:
    """
    Sovereign ID (The 'Identity' Play)
    Generates and manages unique, cryptographically tied operator identities.
    """
    def __init__(self):
        # In a production system, this would be backed by a DB
        self.identity_registry: Dict[str, str] = {}

    def generate_sovereign_id(self, email: str) -> str:
        """
        Creates a deterministic Sovereign ID based on the email and a system salt.
        Format: SOV-XXXX-XXXX-XXXX
        """
        salt = "SOVEREIGN_HUB_ENTERPRISE_2026"
        hash_obj = hashlib.sha256(f"{email}{salt}".encode())
        hex_digest = hash_obj.hexdigest().upper()

        # Format as a professional institutional ID
        formatted_id = f"SOV-{hex_digest[:4]}-{hex_digest[4:8]}-{hex_digest[8:12]}"
        self.identity_registry[email] = formatted_id
        return formatted_id

    def get_id_for_email(self, email: str) -> str:
        if email in self.identity_registry:
            return self.identity_registry[email]
        return self.generate_sovereign_id(email)
