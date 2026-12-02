import hashlib

class LicenseManager:
    def __init__(self):
        self.licenses = {
            "SEED": {"id_limit": 1, "trust_limit": 0.3},
            "PRO": {"id_limit": 5, "trust_limit": 0.7},
            "ENTERPRISE": {"id_limit": 999, "trust_limit": 1.0},
        }

    def check_identity_limit(self, user_id: str, current_id_count: int, tier: str) -> bool:
        """
        Validates if the user has exceeded their identity limit for their current tier.
        """
        limit = self.licenses.get(tier, {}).get("id_limit", 0)
        return current_id_count < limit

    def validate_trust_for_action(self, trust_score: float, tier: str) -> bool:
        """
        Validates if the agent's trust score is allowed within the user's tier.
        """
        limit = self.licenses.get(tier, {}).get("trust_limit", 0.0)
        return trust_score <= limit
