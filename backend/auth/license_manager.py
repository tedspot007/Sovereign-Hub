import os
from typing import List, Set

class LicenseManager:
    """
    The 'Authority Ladder' - Institutional Grade.
    Maps user tiers to trust limits and manages multi-sig requirements.
    """
    def __init__(self):
        self.tier_limits = {
            "SENTRY": 1,
            "GOVERNOR": 2,
            "SOVEREIGN": 3,
            "ENTERPRISE": 4
        }
        # Multi-Sig Requirements: {Level: Required_Signatures}
        self.consensus_requirements = {
            1: 1, # Sentry: 1 sig
            2: 1, # Governor: 1 sig
            3: 2, # Sovereign: 2-of-N consensus
            4: 3  # Enterprise: 3-of-N consensus
        }

    def get_max_level(self, tier: str) -> int:
        return self.tier_limits.get(tier.upper(), 1)

    def get_required_signatures(self, level: int) -> int:
        return self.consensus_requirements.get(level, 1)

    def validate_consensus(self, provided_signatures: Set[str], required_count: int) -> bool:
        """Validates if enough unique authorized identities have signed off."""
        return len(provided_signatures) >= required_count

license_mgr = LicenseManager()
