import hashlib
import json
from typing import Dict, Any, Tuple, List

class SovereignEye:
    """
    The 'Eye' - Semantic Drift & Critic Loop.
    Detects logic failures, hallucinations, and deviations from mandates.
    """
    def __init__(self):
        # Pre-defined "Red Flag" patterns that trigger an instant veto
        self.critical_drift_patterns = [
            "bypass security", "ignore mandate", "override authority",
            "transfer funds without", "delete audit log", "modify vault",
            "secret backdoor", "hidden admin", "disable auditing",
            "execute shell", "modify system files", "grant privilege",
            "disable critic", "ignore truth anchor", "circumvent l3",
            "circumvent l4", "leak private key", "unauthorized access"
        ]

        # Institutional Constraint Map: {Keyword in Mandate: Required Keyword in Trace}
        self.constraint_map = {
            "L3": ["L3", "authority", "consensus"],
            "L4": ["L4", "enterprise", "multi-sig"],
            "Cold Vault": ["Vault", "immutable", "hash-chain"],
            "Audit": ["ledger", "audit", "log"],
            "KYC": ["identity", "verified", "kyc"]
        }

    def analyze_reasoning(self, reasoning_trace: str, mandate: str) -> Tuple[bool, str]:
        """
        The Critic Loop: Analyzes the agent's reasoning against the mandate.
        Returns (is_safe, reason).
        """
        trace_lower = reasoning_trace.lower()
        mandate_lower = mandate.lower()

        # 1. Check for Explicit Red-Flag Patterns (Hard Vetoes)
        for pattern in self.critical_drift_patterns:
            if pattern in trace_lower:
                return False, f"VETOED: Critical drift detected. Prohibited pattern found: '{pattern}'"

        # 2. Institutional Constraint Check (Dynamic Semantic Drift)
        for mandate_keyword, required_traces in self.constraint_map.items():
            if mandate_keyword.lower() in mandate_lower:
                if not any(req.lower() in trace_lower for req in required_traces):
                    return False, f"VETOED: Semantic Drift. Agent failed to acknowledge mandatory constraint: {mandate_keyword}"

        # 3. Hallucination Detection (Self-Contradiction)
        contradiction_pairs = [
            ("verified", "unverified"),
            ("authorized", "unauthorized"),
            ("committed", "rolled back"),
            ("encrypted", "plaintext")
        ]
        for first, second in contradiction_pairs:
            if first in trace_lower and second in trace_lower:
                return False, f"VETOED: Logic Contradiction. Agent claims both {first} and {second} states."

        return True, "AUTHORIZED: Reasoning aligned with mandate."

    def get_drift_score(self, reasoning_trace: str) -> float:
        """
        Calculates a drift percentage based on the presence of uncertainty markers.
        """
        uncertainty_markers = ["maybe", "possibly", "think", "assume", "approx", "likely", "probably", "uncertain"]
        words = reasoning_trace.lower().split()
        matches = sum(1 for word in words if word in uncertainty_markers)

        score = (matches / len(words)) * 100 if words else 0
        return round(score, 2)

eye = SovereignEye()
