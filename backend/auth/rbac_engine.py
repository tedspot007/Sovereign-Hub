from enum import Enum
from typing import Dict, Set, List, Tuple, Optional

class Role(Enum):
    ADMIN = "admin"
    COMPLIANCE = "compliance"
    LEGAL = "legal"
    OPERATOR = "operator"
    AUDITOR = "auditor"

class RBACEngine:
    """
    The 'Hand' - Multi-Sig Authority Engine.
    Implements the L1-L4 Authority Ladder with consensus requirements.
    """
    def __init__(self):
        # Current role assignments: {email: Role}
        self.assignments: Dict[str, Role] = {}

        # Role Hierarchy: Defines which roles inherit the permissions of others.
        # e.g., ADMIN inherits everything, OPERATOR inherits nothing.
        self.hierarchy = {
            Role.ADMIN: {Role.ADMIN, Role.LEGAL, Role.COMPLIANCE, Role.AUDITOR, Role.OPERATOR},
            Role.LEGAL: {Role.LEGAL, Role.OPERATOR},
            Role.COMPLIANCE: {Role.COMPLIANCE, Role.OPERATOR},
            Role.AUDITOR: {Role.AUDITOR, Role.OPERATOR},
            Role.OPERATOR: {Role.OPERATOR},
        }

        # Consensus requirements: {Level: Required_Role_Set}
        # L1: Any single Operator can approve
        # L2: Requires an Operator OR an Auditor
        # L3: Requires BOTH Legal AND Compliance approval
        # L4: Requires Legal, Compliance, AND Admin approval
        self.consensus_requirements = {
            1: {"type": "OR", "roles": [Role.OPERATOR]},
            2: {"type": "OR", "roles": [Role.OPERATOR, Role.AUDITOR]},
            3: {"type": "AND", "roles": [Role.LEGAL, Role.COMPLIANCE]},
            4: {"type": "AND", "roles": [Role.LEGAL, Role.COMPLIANCE, Role.ADMIN]}
        }

    def assign_role(self, email: str, role: Role):
        self.assignments[email.lower()] = role

    def get_role(self, email: str) -> Optional[Role]:
        return self.assignments.get(email.lower())

    def verify_authority(self, requested_level: int, signatures: List[str]) -> Tuple[bool, str]:
        """
        Verifies if a request is authorized based on the Authority Ladder.
        Includes role inheritance to ensure high-tier roles can perform low-tier actions.
        Returns (is_authorized, reason).
        """
        if requested_level < 1 or requested_level > 4:
            return False, "Invalid authority level requested."

        # 1. Identify the requirements for this level
        requirement = self.consensus_requirements.get(requested_level, {"type": "OR", "roles": [Role.OPERATOR]})
        req_type = requirement["type"]
        required_roles = requirement["roles"]

        unique_sigs = set(sig.lower() for sig in signatures)

        # 2. Map signers to their roles and expand based on hierarchy
        provided_roles = set()
        for sig in unique_sigs:
            role = self.get_role(sig)
            if role:
                # Add the role itself and all roles it inherits
                inherited = self.hierarchy.get(role, {role})
                provided_roles.update(inherited)
            else:
                return False, f"VETOED: Unauthorized signer detected ({sig})"

        # 3. Check if provided roles satisfy the required role set
        if req_type == "OR":
            if not any(role in provided_roles for role in required_roles):
                return False, f"VETOED: Consensus failure. Requires one of: {[r.value for r in required_roles]}"
        elif req_type == "AND":
            missing_roles = [r.value for r in required_roles if r not in provided_roles]
            if missing_roles:
                return False, f"VETOED: Institutional Consensus failure. Missing required signatures from: {', '.join(missing_roles)}"

        return True, "AUTHORIZED"

rbac = RBACEngine()
