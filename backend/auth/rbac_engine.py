from typing import List, Set, Dict, Optional
from enum import Enum

class Role(Enum):
    ADMIN = "admin"           # Can manage users and tiers
    COMPLIANCE = "compliance" # Can audit ledger but not write mandates
    LEGAL = "legal"           # Can write mandates
    OPERATOR = "operator"     # Can execute actions (AI)
    AUDITOR = "auditor"       # External 3rd party read-only access

class RBACEngine:
    """
    Enterprise Grade Role-Based Access Control.
    Manages 'Need-to-Know' access across the Sovereign Hub.
    """
    def __init__(self):
        # Role -> Permissions mapping
        self.permissions = {
            Role.ADMIN: {"manage_users", "update_tiers", "view_audit", "write_mandates"},
            Role.COMPLIANCE: {"view_audit", "read_mandates"},
            Role.LEGAL: {"write_mandates", "read_mandates"},
            Role.OPERATOR: {"execute_actions", "read_filtered_mandates"},
            Role.AUDITOR: {"view_audit"}
        }

        # In production, this would be in Postgres. For now, we'll use a mock map.
        self.user_roles: Dict[str, Set[Role]] = {}

    def assign_role(self, email: str, role: Role):
        if email not in self.user_roles:
            self.user_roles[email] = set()
        self.user_roles[email].add(role)

    def has_permission(self, email: str, permission: str) -> bool:
        roles = self.user_roles.get(email.lower(), set())
        for role in roles:
            if permission in self.permissions.get(role, set()):
                return True
        return False

    def get_allowed_mandate_categories(self, email: str) -> List[str]:
        """Implements 'Need-to-Know' filtering."""
        if self.has_permission(email, "read_mandates"):
            return ["*"] # Can see all
        if self.has_permission(email, "execute_actions"):
            return ["general", "operational"] # Only filtered subset
        return []

rbac = RBACEngine()
