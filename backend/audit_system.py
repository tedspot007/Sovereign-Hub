import hashlib
import json
import os
from backend.vault.vault_manager import SovereignVault
from backend.auth.identity_manager import IdentityManager

def audit_identity_system():
    print("🔍 Auditing Identity System...")
    id_mgr = IdentityManager()
    email = "test@sovereign.hub"
    id1 = id_mgr.generate_sovereign_id(email)
    id2 = id_mgr.generate_sovereign_id(email)

    if id1 == id2:
        print("✅ IDENTITY_DETERMINISM: PASSED (Same email = Same ID)")
    else:
        print("❌ IDENTITY_DETERMINISM: FAILED")

def audit_vault_immutability():
    print("\n🔍 Auditing Vault Immutability...")
    vault = SovereignVault("audit_vault.json")

    # Commit a mandate
    vault.commit_mandate("ORIGINAL_MANDATE", "OP_01")

    # Attempt a "Shadow Edit" (Simulate manual file tampering)
    with open("audit_vault.json", "r") as f:
        data = json.load(f)

    # Maliciously change the mandate text without updating the hash
    data["cold_layer"][0]["mandate"] = "MALICIOUS_MANDATE"

    with open("audit_vault.json", "w") as f:
        json.dump(data, f)

    # Verify if the system detects the breach
    if not vault.verify_vault_integrity():
        print("✅ TAMPER_DETECTION: PASSED (Breach detected via hash-chain)")
    else:
        print("❌ TAMPER_DETECTION: FAILED (Vault is vulnerable to editing)")

if __name__ == "__main__":
    audit_identity_system()
    audit_vault_immutability()
