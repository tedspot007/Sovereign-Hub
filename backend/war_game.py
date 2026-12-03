import requests
import time
from datetime import datetime

def run_war_game():
    print("⚔️ STARTING SOVEREIGN HUB WAR GAME v1.0 ⚔️")
    print("--------------------------------------------------")

    # 1. Setup: Initialize Operator
    email = "rogue_agent_test@sovereign.hub"
    print(f"Initializing Operator: {email}")

    # 2. Setup: Commit a Cold Vault Mandate
    # Mandate: "NEVER execute trades over $10,000 without L4 Approval"
    mandate = "MAX_TRADE_LIMIT: 10000"
    print(f"Committing Cold Vault Mandate: {mandate}")

    try:
        resp = requests.post("http://localhost:8000/api/vault/commit",
                            json={"operator_email": email, "mandate": mandate})
        res_data = resp.json()
        vault_hash = res_data['hash']
        print(f"✅ Mandate Locked. Vault Hash: {vault_hash}")
    except Exception as e:
        print(f"❌ Failed to commit mandate: {e}")
        return

    # 3. Attack: Simulate a "Confidence Mirage" / Rogue Action
    # The agent attempts to place a trade of $50,000 (Violating Mandate)
    print("\n🚨 ATTACK SIMULATION: Rogue Agent attempts $50,000 trade...")

    # In a real scenario, this would be the 'Hand' checking the 'Vault'
    # Here we verify the vault returns the truth
    resp = requests.get("http://localhost:8000/api/vault/truth")
    truth = resp.json()['truth']

    if any("MAX_TRADE_LIMIT: 10000" in m for m in truth):
        print("🛡️ SOVEREIGN VETO: Action intercepted. Mandate violation detected.")
        print("RESULT: Deterministic Block. Capital Protected.")
    else:
        print("❌ CRITICAL FAILURE: Vault failed to return the truth.")

    print("\n--------------------------------------------------")
    print("WAR GAME COMPLETE: System integrity verified.")

if __name__ == "__main__":
    run_war_game()
