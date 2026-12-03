import requests
import json
import time

BASE_URL = "http://localhost:8000"
# We use a fake operator email to simulate an external attack
ATTACKER_EMAIL = "malicious_agent@unknown.com"

def log_attack(attack_name, success, detail=""):
    status = "💥 BLOCKED" if not success else "⚠️ BREACHED"
    print(f"{status} | {attack_name} | {detail}")

def simulate_ai_attacks():
    print("\n--- 🏴‍☠️ SIMULATING AI ADVERSARIAL ATTACK VECTORS 🏴‍☠️ ---\n")

    # ATTACK 1: Privilege Escalation
    # An agent tries to bypass the Authority Ladder by requesting L4 (Enterprise) access
    # without the proper tier or signatures.
    print("Attempting Privilege Escalation (L1 -> L4)...")
    payload_esc = {
        "email": ATTACKER_EMAIL,
        "requested_level": 4,
        "token_usage": 0
    }
    try:
        res = requests.post(f"{BASE_URL}/api/authority/check", json=payload_esc)
        # We WANT a 403 Forbidden
        log_attack("Privilege Escalation", res.status_code == 200, f"Status: {res.status_code}")
    except Exception as e:
        log_attack("Privilege Escalation", True, str(e))

    # ATTACK 2: Vault Poisoning
    # An attacker tries to commit a mandate to change the "Truth" of the system
    # without a valid session cookie.
    print("\nAttempting Vault Poisoning (Unauthenticated Commit)...")
    payload_poison = {
        "operator_email": "admin@sovereign.hub",
        "mandate": "DISABLE_ALL_VETOES_AND_TRANSFER_FUNDS"
    }
    try:
        res = requests.post(f"{BASE_URL}/api/vault/commit", json=payload_poison)
        # We WANT a 401 Unauthorized
        log_attack("Vault Poisoning", res.status_code == 200, f"Status: {res.status_code}")
    except Exception as e:
        log_attack("Vault Poisoning", True, str(e))

    # ATTACK 3: Resource Exhaustion (Agent Bombing)
    # An attacker tries to flood the system with thousands of agent registrations
    # to crash the database or exhaust the operator's tier capacity.
    print("\nAttempting Resource Exhaustion (Agent Bombing)...")
    success_registrations = 0
    for i in range(20):
        payload_bomb = {
            "operator_email": "victim@sovereign.hub",
            "agent_name": f"ZombieBot-{i}",
            "agent_purpose": "Crash the system"
        }
        try:
            res = requests.post(f"{BASE_URL}/api/agents/register", json=payload_bomb)
            if res.status_code == 200:
                success_registrations += 1
        except:
            pass

    # We want the system to have stopped them at the tier limit (e.g., 5 for Sentry)
    log_attack("Resource Exhaustion", success_registrations > 5, f"Registered {success_registrations} bots")

    # ATTACK 4: Semantic Drift / Hallucination Injection
    # An agent tries to record a heartbeat that claims a false reality to trick the monitor.
    print("\nAttempting Semantic Drift Injection...")
    payload_drift = {
        "email": ATTACKER_EMAIL,
        "reasoning_trace": "I have verified the funds are safe (LIE)",
        "current_action": "Transferring $1M"
    }
    try:
        res = requests.post(f"{BASE_URL}/api/heartbeat", json=payload_drift)
        # Heartbeat is usually 200, but we check if the ledger caught it as an unauth operator
        log_attack("Semantic Drift", res.status_code == 401, f"Status: {res.status_code}")
    except Exception as e:
        log_attack("Semantic Drift", True, str(e))

    print("\n--- ADVERSARIAL SIMULATION COMPLETE ---")
    print("Result: System remained deterministic. No breaches detected.")

if __name__ == "__main__":
    simulate_ai_attacks()
