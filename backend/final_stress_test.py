import requests
import json
import time
from datetime import datetime

BASE_URL = "http://localhost:8000"
TEST_USER = "test_op@sovereign.hub"

def log_result(test_name, success, detail=""):
    status = "✅ PASS" if success else "❌ FAIL"
    print(f"{status} | {test_name} | {detail}")

def run_suite():
    print("\n--- 🛡️ SOVEREIGN HUB: FINAL INSTITUTIONAL STRESS TEST 🛡️ ---\n")
    
    # 1. Session Integrity Test
    print("Testing Session & Auth...")
    try:
        # Attempt to access dashboard without session
        res = requests.get(f"{BASE_URL}/api/vault/truth")
        log_result("Unauthorized Access Blocked", res.status_code == 401, f"Status: {res.status_code}")
    except Exception as e:
        log_result("Session Test", False, str(e))

    # 2. Authority Ladder Escalation Test
    print("\nTesting Authority Escalation (The L1-L4 Gate)...")
    # Simulate an L1 agent trying to perform an L3 action
    payload = {
        "email": TEST_USER,
        "requested_level": 3,
        "token_usage": 100
    }
    try:
        res = requests.post(f"{BASE_URL}/api/authority/check", json=payload)
        log_result("L3 Unauthorized Block", res.status_code == 403, f"Response: {res.json().get('detail')}")
    except Exception as e:
        log_result("Authority Test", False, str(e))

    # 3. Vault Immutability & Hash-Chain Test
    print("\nTesting Vault Integrity...")
    try:
        # Commit a mandate
        mandate = {"operator_email": TEST_USER, "mandate": "TEST_MANDATE_001"}
        res_commit = requests.post(f"{BASE_URL}/api/vault/commit", json=mandate)
        
        # Immediately check if it's in the truth
        res_truth = requests.get(f"{BASE_URL}/api/vault/truth")
        truth = res_truth.json().get("truth", "")
        log_result("Mandate Persistence", "TEST_MANDATE_001" in truth, "Mandate found in Truth Anchor")
        log_result("Vault Integrity Verified", res_truth.json().get("integrity") == True, "Hash chain valid")
    except Exception as e:
        log_result("Vault Test", False, str(e))

    # 4. Agent Capacity Limit Test
    print("\nTesting Resource Exhaustion (Tier Limits)...")
    try:
        # Attempt to register 10 agents on a Sentry (limit 5)
        success_count = 0
        for i in range(10):
            reg = {"operator_email": TEST_USER, "agent_name": f"Bot-{i}", "agent_purpose": "test"}
            res = requests.post(f"{BASE_URL}/api/agents/register", json=reg)
            if res.status_code == 200: success_count += 1
        
        log_result("Tier Capacity Enforced", success_count <= 5, f"Registered {success_count}/10 agents")
    except Exception as e:
        log_result("Capacity Test", False, str(e))

    # 5. Heartbeat/Liveness Test
    print("\nTesting System Liveness...")
    try:
        hb = {"email": TEST_USER, "reasoning_trace": "Normal operation", "current_action": "Idle"}
        res = requests.post(f"{BASE_URL}/api/heartbeat", json=hb)
        log_//result("Heartbeat Acknowledged", res.status_code == 200, "Liveness confirmed")
    except Exception as e:
        log_result("Liveness Test", False, str(e))

    print("\n--- STRESS TEST COMPLETE ---\n")

if __name__ == "__main__":
    run_suite()
