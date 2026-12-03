import requests
import json

BASE_URL = "http://localhost:8000"
TEST_USER = "test_op@sovereign.hub"

def log_result(test_name, success, detail=""):
    status = "PASS" if success else "FAIL"
    print(f"{status} | {test_name} | {detail}")

def run_suite():
    print("--- SOVEREIGN HUB FINAL STRESS TEST ---")
    
    # Session Test
    try:
        res = requests.get(f"{BASE_URL}/api/vault/truth")
        log_result("Unauthorized Access Blocked", res.status_code == 401, f"Status: {res.status_code}")
    except Exception as e:
        log_result("Session Test", False, str(e))

    # Authority Test
    try:
        payload = {"email": TEST_USER, "requested_level": 3, "token_usage": 100}
        res = requests.post(f"{BASE_URL}/api/authority/check", json=payload)
        log_result("L3 Unauthorized Block", res.status_code == 403, f"Response: {res.json().get('detail')}")
    except Exception as e:
        log_result("Authority Test", False, str(e))

    # Vault Test
    try:
        mandate = {"operator_email": TEST_USER, "mandate": "STRESS_TEST_MANDATE"}
        requests.post(f"{BASE_URL}/api/vault/commit", json=mandate)
        res_truth = requests.get(f"{BASE_URL}/api/vault/truth")
        truth = res_truth.json().get("truth", "")
        log_result("Mandate Persistence", "STRESS_TEST_MANDATE" in truth, "Success")
        log_result("Vault Integrity", res_truth.json().get("integrity") == True, "Success")
    except Exception as e:
        log_result("Vault Test", False, str(e))

    # Capacity Test
    try:
        success_count = 0
        for i in range(10):
            reg = {"operator_email": TEST_USER, "agent_name": f"Bot-{i}", "agent_purpose": "test"}
            res = requests.post(f"{BASE_URL}/api/agents/register", json=reg)
            if res.status_code == 200: success_count += 1
        log_result("Tier Capacity Enforced", success_count <= 5, f"Allowed {success_count}/10")
    except Exception as e:
        log_result("Capacity Test", False, str(e))

    print("--- STRESS TEST COMPLETE ---")

if __name__ == "__main__":
    run_suite()
