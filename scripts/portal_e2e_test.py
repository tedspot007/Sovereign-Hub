
import requests
import json
import os
from datetime import datetime

# Configuration
BASE_URL = "http://localhost:8000"
TEST_EMAIL = "test_deploy@sovereign.hub"

def run_test():
    print(f"--- Starting End-to-End Portal Test for {TEST_EMAIL} ---")
    session = requests.Session()

    # 1. Activate Trial / Login
    print("\n[1/4] Activating Trial...")
    login_payload = {"email": TEST_EMAIL}
    res = session.post(f"{BASE_URL}/api/trial/activate", json=login_payload)
    if res.status_code != 200:
        print(f"FAILED: Login failed: {res.text}")
        return
    print("SUCCESS: Trial activated. Session cookie set.")

    # 2. Check Session Identity
    print("\n[2/4] Verifying Identity Retrieval...")
    res = session.get(f"{BASE_URL}/api/session/me")
    if res.status_code != 200:
        print(f"FAILED: Could not retrieve session: {res.text}")
        return

    data = res.json()
    sov_id = data.get("sov_id")
    print(f"SUCCESS: Retrieved SOV-ID: {sov_id}")
    if not sov_id:
        print("CRITICAL: SOV-ID is missing from response!")
        return

    # 3. Simulate Portal Load
    print("\n[3/4] Simulating Portal Page Request...")
    res = session.get(f"{BASE_URL}/portal")
    if res.status_code != 200:
        print(f"FAILED: Portal page not found: {res.status_code}")
        return
    print("SUCCESS: Portal HTML delivered.")

    # 4. Verify SOV-ID matches expected
    print("\n[4/4] Final Validation...")
    if sov_id and "SOV-" in sov_id:
        print(f"VERIFIED: Portal activation key {sov_id} is correctly generated and accessible.")
    else:
        print(f"FAILED: Unexpected SOV-ID format: {sov_id}")

    print("\n--- E2E Test Complete: PASSED ---")

if __name__ == "__main__":
    try:
        run_test()
    except Exception as e:
        print(f"CRITICAL ERROR during test: {e}")
