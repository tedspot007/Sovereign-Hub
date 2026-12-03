import requests

def audit_authority_escalation():
    print("🔍 Auditing Authority Escalation...")

    # Test Case 1: Sentry user requesting Level 1 (Should be APPROVED)
    try:
        resp = requests.get("http://localhost:8000/api/authority/check?email=sentry@test.com&requested_level=1")
        if resp.status_code == 200:
            print("✅ L1_SENTRY_ACCESS: PASSED")
        else:
            print(f"❌ L1_SENTRY_ACCESS: FAILED ({resp.status_code})")
    except Exception as e:
        print(f"❌ ERROR: {e}")

    # Test Case 2: Sentry user requesting Level 3 (Should be REJECTED - 403)
    try:
        resp = requests.get("http://localhost:8000/api/authority/check?email=sentry@test.com&requested_level=3")
        if resp.status_code == 403:
            print("✅ L3_SENTRY_VETO: PASSED (Privilege Escalation Blocked)")
        else:
            print(f"❌ L3_SENTRY_VETO: FAILED (Access granted to unauthorized tier: {resp.status_code})")
    except Exception as e:
        print(f"❌ ERROR: {e}")

if __name__ == "__main__":
    audit_authority_escalation()
