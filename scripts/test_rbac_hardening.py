import sys
import os

# Add project root to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from backend.auth.rbac_engine import rbac, Role

def test_rbac():
    print("--- Testing Role-Based Authority Ladder ---")
    
    # Setup test roles
    rbac.assignments = {}
    rbac.assign_role("op1@sov.hub", Role.OPERATOR)
    rbac.assign_role("op2@sov.hub", Role.OPERATOR)
    rbac.assign_role("legal@sov.hub", Role.LEGAL)
    rbac.assign_role("comp@sov.hub", Role.COMPLIANCE)
    rbac.assign_role("admin@sov.hub", Role.ADMIN)

    tests = [
        {
            "name": "L1: Single Operator (Should Pass)",
            "level": 1,
            "sigs": ["op1@sov.hub"],
            "expected": True
        },
        {
            "name": "L3: Multiple Operators (Should Fail - Needs Legal/Compliance)",
            "level": 3,
            "sigs": ["op1@sov.hub", "op2@sov.hub"],
            "expected": False
        },
        {
            "name": "L3: Legal + Compliance (Should Pass)",
            "level": 3,
            "sigs": ["legal@sov.hub", "comp@sov.hub"],
            "expected": True
        },
        {
            "name": "L4: Legal + Compliance (Should Fail - Needs Admin)",
            "level": 4,
            "sigs": ["legal@sov.hub", "comp@sov.hub"],
            "expected": False
        },
        {
            "name": "L4: Legal + Compliance + Admin (Should Pass)",
            "level": 4,
            "sigs": ["legal@sov.hub", "comp@sov.hub", "admin@sov.hub"],
            "expected": True
        },
        {
            "name": "Invalid Signer (Should Fail)",
            "level": 1,
            "sigs": ["hacker@evil.com"],
            "expected": False
        }
    ]

    passed = 0
    for t in tests:
        res, reason = rbac.verify_authority(t["level"], t["sigs"])
        success = (res == t["expected"])
        if success:
            passed += 1
            print(f"PASS:  {t['name']}")
        else:
            print(f"FAIL:  {t['name']} | Expected {t['expected']}, got {res}. Reason: {reason}")

    print(f"\nResult: {passed}/{len(tests)} tests passed.")
    if passed != len(tests):
        sys.exit(1)

if __name__ == "__main__":
    test_rbac()
