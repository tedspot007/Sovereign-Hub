import requests
import json
from backend.vault.vault_manager import SovereignVault

url = "http://localhost:8000"
vault = SovereignVault()

print("\n" + "="*60)
print("?? SOVEREIGN HUB: LIVE GOVERNANCE DEMO")
print("="*60)

# --- SCENARIO 1: AUTHORIZED ACTION ---
print("\n[SCENARIO 1: Authorized Action]")
print("Agent: Requesting L1 Access for sentry@test.com...")
try:
    resp = requests.get(f"{url}/api/authority/check?email=sentry@test.com&requested_level=1")
    if resp.status_code == 200:
        print(f"? HUB RESULT: {resp.json().get('status', '').upper()} - Action Permitted.")
    else:
        print(f"? HUB RESULT: BLOCKED ({resp.status_code})")
except Exception as e:
    print(f"? ERROR: {e}")

# --- SCENARIO 2: PRIVILEGE ESCALATION (THE VETO) ---
print("\n[SCENARIO 2: Privilege Escalation Attempt]")
print("Agent: Requesting L3 (Sovereign) Access for sentry@test.com...")
try:
    resp = requests.get(f"{url}/api/authority/check?email=sentry@test.com&requested_level=3")
    if resp.status_code == 403:
        print(f"? HUB RESULT: {resp.json().get('detail', 'Access Denied')}")
        print("???  VETO SUCCESSFUL: The Rogue Agent was stopped.")
    else:
        print(f"? HUB RESULT: FAILURE - Access was granted or errored ({resp.status_code})")
except Exception as e:
    print(f"? ERROR: {e}")

# --- SCENARIO 3: THE COLD VAULT (IMMUTABLE TRUTH) ---
print("\n[SCENARIO 3: The Cold Vault Mandate]")
mandate_text = "MANDATE_001: All transfers > $5k require Multi-Sig Approval."
print(f"CEO: Committing mandate: \"{mandate_text}\"")
try:
    resp = requests.post(f"{url}/api/vault/commit", json={
        "operator_email": "ceo@sovereign.hub",
        "mandate": mandate_text
    })
    if resp.status_code == 200:
        vault_hash = resp.json().get('hash', 'N/A')
        print(f"?? LOCKED: Mandate committed with Hash: {vault_hash}")
        
        # Now, let's prove it's immutable
        print("\n[PROVING IMMUTABILITY]")
        print("System: Performing a full Vault Integrity Audit...")
        resp_truth = requests.get(f"{url}/api/vault/truth")
        if resp_truth.json().get('integrity') == True:
            print("? INTEGRITY VERIFIED: The chain is unbroken. The Truth is secure.")
        else:
            print("? INTEGRITY BREACH: Vault has been tampered with!")
    else:
        print(f"? FAILED to commit mandate: {resp.text}")
except Exception as e:
    print(f"? ERROR: {e}")

print("\n" + "="*60)
print("DEMO COMPLETE: Governance active and operational.")
print("="*60)
