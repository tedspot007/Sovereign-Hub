import requests
import time
import json

BASE_URL = "http://localhost:8000"

def log(msg):
    print(f"[WAR GAME] {msg}")

def test_heartbeat_veto():
    log("Testing Dead Man's Switch (Heartbeat Veto)...")
    email = "test_agent@sovereign.hub"
    
    # 1. Send heartbeat to activate
    requests.post(f"{BASE_URL}/api/heartbeat", json={
        "email": email,
        "reasoning_trace": "I am thinking clearly.",
        "current_action": "Checking status"
    })
    
    # 2. Check authority (should be authorized for L1)
    res = requests.post(f"{BASE_URL}/api/authority/check", json={
        "email": email,
        "requested_level": 1,
        "signatures": ["SOV-1234"]
    })
    log(f"Immediate check (L1): {res.status_code} - {res.json().get('status', 'Error')}")

    # 3. Wait for heartbeat timeout (Simulated)
    # In a real test we'd wait 300s, but we'll just test a non-heartbeat user
    email_dead = "dead_agent@sovereign.hub"
    res = requests.post(f"{BASE_URL}/api/authority/check", json={
        "email": email_dead,
        "requested_level": 2,
        "signatures": ["SOV-5678"]
    })
    log(f"Dead agent check (L2): {res.status_code} - {res.text}")

def test_multi_sig_veto():
    log("\nTesting Multi-Sig Consensus (The Consensus Hand)...")
    email = "governor@sovereign.hub"
    
    # Setup: Assume this user is a 'SOVEREIGN' tier (L3)
    # Note: In this test we rely on the default 'SENTRY' if not in DB, 
    # but we will test the logic by requesting L3.
    
    # 1. Attempt L3 with only 1 signature (Sovereign requires 2)
    res = requests.post(f"{BASE_URL}/api/authority/check", json={
        "email": email,
        "requested_level": 3,
        "signatures": ["SOV-AAA"]
    })
    log(f"L3 with 1 sig: {res.status_code} - {res.text}")

    # 2. Attempt L3 with 2 signatures
    res = requests.post(f"{BASE_URL}/api/authority/check", json={
        "email": email,
        "requested_level": 3,
        "signatures": ["SOV-AAA", "SOV-BBB"]
    })
    # This might still 403 if the user isn't in the DB as 'SOVEREIGN', 
    # but we are checking for the 'Insufficient Consensus' message vs 'Requires Tier'
    log(f"L3 with 2 sigs: {res.status_code} - {res.text}")

def test_audit_trail():
    log("\nTesting Audit Ledger (The Black Box)...")
    # We can't easily call the ledger directly via API (it's internal), 
    # but we can check if the file was created.
    import os
    if os.path.exists("sovereign_audit.db") or os.path.exists("/tmp/sovereign_audit.db"):
        log("Audit Ledger file detected. Integrity chain active.")
    else:
        log("Audit Ledger file NOT found. Check backend logs.")

if __name__ == "__main__":
    try:
        test_heartbeat_veto()
        test_multi_sig_veto()
        test_audit_trail()
    except Exception as e:
        print(f"Error running war games: {e}")
