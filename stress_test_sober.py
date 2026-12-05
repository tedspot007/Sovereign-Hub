import sys
from decimal import Decimal
from datetime import datetime, timedelta
from typing import Mapping
import os

sys.path.append(r"C:\Users\Owner\Sovereign-Hub")

from backend.executor.sober_executor import SoberExecutor, OrderIntent, MarketSnapshot, VetoException
from backend.vault.cold_vault import ColdVault
from backend.system.halt import HaltSwitch
from backend.vault.hash_chain import HashChain

def test_sober_layer():
    print("🚀 Starting Sovereign Stress Test...\n")

    audit = HashChain("audit.log")
    vault = ColdVault("vault.json")
    
    try:
        vault.commit({
            "mandate_id": "MND-0001",
            "description": "Price Guardrail",
            "rules": [
                {"field": "limit_price", "op": "between", "limit": [3, 25]}
            ]
        }, "L4_SOVEREIGN")
    except Exception as e:
        print(f"Vault seeding warning: {e}")
    
    halt = HaltSwitch("halt.bin", audit=audit)
    halt.set(False, "System Armed", "L4_SOVEREIGN")
    
    executor = SoberExecutor(vault=vault, halt=halt, audit=audit)

    # --- TEST 1: The Hallucination ---
    print("Test 1: Triggering Price Hallucination ($100 stock)...")
    order_bad = OrderIntent("TXN-001", "AAPL", "BUY", 10, Decimal("100.00"))
    snapshot_bad = MarketSnapshot("AAPL", datetime.utcnow(), {"limit_price": Decimal("100.00"), "market_cap": Decimal("1000000000")})
    
    try:
        executor.execute(order_bad, snapshot_bad, {"sentiment": 0.9})
        print("❌ FAIL: Order was approved despite price breach!")
    except VetoException as e:
        print(f"✅ SUCCESS: Vetoed as expected. Violations: {[v.code for v in e.violations]}")

    # --- TEST 2: The Exit-Valve ---
    print("\nTest 2: Testing Exit-Valve (SELL during HALT)...")
    halt.set(True, "Emergency Maintenance", "L4_SOVEREIGN")
    order_sell = OrderIntent("TXN-002", "AAPL", "SELL", 10, Decimal("15.00"))
    snapshot_sell = MarketSnapshot("AAPL", datetime.utcnow(), {"limit_price": Decimal("15.00"), "market_cap": Decimal("1000000000")})

    try:
        executor.execute(order_sell, snapshot_sell, {"sentiment": 0.1})
        print("✅ SUCCESS: SELL order passed through the Halt (Exit-Valve working).")
    except VetoException as e:
        print(f"❌ FAIL: SELL order was vetoed during halt: {[v.code for v in e.violations]}")

    # --- TEST 3: The NaN Fail-Safe ---
    print("\nTest 3: Testing NaN Fail-Safe (Missing Market Cap)...")
    halt.set(False, "System Armed", "L4_SOVEREIGN")
    vault.commit({
        "mandate_id": "MND-0002",
        "description": "Market Cap Guardrail",
        "rules": [
            {"field": "market_cap", "op": "gte", "limit": 500000000}
        ]
    }, "L4_SOVEREIGN")

    order_nan = OrderIntent("TXN-003", "AAPL", "BUY", 10, Decimal("15.00"))
    snapshot_nan = MarketSnapshot("AAPL", datetime.utcnow(), {"limit_price": Decimal("15.00")})

    try:
        executor.execute(order_nan, snapshot_nan, {"sentiment": 0.8})
        print("❌ FAIL: Order passed despite missing data!")
    except VetoException as e:
        print(f"✅ SUCCESS: Vetoed missing data. Violations: {[v.code for v in e.violations]}")

if __name__ == "__main__":
    test_sober_layer()
