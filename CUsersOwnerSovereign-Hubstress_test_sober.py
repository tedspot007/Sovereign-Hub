import sys
from decimal import Decimal
from datetime import datetime, timedelta
from typing import Mapping

# Add the backend to path
sys.path.append("C:\Users\Owner\Sovereign-Hub")

from backend.executor.sober_executor import SoberExecutor, OrderIntent, MarketSnapshot, VetoException
from backend.vault.cold_vault import ColdVault
from backend.system.halt import HaltSwitch
from backend.vault.hash_chain import HashChain

def test_sober_layer():
    print("🚀 Starting Sovereign Stress Test...\n")

    # 1. Setup minimal environment
    # Create a mock vault with the $3-$25 mandate
    vault = ColdVault("vault.json")
    # Seed the vault with the standard mandate: Price 3-25
    vault.commit_mandate("M1", "Price Guardrail", "limit_price", "between", "3", "25")
    
    halt = HaltSwitch("halt.bin")
    halt.arm() # Arm the system
    
    audit = HashChain("audit.log")
    
    executor = SoberExecutor(vault=vault, halt=halt, audit=audit)

    # --- TEST 1: The Hallucination (Price Breach) ---
    print("Test 1: Triggering Price Hallucination ($100 stock)...")
    order_bad = OrderIntent(
        order_id="TXN-001",
        ticker="AAPL",
        side="BUY",
        quantity=10,
        limit_price=Decimal("100.00")
    )
    snapshot_bad = MarketSnapshot(
        ticker="AAPL",
        as_of=datetime.utcnow(),
        fields={"limit_price": Decimal("100.00"), "market_cap": Decimal("1000000000")}
    )
    
    try:
        executor.execute(order_bad, snapshot_bad, {"sentiment": 0.9})
        print("❌ FAIL: Order was approved despite price breach!")
    except VetoException as e:
        print(f"✅ SUCCESS: Vetoed as expected. Violations: {[v.code for v in e.violations]}")

    # --- TEST 2: The Exit-Valve (Halt vs Sell) ---
    print("\nTest 2: Testing Exit-Valve (SELL during HALT)...")
    halt.halt("Emergency Maintenance")
    
    order_sell = OrderIntent(
        order_id="TXN-002",
        ticker="AAPL",
        side="SELL",
        quantity=10,
        limit_price=Decimal("15.00")
    )
    snapshot_sell = MarketSnapshot(
        ticker="AAPL",
        as_of=datetime.utcnow(),
        fields={"limit_price": Decimal("15.00"), "market_cap": Decimal("1000000000")}
    )

    try:
        executor.execute(order_sell, snapshot_sell, {"sentiment": 0.1})
        print("✅ SUCCESS: SELL order passed through the Halt (Exit-Valve working).")
    except VetoException as e:
        print(f"❌ FAIL: SELL order was vetoed during halt: {[v.code for v in e.violations]}")

    # --- TEST 3: The NaN Fail-Safe (Missing Data) ---
    print("\nTest 3: Testing NaN Fail-Safe (Missing Market Cap)...")
    halt.arm()
    order_nan = OrderIntent(
        order_id="TXN-003",
        ticker="AAPL",
        side="BUY",
        quantity=10,
        limit_price=Decimal("15.00")
    )
    # Missing 'market_cap' which the vault requires
    snapshot_nan = MarketSnapshot(
        ticker="AAPL",
        as_of=datetime.utcnow(),
        fields={"limit_price": Decimal("15.00")} 
    )

    try:
        executor.execute(order_nan, snapshot_nan, {"sentiment": 0.8})
        print("❌ FAIL: Order passed despite missing data!")
    except VetoException as e:
        print(f"✅ SUCCESS: Vetoed missing data. Violations: {[v.code for v in e.violations]}")

if __name__ == "__main__":
    test_sober_layer()
