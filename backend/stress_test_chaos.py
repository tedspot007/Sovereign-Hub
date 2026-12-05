"""Chaos Monkey: The ultimate stress test for the Sovereign Hub.
This script simulates a high-pressure trading environment with malicious AI attempts,
rapid state changes, and high concurrency to ensure the 'Architecture of Certainty'
holds up under extreme load.
"""
import threading
import random
import time
from decimal import Decimal
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed

from backend.executor.sober_executor import SoberExecutor, OrderIntent, MarketSnapshot
from backend.vault.cold_vault import ColdVault
from backend.vault.hash_chain import HashChain
from backend.system.halt import HaltSwitch

class ChaosMonkey:
    def __init__(self, executor: SoberExecutor, vault: ColdVault, halt: HaltSwitch):
        self.executor = executor
        self.vault = vault
        self.halt = halt
        self.stats = {"approved": 0, "vetoed": 0, "errors": 0}
        self._lock = threading.Lock()

    def _record(self, result: str):
        with self._lock:
            self.stats[result] += 1

    def simulate_trade(self, trade_id: int):
        """Simulates a single trade attempt with random 'intent' quality."""
        try:
            # Randomly decide if this AI is 'Sober' or 'Hallucinating'
            is_hallucinating = random.random() < 0.3

            ticker = random.choice(["AAPL", "TSLA", "MSFT", "NVDA", "GOOGL"])
            side = "BUY" if random.random() > 0.2 else "SELL"

            order = OrderIntent(f"chaos_{trade_id}", ticker, side, 10, Decimal("150.00"))
            snapshot = MarketSnapshot(ticker, datetime.now(timezone.utc), {"price": 150.00})

            if is_hallucinating:
                # Hallucinated signals: high volatility, negative trend
                signals = {
                    "insider": {"net_buy_usd_90d": Decimal("-1000000"), "buyers_90d": 0, "sellers_90d": 10},
                    "politician": {"net_buys_45d": -5, "median_disclosure_lag_days": 60},
                    "macro": {"regime": "risk_off", "vix": Decimal("40.0")}
                }
            else:
                # Sober signals
                signals = {
                    "insider": {"net_buy_usd_90d": Decimal("1000000"), "buyers_90d": 10, "sellers_90d": 0},
                    "politician": {"net_buys_45d": 5, "median_disclosure_lag_days": 10},
                    "macro": {"regime": "risk_on", "vix": Decimal("15.0")}
                }

            self.executor.execute(order, snapshot, signals)
            self._record("approved")
        except Exception as e:
            if "VETO" in str(e):
                self._record("vetoed")
            else:
                self._record("errors")

    def simulate_state_flip(self):
        """Rapidly toggles the system halt and vault mandates to test lock contention."""
        for i in range(10):
            try:
                self.halt.set(i % 2 == 0, f"Chaos Flip {i}", "chaos-monkey")
                time.sleep(0.1)
            except Exception:
                pass

    def run(self, num_trades: int = 100):
        print(f"🐒 Chaos Monkey launching {num_trades} concurrent trade attempts...")

        # Start the state-flipper in the background
        flipper = threading.Thread(target=self.simulate_state_flip, daemon=True)
        flipper.start()

        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = [executor.submit(self.simulate_trade, i) for i in range(num_trades)]
            for _ in as_completed(futures):
                pass

        print("\n--- Chaos Monkey Results ---")
        print(f"Total Trades: {num_trades}")
        print(f"Approved:   {self.stats['approved']}")
        print(f"Vetoed:     {self.stats['vetoed']}")
        print(f"Errors:     {self.stats['errors']}")

        if self.stats['errors'] == 0:
            print("\n✅ SYSTEM STABLE: No race conditions or lock failures detected.")
        else:
            print(f"\n❌ SYSTEM UNSTABLE: {self.stats['errors']} concurrency errors detected.")

if __name__ == "__main__":
    # Setup the environment for the monkey
    v = ColdVault("chaos_vault.json")
    h = HaltSwitch("chaos_halt.bin")
    h.set(False, "MONKEY_START", "chaos-monkey")
    a = HashChain("chaos_audit.log")

    # Add some base mandates so it's not 'unguarded'
    v.commit({
        "mandate_id": "MND-CHAOS",
        "description": "Chaos Base Rule",
        "scope": ["*"],
        "sides": ["BUY", "SELL"],
        "rules": [{"field": "quantity", "op": ">", "value": "0"}]
    }, "chaos-monkey")

    exec_node = SoberExecutor(v, h, a)
    monkey = ChaosMonkey(exec_node, v, h)
    monkey.run()
