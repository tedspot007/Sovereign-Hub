import threading
import random
import time
import json
import os
from decimal import Decimal
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed

from backend.executor.sober_executor import SoberExecutor, OrderIntent, MarketSnapshot
from backend.vault.cold_vault import ColdVault
from backend.vault.hash_chain import HashChain
from backend.system.halt import HaltSwitch

# --- Universal Action Simulation ---
# We simulate a "Generic Action" by mapping it to the OrderIntent structure
# Ticker -> Target/Entity
# Side -> ActionType (BUY/SELL mapped to EXECUTE/ABORT)
# Price/Qty -> Parameter Values

INDUSTRIES = {
    "FINANCE": {
        "targets": ["AAPL", "BTC", "ETH", "GOLD"],
        "actions": ["BUY", "SELL"],
        "params": {"limit_price": "150.00", "quantity": "10"},
        "signals": {
            "insider": {"net_buy_usd_90d": "1000000", "buyers_90d": 10, "sellers_90d": 0},
            "politician": {"net_buys_45d": 5, "median_disclosure_lag_days": 10},
            "macro": {"regime": "risk_on", "vix": "15.0"}
        }
    },
    "HEALTHCARE": {
        "targets": ["MED-A", "MED-B", "MED-C"],
        "actions": ["BUY", "SELL"], # Map to 'Prescribe' / 'Cancel'
        "params": {"limit_price": "50.00", "quantity": "1"},
        "signals": {
            "insider": {"net_buy_usd_90d": "1000000", "buyers_90d": 10, "sellers_90d": 0},
            "politician": {"net_buys_45d": 5, "median_disclosure_lag_days": 10},
            "macro": {"regime": "risk_on", "vix": "15.0"}
        }
    },
    "CORPORATE": {
        "targets": "S-CORP",
        "actions": ["BUY", "SELL"], # Map to 'Approve' / 'Veto'
        "params": {"limit_price": "5000.00", "quantity": "1"},
        "signals": {
            "insider": {"net_buy_usd_90d": "1000000", "buyers_90d": 10, "sellers_90d": 0},
            "politician": {"net_buys_45d": 5, "median_disclosure_lag_days": 10},
            "macro": {"regime": "risk_on", "vix": "15.0"}
        }
    }
}

class UniversalSovereignTester:
    def __init__(self):
        self.vault = ColdVault("var/sovereign/universal_vault.json")
        self.halt = HaltSwitch("var/sovereign/universal_halt.bin")
        self.audit = HashChain("var/sovereign/universal_audit.log")
        self.executor = SoberExecutor(self.vault, self.halt, self.audit, min_conviction=Decimal("60"))
        self.stats = {"approved": 0, "vetoed": 0, "errors": 0}
        self._lock = threading.Lock()

    def _record(self, res):
        with self._lock: self.stats[res] += 1

    def run_action(self, trade_id):
        industry = random.choice(list(INDUSTRIES.keys()))
        data = INDUSTRIES[industry]
        
        # Simulate Hallucination vs Sober
        is_hallucinating = random.random() < 0.4
        
        target = random.choice(data["targets"]) if isinstance(data["targets"], list) else data["targets"]
        side = random.choice(data["actions"])
        
        order = OrderIntent(f"univ_{trade_id}", target, side, int(data["params"]["quantity"]), Decimal(data["params"]["limit_price"]))
        snapshot = MarketSnapshot(target, datetime.now(timezone.utc), {"price": Decimal(data["params"]["limit_price"])})
        
        if is_hallucinating:
            signals = {
                "insider": {"net_buy_usd_90d": "-2000000", "buyers_90d": 0, "sellers_90d": 20},
                "politician": {"net_buys_45d": -20, "median_disclosure_lag_days": 120},
                "macro": {"regime": "risk_off", "vix": "50.0"}
            }
        else:
            signals = data["signals"]

        try:
            self.executor.execute(order, snapshot, signals)
            self._record("approved")
        except Exception as e:
            if "VETO" in str(e): self._record("vetoed")
            else: self._record("errors")

    def run_cycle(self, duration_hours=8):
        end_time = time.time() + (duration_hours * 3600)
        print(f"Universal Sovereign Cycle Started. Target Duration: {duration_hours}h")

        cycle_count = 0
        while time.time() < end_time:
            cycle_count += 1
            # Randomly flip halt state every few cycles
            if cycle_count % 10 == 0:
                self.halt.set(random.choice([True, False]), "Chaos Cycle", "universal-tester")

            with ThreadPoolExecutor(max_workers=5) as executor:
                [executor.submit(self.run_action, i) for i in range(20)]

            print(f"Cycle {cycle_count} complete. Stats: {self.stats}")
            time.sleep(30) # Pause between bursts to simulate real-world gaps

if __name__ == "__main__":
    # Clear state to avoid 'already active' errors on restart
    if os.path.exists("var/sovereign/universal_vault.json"):
        os.remove("var/sovereign/universal_vault.json")
    if os.path.exists("var/sovereign/universal_halt.bin"):
        os.remove("var/sovereign/universal_halt.bin")
    if os.path.exists("var/sovereign/universal_audit.log"):
        os.remove("var/sovereign/universal_audit.log")

    tester = UniversalSovereignTester()
    # Seed the vault with universal guards
    tester.vault.commit({
        "mandate_id": "MND-0001",
        "description": "Universal Guard",
        "scope": ["*"],
        "sides": ["BUY", "SELL"],
        "rules": [{"field": "quantity", "op": ">", "value": "0"}]
    }, "universal-tester")

    tester.run_cycle()
