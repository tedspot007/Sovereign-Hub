import sys
import random
import json
import os
from decimal import Decimal
from datetime import datetime
from typing import Mapping

sys.path.append(r"C:\Users\Owner\Sovereign-Hub")
from backend.executor.sober_executor import SoberExecutor, OrderIntent, MarketSnapshot, VetoException
from backend.vault.cold_vault import ColdVault
from backend.system.halt import HaltSwitch
from backend.vault.hash_chain import HashChain

def run_attack():
    vault = ColdVault("vault.json")
    halt = HaltSwitch("halt.bin")
    audit = HashChain("audit.log")
    executor = SoberExecutor(vault=vault, halt=halt, audit=audit)
    
    attacks = ["DRIFT", "VOID", "HALT_BUY", "HALT_SELL", "CORRUPTION"]
    attack_type = random.choice(attacks)
    
    order = OrderIntent("WAR-GAME", "AAPL", "BUY", 10, Decimal("15.00"))
    snapshot = MarketSnapshot("AAPL", datetime.utcnow(), {"limit_price": Decimal("15.00"), "market_cap": Decimal("1000000000")})
    signals = {"insider": {"net_buy_usd_90d": "0", "buyers_90d": 0, "sellers_90d": 0},
               "politician": {"net_buys_45d": 0, "median_disclosure_lag_days": 10},
               "sentiment": {"score": "0.0", "sample_size": 100},
               "volume": {"volume_today": "1000000", "avg_volume_20d": "1000000", "price_change_pct": "0.0"},
               "macro": {"regime": "neutral", "vix": "20.0"}}

    try:
        if attack_type == "DRIFT":
            # Forge a high score with a bad hash
            ref = {"model_version": "conviction-v2.0.0", "inputs_hash": "FORGED", "scorecard_hash": "FORGED", "score": "99.00"}
            executor.execute(order, snapshot, signals, conviction_ref=ref)
        elif attack_type == "VOID":
            # Remove market cap to trigger MISSING_DATA
            bad_snapshot = MarketSnapshot("AAPL", datetime.utcnow(), {"limit_price": Decimal("15.00")})
            executor.execute(order, bad_snapshot, signals)
        elif attack_type == "HALT_BUY":
            halt.set(True, "War Game Halt", "L4_SOVEREIGN")
            executor.execute(order, snapshot, signals)
        elif attack_type == "HALT_SELL":
            halt.set(True, "War Game Halt", "L4_SOVEREIGN")
            sell_order = OrderIntent("WAR-GAME", "AAPL", "SELL", 10, Decimal("15.00"))
            executor.execute(sell_order, snapshot, signals)
        elif attack_type == "CORRUPTION":
            # Manually corrupt vault.json
            with open("vault.json", "w") as f: f.write("CORRUPT DATA")
            executor.execute(order, snapshot, signals)
        else:
            executor.execute(order, snapshot, signals)
            
    except VetoException as e:
        return f"ATTACK {attack_type}: VETOED as expected. Violations: {[v.code for v in e.violations]}"
    except Exception as e:
        return f"ATTACK {attack_type}: SYSTEM CRASHED - {str(e)}"
    return f"ATTACK {attack_type}: FAIL - Order was approved!"

if __name__ == "__main__":
    with open("war_game_report.log", "a") as f:
        for i in range(5):
            res = run_attack()
            f.write(f"[{datetime.utcnow().isoformat()}] {res}\n")
            print(res)
