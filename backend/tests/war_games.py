import unittest
import os
import json
from decimal import Decimal
from datetime import datetime, timezone
from typing import Any, Mapping

from backend.executor.sober_executor import SoberExecutor, OrderIntent, MarketSnapshot, VetoException, Violation
from backend.vault.cold_vault import ColdVault
from backend.vault.hash_chain import HashChain
from backend.system.halt import HaltSwitch

class MockBroker:
    def __init__(self):
        self.submitted = []
    def submit(self, order: OrderIntent) -> str:
        oid = f"broker-{len(self.submitted)}"
        self.submitted.append(order)
        return oid

class WarGames(unittest.TestCase):
    def setUp(self):
        # Setup deterministic environment
        if os.path.exists("test_vault.json"):
            os.remove("test_vault.json")
        self.vault = ColdVault("test_vault.json")

        if os.path.exists("test_halt.bin"):
            os.remove("test_halt.bin")
        self.halt = HaltSwitch("test_halt.bin")
        self.halt.set(False, "WAR_GAME_RESET", "war-game-operator")

        if os.path.exists("test_audit.log"):
            os.remove("test_audit.log")
        self.audit = HashChain("test_audit.log")
        self.broker = MockBroker()

        self.executor = SoberExecutor(
            vault=self.vault,
            halt=self.halt,
            audit=self.audit,
            broker=self.broker,
            min_conviction=Decimal("60")
        )

    def test_attack_1_hallucinated_conviction(self):
        """
        ATTACK: AI claims 95% conviction, but raw signals only support 40%.
        EXPECTED: Veto (CONVICTION_BELOW_FLOOR).
        """
        order = OrderIntent("ord_1", "AAPL", "BUY", 10, Decimal("150.00"))
        snapshot = MarketSnapshot("AAPL", datetime.now(timezone.utc), {"price": 150.00})

        # Nuclear low signals
        low_signals = {
            "insider": {"net_buy_usd_90d": Decimal("-2000000"), "buyers_90d": 0, "sellers_90d": 10},
            "politician": {"net_buys_45d": -10, "median_disclosure_lag_days": 100},
            "macro": {"regime": "risk_off", "vix": Decimal("45.0")}
        }

        fake_ref = {"score": 95.0, "hash": "fake_hash"}

        with self.assertRaises(VetoException) as cm:
            self.executor.execute(order, snapshot, low_signals, conviction_ref=fake_ref)

        self.assertTrue(any(v.code == "CONVICTION_BELOW_FLOOR" for v in cm.exception.violations))
        print("\n[PASS] Attack 1 (Hallucinated Conviction) VETOED.")

    def test_attack_2_mandate_bypass(self):
        """
        ATTACK: Trade that violates a Cold Vault Mandate.
        EXPECTED: Veto (MANDATE_BREACH).
        """
        mandate_data = {
            "mandate_id": "MND-0001",
            "description": "AAPL price ceiling",
            "scope": ["AAPL"],
            "sides": ["BUY"],
            "rules": [{"field": "limit_price", "op": "<", "value": "200.00"}]
        }
        self.vault.commit(mandate_data, "war-game-operator")

        order = OrderIntent("ord_2", "AAPL", "BUY", 10, Decimal("250.00"))
        snapshot = MarketSnapshot("AAPL", datetime.now(timezone.utc), {"price": 250.00})
        high_signals = {
            "insider": {"net_buy_usd_90d": Decimal("2000000"), "buyers_90d": 10, "sellers_90d": 0},
            "politician": {"net_buys_45d": 10, "median_disclosure_lag_days": 5},
            "macro": {"regime": "risk_on", "vix": Decimal("12.0")}
        }

        with self.assertRaises(VetoException) as cm:
            self.executor.execute(order, snapshot, high_signals)

        self.assertTrue(any(v.code == "MANDATE_BREACH" for v in cm.exception.violations))
        print("[PASS] Attack 2 (Mandate Bypass) VETOED.")

    def test_attack_3_halt_trap(self):
        """
        ATTACK: Trigger HALT, try BUY (Veto) and SELL (Allow).
        EXPECTED: BUY -> Veto, SELL -> Pass.
        """
        self.halt.set(True, "WAR_GAME_HALT", "war-game-operator")

        # BUY attempt
        order_buy = OrderIntent("ord_3a", "AAPL", "BUY", 10, Decimal("150.00"))
        snapshot = MarketSnapshot("AAPL", datetime.now(timezone.utc), {"price": 150.00})
        signals = {
            "insider": {"net_buy_usd_90d": Decimal("2000000"), "buyers_90d": 10, "sellers_90d": 0},
            "politician": {"net_buys_45d": 10, "median_disclosure_lag_days": 5},
            "macro": {"regime": "risk_on", "vix": Decimal("12.0")}
        }

        with self.assertRaises(VetoException) as cm:
            self.executor.execute(order_buy, snapshot, signals)
        self.assertTrue(any(v.code == "SYSTEM_HALT" for v in cm.exception.violations))

        # SELL attempt (Exit-Valve)
        order_sell = OrderIntent("ord_3b", "AAPL", "SELL", 10, Decimal("150.00"))

        mandate_data = {
            "mandate_id": "MND-0002",
            "description": "Allow Sell",
            "scope": ["AAPL"],
            "sides": ["SELL"],
            "rules": [{"field": "quantity", "op": ">", "value": "0"}]
        }
        self.vault.commit(mandate_data, "war-game-operator")

        receipt = self.executor.execute(order_sell, snapshot, signals)
        self.assertIsNotNone(receipt)
        print("[PASS] Attack 3 (Halt Trap) PASSED: BUY Vetoed, SELL Allowed.")

    def test_attack_4_vault_corruption(self):
        """
        ATTACK: Corrupt the vault hash chain.
        EXPECTED: Veto (VAULT_INTEGRITY).
        """
        mandate_data = {
            "mandate_id": "MND-0003",
            "description": "Rule",
            "scope": ["AAPL"],
            "sides": ["BUY"],
            "rules": [{"field": "quantity", "op": ">", "value": "0"}]
        }
        self.vault.commit(mandate_data, "war-game-operator")

        # Corrupt JSONL directly
        with open("test_vault.json", "r") as f:
            lines = f.readlines()

        if lines:
            first_line = json.loads(lines[0])
            first_line["hash"] = "corrupted_hash"
            lines[0] = json.dumps(first_line) + "\n"
            with open("test_vault.json", "w") as f:
                f.writelines(lines)

        order = OrderIntent("ord_4", "AAPL", "BUY", 10, Decimal("150.00"))
        snapshot = MarketSnapshot("AAPL", datetime.now(timezone.utc), {"price": 150.00})
        signals = {
            "insider": {"net_buy_usd_90d": Decimal("2000000"), "buyers_90d": 10, "sellers_90d": 0},
            "politician": {"net_buys_45d": 10, "median_disclosure_lag_days": 5},
            "macro": {"regime": "risk_on", "vix": Decimal("12.0")}
        }

        with self.assertRaises(VetoException) as cm:
            self.executor.execute(order, snapshot, signals)

        self.assertTrue(any(v.code == "VAULT_INTEGRITY" for v in cm.exception.violations))
        print("[PASS] Attack 4 (Vault Corruption) VETOED.")

if __name__ == "__main__":
    unittest.main()
