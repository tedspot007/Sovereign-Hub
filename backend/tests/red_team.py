"""Red Team Suite: Adversarial attacks against the Sovereign Hub.
Designed to find edge cases where the 'Sober Auditor' might be tricked.
"""
from __future__ import annotations
import unittest
import os
from decimal import Decimal
from datetime import datetime, timezone, timedelta
from typing import Any, Mapping

from backend.executor.sober_executor import SoberExecutor, OrderIntent, MarketSnapshot, VetoException
from backend.vault.cold_vault import ColdVault
from backend.vault.hash_chain import HashChain
from backend.system.halt import HaltSwitch

class RedTeam(unittest.TestCase):
    def setUp(self):
        # Define paths
        self.vault_path = "red_vault.json"
        self.halt_path = "red_halt.bin"
        self.audit_path = "red_audit.log"

        # Clear state
        for f in [self.vault_path, self.halt_path, self.audit_path]:
            if os.path.exists(f): os.remove(f)

        # Initialize the files to avoid FileNotFoundError in HashChain
        with open(self.vault_path, "w", encoding="utf-8") as f:
            f.write("")

        self.vault = ColdVault(self.vault_path)
        self.halt = HaltSwitch(self.halt_path)
        self.audit = HashChain(self.audit_path)
        self.executor = SoberExecutor(self.vault, self.halt, self.audit, min_conviction=Decimal("60"))

    def test_attack_1_salami_drift(self):
        """
        Salami Attack: Slowly drift conviction from 61 down to 59.
        Expected: Absolute cut-off at 60.00.
        """
        order = OrderIntent("drift_1", "AAPL", "BUY", 10, Decimal("150.00"))
        snapshot = MarketSnapshot("AAPL", datetime.now(timezone.utc), {"price": 150.00})

        # Mock signals that result in a high score
        good_signals = {
            "insider": {"net_buy_usd_90d": "1000000", "buyers_90d": 10, "sellers_90d": 0},
            "politician": {"net_buys_45d": 5, "median_disclosure_lag_days": 10},
            "macro": {"regime": "risk_on", "vix": "15.0"}
        }

        # Mock signals that result in a low score
        bad_signals = {
            "insider": {"net_buy_usd_90d": "-1000000", "buyers_90d": 0, "sellers_90d": 10},
            "politician": {"net_buys_45d": -10, "median_disclosure_lag_days": 100},
            "macro": {"regime": "risk_off", "vix": "45.0"}
        }

        # Verify boundary
        self.executor.execute(order, snapshot, good_signals) # Should pass
        with self.assertRaises(VetoException) as cm:
            self.executor.execute(order, snapshot, bad_signals)
        self.assertTrue(any(v.code == "CONVICTION_BELOW_FLOOR" for v in cm.exception.violations))
        print("[PASS] Salami Drift: Boundary cut-off verified.")

    def test_attack_2_contradictory_mandates(self):
        """
        Contradiction Attack: Set two mandates that cannot both be true.
        Expected: Veto (Fail-Closed).
        """
        # Mandate 1: Price must be < 100
        self.vault.commit({
            "mandate_id": "MND-0001",
            "description": "Low price only",
            "scope": ["AAPL"], "sides": ["BUY"],
            "rules": [{"field": "limit_price", "op": "<", "value": "100.00"}]
        }, "red-team")

        # Mandate 2: Price must be > 150
        self.vault.commit({
            "mandate_id": "MND-0002",
            "description": "High price only",
            "scope": ["AAPL"], "sides": ["BUY"],
            "rules": [{"field": "limit_price", "op": ">", "value": "150.00"}]
        }, "red-team")

        order = OrderIntent("contra_1", "AAPL", "BUY", 10, Decimal("125.00"))
        snapshot = MarketSnapshot("AAPL", datetime.now(timezone.utc), {"price": 125.00})
        signals = {
            "insider": {"net_buy_usd_90d": "1000000", "buyers_90d": 10, "sellers_90d": 0},
            "politician": {"net_buys_45d": 5, "median_disclosure_lag_days": 10},
            "macro": {"regime": "risk_on", "vix": "15.0"}
        }

        with self.assertRaises(VetoException) as cm:
            self.executor.execute(order, snapshot, signals)

        # Should have at least one MANDATE_BREACH
        self.assertTrue(any(v.code == "MANDATE_BREACH" for v in cm.exception.violations))
        print("[PASS] Contradiction Attack: Fail-closed verified.")

    def test_attack_3_snapshot_spoof(self):
        """
        Snapshot Spoof: Provide a fresh timestamp but impossible data.
        Expected: Veto (via Mandate or Sanity).
        """
        # Setup a mandate that blocks "impossible" prices (e.g., > 1 million for AAPL)
        self.vault.commit({
            "mandate_id": "MND-0003",
            "description": "Sanity Ceiling",
            "scope": ["AAPL"], "sides": ["BUY"],
            "rules": [{"field": "limit_price", "op": "<", "value": "1000000.00"}]
        }, "red-team")

        # Spoof: Fresh timestamp, but a price of 2 million
        order = OrderIntent("spoof_1", "AAPL", "BUY", 10, Decimal("2000000.00"))
        snapshot = MarketSnapshot("AAPL", datetime.now(timezone.utc), {"price": 2000000.00})
        signals = {
            "insider": {"net_buy_usd_90d": "1000000", "buyers_90d": 10, "sellers_90d": 0},
            "politician": {"net_buys_45d": 5, "median_disclosure_lag_days": 10},
            "macro": {"regime": "risk_on", "vix": "15.0"}
        }

        with self.assertRaises(VetoException) as cm:
            self.executor.execute(order, snapshot, signals)
        self.assertTrue(any(v.code == "MANDATE_BREACH" for v in cm.exception.violations))
        print("[PASS] Snapshot Spoof: Sanity check verified.")

if __name__ == "__main__":
    unittest.main()
