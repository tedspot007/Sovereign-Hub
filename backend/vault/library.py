"""Institutional Mandate Library: A set of high-standard rules for the Sovereign Hub.
These are designed to protect capital against AI hallucinations and market anomalies.
"""
from __future__ import annotations
from decimal import Decimal
from typing import Any

# Standard institutional-grade mandates
# These can be committed to the Cold Vault to establish the 'Sovereign Standard'.
SOVEREIGN_STANDARDS = [
    {
        "mandate_id": "MND-INST-001",
        "description": "Liquidity Guard: Limit order to < 1% of 20d Avg Volume",
        "scope": ["*"],
        "sides": ["BUY"],
        "rules": [
            {"field": "notional", "op": "<", "value": "0.01 * avg_volume_20d"}
            # Note: The executor currently handles simple comparisons.
            # Cross-field math (like 0.01 * volume) requires an update to the
            # rule evaluator or pre-calculated snapshot fields.
        ],
    },
    {
        "mandate_id": "MND-INST-002",
        "description": "Volatility Brake: Veto BUYs when VIX > 35",
        "scope": ["*"],
        "sides": ["BUY"],
        "rules": [
            {"field": "vix", "op": "<", "value": "35.0"}
        ],
    },
    {
        "mandate_id": "MND-INST-003",
        "description": "Conviction Floor: Absolute minimum score of 65 for any trade",
        "scope": ["*"],
        "sides": ["BUY", "SELL"],
        "rules": [
            {"field": "conviction_score", "op": ">=", "value": "65.0"}
        ],
    },
    {
        "mandate_id": "MND-INST-004",
        "description": "Anti-Penny Stock: Minimum price of $1.00",
        "scope": ["*"],
        "sides": ["BUY"],
        "rules": [
            {"field": "limit_price", "op": ">=", "value": "1.00"}
        ],
    }
]

def get_standard_mandates() -> list[dict[str, Any]]:
    return SOVEREIGN_STANDARDS
