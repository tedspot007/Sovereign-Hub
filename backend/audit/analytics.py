import os
import sqlite3
from datetime import datetime
from typing import List, Dict, Any

class TrustAnalytics:
    """
    The ROI Engine.
    Translates raw Audit Ledger data into a 'Trust Scorecard' for CTOs.
    """
    def __init__(self):
        self.ledger_path = os.getenv("LEDGER_DATABASE_URL", "sovereign_audit.db")
        if os.environ.get("RAILWAY_ENVIRONMENT") or "railway" in os.getenv("HOSTNAME", "").lower():
            if not self.ledger_path.startswith("/tmp/"):
                self.ledger_path = os.path.join("/tmp", os.path.basename(self.ledger_path))

    def get_trust_metrics(self) -> Dict[str, Any]:
        """Calculates Risk Avoidance and Governance Efficiency."""
        try:
            with sqlite3.connect(self.ledger_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()

                # Total checks
                cursor.execute("SELECT COUNT(*) as total FROM audit_trail WHERE event_type = 'AUTHORITY_CHECK'")
                total = cursor.fetchone()['total']

                # Total vetoes
                cursor.execute("SELECT COUNT(*) as vetoes FROM audit_trail WHERE event_type = 'AUTHORITY_CHECK' AND result LIKE 'VETOED%'")
                vetoes = cursor.fetchone()['vetoes']

                # Total tokens used (sum of all tracked token_usage in details)
                # We store token_usage in the 'details' column as a string "Requested Level: X, ..., Tokens: Y"
                cursor.execute("SELECT details FROM audit_trail WHERE event_type = 'AUTHORITY_CHECK'")
                rows = cursor.fetchall()
                total_tokens_used = 0
                for row in rows:
                    try:
                        # Extract number after 'Tokens: '
                        details = row['details']
                        if 'Tokens:' in details:
                            token_val = details.split('Tokens: ')[-1].split(',')[0].strip()
                            total_tokens_used += int(token_val)
                    except:
                        continue

                # Heartbeat failures
                cursor.execute("SELECT COUNT(*) as fails FROM audit_trail WHERE event_type = 'HEARTBEAT_FAILURE'")
                heartbeat_fails = cursor.fetchone()['fails']

                # Calculate metrics
                veto_rate = (vetoes / total * 100) if total > 0 else 0
                trust_score = 100 - (veto_rate * 0.5) - (heartbeat_fails * 2) # Simplified logic

                # TOKEN SAVINGS CALCULATION:
                # Average cost of a failed high-stakes agentic loop is ~15k tokens.
                tokens_saved = vetoes * 15000

                return {
                    "total_checks": total,
                    "vetoes_prevented": vetoes,
                    "heartbeat_failures": heartbeat_fails,
                    "veto_rate": f"{veto_rate:.2f}%",
                    "institutional_trust_score": max(0, min(100, trust_score)),
                    "risk_avoidance_index": "HIGH" if vetoes > 5 else "MODERATE",
                    "tokens_saved": tokens_saved,
                    "tokens_used": total_tokens_used
                }
        except Exception as e:
            print(f"Analytics Error: {e}")
            return {"error": "Ledger not found or corrupted"}

analytics = TrustAnalytics()
