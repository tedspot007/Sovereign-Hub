import os
import sqlite3
from datetime import datetime, timedelta
from typing import List, Dict, Any, Tuple
from backend.analyst.eye import eye

class TrustAnalytics:
    """
    The Sovereign Analyst Engine.
    Provides continuous auditing, drift monitoring, and ROI calculations.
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

                cursor.execute("SELECT COUNT(*) as total FROM audit_trail WHERE event_type = 'AUTHORITY_CHECK'")
                total = cursor.fetchone()['total']

                cursor.execute("SELECT COUNT(*) as vetoes FROM audit_trail WHERE event_type = 'AUTHORITY_CHECK' AND result LIKE 'VETOED%'")
                vetoes = cursor.fetchone()['vetoes']

                cursor.execute("SELECT details FROM audit_trail WHERE event_type = 'AUTHORITY_CHECK'")
                rows = cursor.fetchall()
                total_tokens_used = 0
                for row in rows:
                    try:
                        details = row['details']
                        if 'Tokens:' in details:
                            token_val = details.split('Tokens: ')[-1].split(',')[0].strip()
                            total_tokens_used += int(token_val)
                    except:
                        continue

                cursor.execute("SELECT COUNT(*) as fails FROM audit_trail WHERE event_type = 'HEARTBEAT_FAILURE'")
                heartbeat_fails = cursor.fetchone()['fails']

                veto_rate = (vetoes / total * 100) if total > 0 else 0
                trust_score = 100 - (veto_rate * 0.5) - (heartbeat_fails * 2)

                # Governance Efficiency: Ratio of successful authorizations to total requests
                # High efficiency means the system is correctly filtering and permitting valid actions.
                gov_efficiency = ( (total - vetoes) / total * 100) if total > 0 else 0
                tokens_saved = vetoes * 15000

                return {
                    "total_checks": total,
                    "vetoes_prevented": vetoes,
                    "heartbeat_failures": heartbeat_fails,
                    "veto_rate": f"{veto_rate:.2f}%",
                    "governance_efficiency": f"{gov_efficiency:.2f}%",
                    "institutional_trust_score": max(0, min(100, trust_score)),
                    "risk_avoidance_index": "HIGH" if vetoes > 5 else "MODERATE",
                    "tokens_saved": tokens_saved,
                    "tokens_used": total_tokens_used
                }
        except Exception as e:
            print(f"Analytics Error: {e}")
            return {"error": "Ledger not found or corrupted"}

    def get_fleet_drift_report(self) -> List[Dict[str, Any]]:
        """
        Analyzes reasoning traces across the fleet to identify
        systemic semantic drift. Now includes time-series trend analysis.
        """
        try:
            with sqlite3.connect(self.ledger_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()

                # Fetch the most recent reasoning traces from heartbeats
                cursor.execute("SELECT operator_id, details as trace, timestamp FROM audit_trail WHERE event_type = 'HEARTBEAT' ORDER BY timestamp DESC LIMIT 500")
                rows = cursor.fetchall()

                # Organize by operator to calculate trends
                fleet_data = {}
                for row in rows:
                    op_id = row['operator_id']
                    if op_id not in fleet_data:
                        fleet_data[op_id] = []

                    trace = row['trace']
                    drift_score = eye.get_drift_score(trace)
                    fleet_data[op_id].append({
                        "timestamp": row['timestamp'],
                        "score": drift_score
                    })

                reports = []
                for op_id, history in fleet_data.items():
                    # history is sorted DESC (newest first), reverse for trend
                    scores = [h['score'] for h in reversed(history)]

                    # Trend Calculation: simple delta between first 5 and last 5 readings
                    if len(scores) >= 10:
                        initial_avg = sum(scores[:5]) / 5
                        recent_avg = sum(scores[-5:]) / 5
                        trend = "INCREASING" if recent_avg > initial_avg + 1 else ("DECREASING" if recent_avg < initial_avg - 1 else "STABLE")
                    else:
                        trend = "INSUFFICIENT_DATA"

                    current_score = scores[-1]
                    reports.append({
                        "operator_id": op_id,
                        "current_drift": current_score,
                        "trend": trend,
                        "status": "STABLE" if current_score < 5 else ("UNSTABLE" if current_score < 15 else "CRITICAL"),
                        "history": history[:20] # Return latest 20 for time-series plotting
                    })

                return reports
        except Exception as e:
            print(f"Drift Report Error: {e}")
            return []

analytics = TrustAnalytics()
