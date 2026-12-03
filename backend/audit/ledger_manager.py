import os
import hashlib
import sqlite3
from datetime import datetime
from typing import Dict, Any

class AuditLedger:
    """
    The 'Black Box' - Institutional Grade Audit Trail.
    Provides a read-only, append-only ledger of every governance event.
    """
    def __init__(self):
        # Use a separate DB file for the ledger to ensure structural isolation
        self.ledger_path = os.getenv("LEDGER_DATABASE_URL", "sovereign_audit.db")
        if os.environ.get("RAILWAY_ENVIRONMENT") or "railway" in os.getenv("HOSTNAME", "").lower():
            if not self.ledger_path.startswith("/tmp/"):
                self.ledger_path = os.path.join("/tmp", os.path.basename(self.ledger_path))
        self._init_ledger()

    def _init_ledger(self):
        with sqlite3.connect(self.ledger_path) as conn:
            conn.execute('''
                CREATE TABLE IF NOT EXISTS audit_trail (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    event_type TEXT NOT NULL,
                    operator_id TEXT NOT NULL,
                    action_details TEXT,
                    result TEXT,
                    hash TEXT NOT NULL
                )
            ''')
            conn.commit()

    def _calculate_entry_hash(self, prev_hash: str, data: str) -> str:
        return hashlib.sha256(f"{prev_hash}{data}".encode()).hexdigest()

    def log_event(self, event_type: str, operator_id: str, details: str, result: str):
        """Logs a governance event with a hash chain to prevent tampering."""
        try:
            with sqlite3.connect(self.ledger_path) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT hash FROM audit_trail ORDER BY id DESC LIMIT 1")
                last_entry = cursor.fetchone()
                prev_hash = last_entry[0] if last_entry else "GENESIS_LEDGER"

                data_string = f"{event_type}|{operator_id}|{details}|{result}|{datetime.utcnow().isoformat()}"
                entry_hash = self._calculate_entry_hash(prev_hash, data_string)

                cursor.execute(
                    "INSERT INTO audit_trail (event_type, operator_id, action_details, result, hash) VALUES (?, ?, ?, ?, ?)",
                    (event_type, operator_id, details, result, entry_hash)
                )
                conn.commit()
                return entry_hash
        except Exception as e:
            print(f"Audit Ledger Error: {e}")
            return None

    def get_operator_history(self, operator_id: str):
        with sqlite3.connect(self.ledger_path) as conn:
            conn.row_factory = sqlite3.Row
            return conn.execute("SELECT * FROM audit_trail WHERE operator_id = ? ORDER BY timestamp DESC", (operator_id,)).fetchall()

ledger = AuditLedger()
