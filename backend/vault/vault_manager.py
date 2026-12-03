import hashlib
import json
import os
import psycopg2
from psycopg2.extras import RealDictCursor
from datetime import datetime
from typing import List, Dict, Optional, Tuple

class SovereignVault:
    """
    The 'Corporate Brain' - Implements immutable memory tiers using PostgreSQL.
    Protects core mandates from 'Context Rot' and ephemeral disk wipes.
    """
    def __init__(self):
        self.conn_url = os.getenv("DATABASE_URL")

    def _get_conn(self):
        return psycopg2.connect(self.conn_url, cursor_factory=RealDictCursor)

    def _calculate_hash(self, data: str, prev_hash: str = "") -> str:
        payload = f"{prev_hash}{data}".encode('utf-8')
        return hashlib.sha256(payload).hexdigest()

    def commit_mandate(self, mandate: str, operator_id: str) -> Tuple[bool, str]:
        """
        Commits a core mandate to the Cold Layer in PostgreSQL.
        """
        try:
            with self._get_conn() as conn:
                with conn.cursor() as cur:
                    # Create table if not exists
                    cur.execute('''
                        CREATE TABLE IF NOT EXISTS cold_vault (
                            id SERIAL PRIMARY KEY,
                            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                            operator TEXT,
                            mandate TEXT,
                            hash TEXT,
                            prev_hash TEXT
                        )
                    ''')

                    # Get last hash
                    cur.execute("SELECT hash FROM cold_vault ORDER BY id DESC LIMIT 1")
                    last_entry = cur.fetchone()
                    prev_hash = last_entry['hash'] if last_entry else "GENESIS"

                    new_hash = self._calculate_hash(mandate, prev_hash)

                    cur.execute(
                        "INSERT INTO cold_vault (operator, mandate, hash, prev_hash) VALUES (%s, %s, %s, %s)",
                        (operator_id, mandate, new_hash, prev_hash)
                    )
                    conn.commit()
                    return True, new_hash
        except Exception as e:
            print(f"Vault Error: {e}")
            return False, ""

    def get_sovereign_truth(self) -> List[str]:
        """Returns all immutable mandates for agent context injection."""
        try:
            with self._get_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT mandate FROM cold_vault ORDER BY id ASC")
                    return [row['mandate'] for row in cur.fetchall()]
        except Exception:
            return []

    def verify_vault_integrity(self) -> bool:
        """Performs a full hash-chain audit in the database."""
        try:
            with self._get_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT mandate, hash FROM cold_vault ORDER BY id ASC")
                    rows = cur.fetchall()

                    prev_hash = "GENESIS"
                    for row in rows:
                        actual_hash = self._calculate_hash(row['mandate'], prev_hash)
                        if actual_hash != row['hash']:
                            return False
                        prev_hash = row['hash']
                    return True
        except Exception:
            return False
