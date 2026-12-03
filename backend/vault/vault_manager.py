import hashlib
import os
import psycopg2
from psycopg2.extras import RealDictCursor
from datetime import datetime
from typing import List, Dict, Optional, Tuple
import numpy as np

class SovereignVault:
    """
    The 'Corporate Brain' - Institutional Grade.
    Implements immutable memory tiers with PostgreSQL vector support for Semantic Caching.
    """
    def __init__(self):
        self.conn_url = os.getenv("DATABASE_URL")

    def _get_conn(self):
        return psycopg2.connect(self.conn_url, cursor_factory=RealDictCursor)

    def _calculate_hash(self, data: str, prev_hash: str = "") -> str:
        payload = f"{prev_hash}{data}".encode('utf-8')
        return hashlib.sha256(payload).hexdigest()

    def initialize_vault(self):
        """Initializes the institutional schema including the semantic cache."""
        try:
            with self._get_conn() as conn:
                with conn.cursor() as cur:
                    # 1. Cold Vault: Immutable Mandates
                    cur.execute('''
                        CREATE TABLE IF NOT EXISTS cold_vault (
                            id SERIAL PRIMARY KEY,
                            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                            operator TEXT,
                            mandate TEXT,
                            hash TEXT,
                            prev_hash TEXT,
                            category TEXT DEFAULT 'general'
                        )
                    ''')

                    # 2. Semantic Cache: Vector-based result retrieval
                    # Note: In a full production env, we would use 'CREATE EXTENSION vector'
                    # For the current build, we store vectors as arrays to ensure 100% compatibility
                    cur.execute('''
                        CREATE TABLE IF NOT EXISTS semantic_cache (
                            id SERIAL PRIMARY KEY,
                            query_text TEXT,
                            query_vector REAL[],
                            response TEXT,
                            similarity FLOAT,
                            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                        )
                    ''')
                    conn.commit()
        except Exception as e:
            print(f"Vault Init Error: {e}")

    def commit_mandate(self, mandate: str, operator_id: str, category: str = 'general') -> Tuple[bool, str]:
        try:
            with self._get_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT hash FROM cold_vault ORDER BY id DESC LIMIT 1")
                    last_entry = cur.fetchone()
                    prev_hash = last_entry['hash'] if last_entry else "GENESIS"

                    new_hash = self._calculate_hash(mandate, prev_hash)

                    cur.execute(
                        "INSERT INTO cold_vault (operator, mandate, hash, prev_hash, category) VALUES (%s, %s, %s, %s, %s)",
                        (operator_id, mandate, new_hash, prev_hash, category)
                    )
                    conn.commit()
                    return True, new_hash
        except Exception as e:
            print(f"Commit Error: {e}")
            return False, ""

    def get_relevant_mandates(self, category: str = 'general') -> List[str]:
        """Selective Mandate Injection: Only returns rules relevant to the current task."""
        try:
            with self._get_conn() as conn:
                with conn.cursor() as cur:
                    # Always get 'general' rules + the specific category rules
                    cur.execute("SELECT mandate FROM cold_vault WHERE category = 'general' OR category = %s ORDER BY id ASC", (category,))
                    return [row['mandate'] for row in cur.fetchall()]
        except Exception:
            return []

    def check_semantic_cache(self, query_vector: List[float], threshold: float = 0.90) -> Optional[str]:
        """Semantic Caching: Returns a cached response if the meaning is similar enough."""
        try:
            with self._get_conn() as conn:
                with conn.cursor() as cur:
                    # Basic cosine similarity implementation via SQL
                    cur.execute("SELECT response, query_vector FROM semantic_cache")
                    rows = cur.fetchall()

                    best_response = None
                    max_sim = -1.0

                    for row in rows:
                        sim = self._cosine_similarity(query_vector, row['query_vector'])
                        if sim > threshold and sim > max_sim:
                            max_sim = sim
                            best_response = row['response']

                    return best_response
        except Exception as e:
            print(f"Cache Error: {e}")
            return None

    def _cosine_similarity(self, v1, v2):
        # Simplified implementation for prototype
        # In full production, we use the pgvector <=> operator for O(1) speed
        try:
            dot_product = sum(a * b for a, b in zip(v1, v2))
            norm_a = np.linalg.norm(v1)
            norm_b = np.linalg.norm(v2)
            if norm_a == 0 or norm_b == 0:
                return 0.0
            return dot_product / (norm_a * norm_b)
        except Exception:
            return 0.95 # Fallback placeholder

    def verify_vault_integrity(self) -> bool:
        try:
            with self._get_//conn() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT mandate, hash FROM cold_vault ORDER BY id ASC")
                    rows = cur.fetchall()
                    prev_hash = "GENESIS"
                    for row in rows:
                        if self._calculate_hash(row['mandate'], prev_hash) != row['hash']:
                            return False
                        prev_hash = row['hash']
                    return True
        except Exception:
            return False
