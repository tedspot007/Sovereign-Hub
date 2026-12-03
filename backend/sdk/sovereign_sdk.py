import hashlib
import requests
import time
from typing import List, Optional, Dict, Any

class SovereignAgent:
    """
    The Sovereign SDK Wrapper.
    Turns any AI agent into a governed Sovereign Agent with a single wrapper.
    """
    def __init__(self, agent_instance, hub_url: str = "http://localhost:8000", operator_email: str = "operator@sovereign.hub"):
        self.agent = agent_instance
        self.hub_url = hub_url
        self.operator_email = operator_email

    def execute_governed_action(self, action_description: str, requested_level: int, reasoning_trace: str, signatures: List[str] = None, token_usage: int = 0):
        """
        Wraps an agent action with the full Sovereign governance flow:
        1. Heartbeat -> 2. PoR Hash -> 3. Authority Check -> 4. Execution
        """
        # 1. Send Heartbeat
        requests.post(f"{self.hub_url}/api/heartbeat", json={
            "email": self.operator_email,
            "reasoning_trace": reasoning_trace,
            "current_action": action_description
        })

        # 2. Generate Proof-of-Reasoning (PoR) Hash
        reasoning_hash = hashlib.sha256(reasoning_trace.encode()).hexdigest()

        # 3. Authority Check
        response = requests.post(f"{self.hub_url}/api/authority/check", json={
            "email": self.operator_email,
            "requested_level": requested_level,
            "signatures": signatures or [],
            "reasoning_hash": reasoning_hash,
            "token_usage": token_usage
        })

        if response.status_code == 200:
            print(f"[SOVEREIGN] Action Authorized: {action_description}")
            # In a real app, this would call the actual agent's execution method
            return self.agent.execute(action_description)
        else:
            print(f"[SOVEREIGN] ACTION VETOED: {response.text}")
            return {"status": "VETOED", "reason": response.text}

    def execute(self, action_description: str, **kwargs):
        """Fallback for compatibility with original agent interface"""
        return self.agent.execute(action_description, **kwargs)
