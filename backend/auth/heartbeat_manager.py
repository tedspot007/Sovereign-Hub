import os
import time
from typing import Dict

class HeartbeatMonitor:
    """
    The 'Dead Man's Switch'.
    Monitors agent liveness and reasoning flow.
    """
    def __init__(self, timeout_seconds: int = 300):
        self.timeout = timeout_seconds
        self.last_heartbeats: Dict[str, float] = {}

    def record_heartbeat(self, email: str):
        self.last_heartbeats[email] = time.time()

    def is_alive(self, email: str) -> bool:
        last_time = self.last_heartbeats.get(email)
        if last_time is None:
            return False # No heartbeat yet = not alive
        return (time.time() - last_time) < self.timeout

heartbeat_monitor = HeartbeatMonitor()
