"""
Monitoring and Heartbeat system for the Sovereign Mesh.
Tracks connectivity and health of remote project servers.
"""
from __future__ import annotations
import time
import threading
from typing import Dict, Any, List
from datetime import datetime, timezone

class MeshMonitor:
    def __init__(self, check_interval: int = 30):
        self.check_interval = check_interval
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.lock = threading.Lock()
        self._stop_event = threading.Event()

    def register_node(self, node_id: str, endpoint: str):
        with self.lock:
            self.nodes[node_id] = {
                "endpoint": endpoint,
                "status": "unknown",
                "last_seen": None,
                "latency": 0,
                "error": None
            }

    def update_node_status(self, node_id: str, status: str, latency: float = 0, error: str = None):
        with self.lock:
            if node_id in self.nodes:
                self.nodes[node_id].update({
                    "status": status,
                    "last_seen": datetime.now(timezone.utc).isoformat(),
                    "latency": latency,
                    "error": error
                })

    def get_mesh_health(self) -> List[Dict[str, Any]]:
        with self.lock:
            return [{"id": k, **v} for k, v in self.nodes.items()]

    def start_heartbeat_loop(self):
        # In a real deploy, this would spawn a thread that pings registered endpoints
        pass

    def stop(self):
        self._stop_event.set()
