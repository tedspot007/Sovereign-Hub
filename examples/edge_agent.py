"""Sketch of a project server's side of the Sovereign Mesh.

The project asks the Hub to execute an action. In a mesh the Hub does not act
itself: it returns an approval certificate. This server verifies it with
EdgeVerifier and only then runs the action with credentials that only this
server holds. Anything that fails verification is refused.

    HUB=https://hub.internal HUB_TOKEN=... HUB_PUBLIC_KEY=... PROJECT_ID=payments \
        python examples/edge_agent.py
"""
from __future__ import annotations

import json
import os
import urllib.request

from backend.executor.sober_executor import ActionIntent
from backend.mesh.certificates import EdgeRejected, EdgeVerifier

VERIFIER = EdgeVerifier(os.environ["HUB_PUBLIC_KEY"], os.environ["PROJECT_ID"])


def ask_hub(action: dict, state: dict) -> dict:
    req = urllib.request.Request(
        os.environ["HUB"] + "/api/executor/execute", method="POST",
        data=json.dumps({"action": action, "state": state}).encode(),
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + os.environ["HUB_TOKEN"]})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())


def run_locally(action: dict) -> None:
    print("deploying", action["params"])  # the real deploy, with this server's own credentials


def governed(action: dict, state: dict) -> None:
    receipt = ask_hub(action, state)  # urllib raises on 409: a veto, so nothing runs
    normalized = ActionIntent.from_dict(action).to_dict()  # hash exactly what the Hub hashed
    try:
        VERIFIER.verify(receipt.get("certificate"), normalized)
    except EdgeRejected as exc:
        raise SystemExit(f"refused: {exc}")
    run_locally(normalized)
