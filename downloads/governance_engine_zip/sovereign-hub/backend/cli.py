"""Operator CLI.

  python -m backend.cli init [--profile P ...]     create data dir, seed mandates, start HALTED
                                                  profiles: universal (always), software, game, finance
  python -m backend.cli add-operator OPR-0007 4   create an operator; prints its token once
  python -m backend.cli verify                    verify vault and audit chains
  python -m backend.cli status                    print halt state and vault head
"""
from __future__ import annotations

import argparse
import json
import sys

from .api.auth import OperatorRegistry
from .api.service import Config, SovereignService
from .vault.mandates import mandate_profiles


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sovereign")
    sub = p.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("init")
    i.add_argument("--profile", action="append", default=[], choices=sorted(set(mandate_profiles()) - {"universal"}),
                   help="add a domain profile on top of the universal mandates (repeatable)")
    a = sub.add_parser("add-operator")
    a.add_argument("operator_id")
    a.add_argument("level", type=int, choices=[1, 2, 3, 4])
    sub.add_parser("verify")
    sub.add_parser("status")
    args = p.parse_args(argv)

    svc = SovereignService(Config.from_env())

    if args.cmd == "init":
        if svc.vault.head()["seq"] >= 0:
            print("vault already initialised; nothing changed")
            return 0
        profiles = mandate_profiles()
        for m in [m for name in ["universal", *args.profile] for m in profiles[name]]:
            e = svc.vault.commit(m, "GENESIS")
            print(f"committed {m['mandate_id']}  seq={e.seq}  hash={e.hash}")
        svc.halt.set(True, "initial state: armed by operator only", "GENESIS")
        print("system_halt = TRUE. Disengage with an L4 operator via POST /api/system/halt.")
        return 0
    if args.cmd == "add-operator":
        token = OperatorRegistry(svc.operators.path).add(args.operator_id, args.level)
        print(f"{args.operator_id} (L{args.level}) token, shown once:\n{token}")
        return 0
    if args.cmd == "verify":
        v, a = svc.vault.verify(), svc.audit.verify()
        print(json.dumps({"vault_verified": v, "audit_verified": a}))
        return 0 if (v and a) else 2
    if args.cmd == "status":
        print(json.dumps({"system_halt": svc.halt.state(), "vault_head": svc.vault.head()}, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
