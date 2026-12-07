"""Operator CLI.

  python -m backend.cli init [--profile P ...]     create data dir, seed mandates, start HALTED
                                                  profiles: universal (always), software, game, finance
  python -m backend.cli add-operator OPR-0007 4 [--projects a,b]   create an operator; prints its token once
  python -m backend.cli keygen --out opr-0007.pem               create an Ed25519 key; prints the public key
  python -m backend.cli quorum-init --threshold 2 --signer OPR-0007=<pubkey> --signer ...
                                                  write the genesis quorum policy; prints the anchor hash
  python -m backend.cli sign --key opr-0007.pem --proposal <proposal_id>      sign a proposal
  python -m backend.cli sign-event --key project.pem --event event.json       sign a mesh event
  python -m backend.cli invite --level 4 --note "founding member"             founding invites, before quorum-init
  python -m backend.cli verify                    verify vault and audit chains
  python -m backend.cli status                    print halt state and vault head
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .api.auth import OperatorRegistry
from .api.service import Config, SovereignService
from .common import signing
from .common.canonical import sha256_hex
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
    a.add_argument("--projects", default="*", help="comma-separated mesh projects this token may act on")
    k = sub.add_parser("keygen")
    k.add_argument("--out", required=True)
    q = sub.add_parser("quorum-init")
    q.add_argument("--threshold", type=int, required=True)
    q.add_argument("--signer", action="append", required=True, help="OPERATOR_ID=PUBLIC_KEY")
    sg = sub.add_parser("sign")
    sg.add_argument("--key", required=True)
    sg.add_argument("--proposal", required=True)
    iv = sub.add_parser("invite")
    iv.add_argument("--level", type=int, choices=[1, 2, 3, 4], required=True)
    iv.add_argument("--note", default="")
    iv.add_argument("--ttl-hours", type=int, default=72)
    se = sub.add_parser("sign-event")
    se.add_argument("--key", required=True)
    se.add_argument("--event", required=True, help="path to the event JSON")
    sub.add_parser("verify")
    sub.add_parser("status")
    args = p.parse_args(argv)

    # Signing commands never touch the Hub's data: they run on the operator's machine.
    if args.cmd == "keygen":
        key = signing.generate()
        signing.save_private(key, Path(args.out))
        pub = signing.public_b64(key)
        print(json.dumps({"public_key": pub, "key_id": signing.key_id(pub), "private_key_file": args.out}))
        return 0
    if args.cmd == "sign":
        print(signing.sign(signing.load_private(Path(args.key)), signing.PROPOSAL, args.proposal.strip()))
        return 0
    if args.cmd == "sign-event":
        event = json.loads(Path(args.event).read_text())
        print(signing.sign(signing.load_private(Path(args.key)), signing.EVENT, sha256_hex(event)))
        return 0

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
        projects = tuple(p.strip() for p in args.projects.split(",") if p.strip()) or ("*",)
        token = OperatorRegistry(svc.operators.path).add(args.operator_id, args.level, projects)
        print(f"{args.operator_id} (L{args.level}) token, shown once:\n{token}")
        return 0
    if args.cmd == "quorum-init":
        signers = []
        for s_ in args.signer:
            oid, _, pub = s_.partition("=")
            signers.append({"operator_id": oid, "public_key": pub})
        e = svc.vault.establish_policy({"threshold": args.threshold, "signers": signers}, "GENESIS")
        print(json.dumps({"genesis_seq": e.seq, "genesis_anchor": e.hash,
                          "next": "set SOVEREIGN_GENESIS_ANCHOR to genesis_anchor on every Hub and verifier"}))
        return 0
    if args.cmd == "invite":
        tok, inv = svc.members.bootstrap_invite(args.level, args.note, args.ttl_hours * 3600)
        print(json.dumps({"invite_token": tok, "invite_id": inv["invite_id"], "level": args.level,
                          "expires_at": inv["expires_at"], "next": "open /initiate and paste the token"}))
        return 0
    if args.cmd == "verify":
        v, a, i, f = svc.vault.verify(), svc.audit.verify(), svc.members.verify(), svc.facts.verify()
        print(json.dumps({"vault_verified": v, "audit_verified": a, "identity_verified": i, "facts_verified": f}))
        return 0 if (v and a and i and f) else 2
    if args.cmd == "status":
        print(json.dumps({"system_halt": svc.halt.state(), "vault_head": svc.vault.head()}, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
