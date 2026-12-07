"""Outbound email for invites.

SmtpMailer sends over SMTP with STARTTLS (SOVEREIGN_SMTP_HOST, _PORT, _USER,
_PASSWORD, _FROM). Without SMTP settings, OutboxMailer writes each message to
a file in <data dir>/outbox so nothing is lost and an operator can forward it.
Invite tokens are bearer secrets: they work once and expire, but treat the
mail channel accordingly.
"""
from __future__ import annotations

import json
import os
import smtplib
import ssl
from email.message import EmailMessage
from pathlib import Path
from typing import Mapping, Protocol

from ..common.canonical import sha256_hex


class Mailer(Protocol):
    def send(self, to: str, subject: str, body: str) -> str: ...


class OutboxMailer:
    def __init__(self, directory: str | os.PathLike):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)

    def send(self, to: str, subject: str, body: str) -> str:
        mid = sha256_hex([to, subject, body])[:16]
        path = self.dir / f"{mid}.json"
        path.write_text(json.dumps({"to": to, "subject": subject, "body": body}, indent=1), encoding="utf-8")
        os.chmod(path, 0o600)
        return f"outbox:{mid}"


class SmtpMailer:
    def __init__(self, host: str, port: int, user: str, password: str, sender: str):
        self.host, self.port, self.user, self.password, self.sender = host, port, user, password, sender

    def send(self, to: str, subject: str, body: str) -> str:
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = self.sender, to, subject
        msg.set_content(body)
        with smtplib.SMTP(self.host, self.port, timeout=15) as s:
            s.starttls(context=ssl.create_default_context())
            if self.user:
                s.login(self.user, self.password)
            s.send_message(msg)
        return f"smtp:{msg['Message-ID'] or to}"


def mailer_from_env(data_dir: Path, env: Mapping[str, str] | None = None) -> Mailer:
    env = env if env is not None else os.environ
    host = env.get("SOVEREIGN_SMTP_HOST")
    if not host:
        return OutboxMailer(data_dir / "outbox")
    return SmtpMailer(host, int(env.get("SOVEREIGN_SMTP_PORT", "587")), env.get("SOVEREIGN_SMTP_USER", ""),
                      env.get("SOVEREIGN_SMTP_PASSWORD", ""), env.get("SOVEREIGN_SMTP_FROM", "hub@localhost"))
