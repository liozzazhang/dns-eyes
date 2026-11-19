#!/usr/bin/env python3
"""Bootstrap deploy/secrets/.env with the portal session key.

Operational passwords (probe SSH, Infoblox GM SSH, WAPI, …) are **not**
written here: after deploy, add them in the portal under Admin → Secrets.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path


def _load_env(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        out[key.strip()] = val.strip()
    return out


def _write_env(path: Path, secret_key: str) -> None:
    lines = [
        "# Generated/updated by make deploy-secrets — safe to edit locally.",
        "",
        "# ── Portal session (required) ───────────────────────────────────────",
        f"DNS_EYES_SECRET_KEY={secret_key}",
        "",
        "# Do NOT put passwords here: add them in the portal under Admin → Secrets.",
        "# The secrets master key is generated in the data volume on first start;",
        "# set DNS_EYES_SECRETS_KEY here instead to keep it out of that volume.",
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")
    path.chmod(0o600)


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    secrets_dir = root / "deploy" / "secrets"
    env_path = secrets_dir / ".env"
    secrets_dir.mkdir(parents=True, exist_ok=True)

    existing = _load_env(env_path)
    project_env = _load_env(root / ".env")

    def pick_session_key() -> str:
        for source in (existing.get("DNS_EYES_SECRET_KEY"), project_env.get("DNS_EYES_SECRET_KEY")):
            if source:
                return source
        ev = os.environ.get("DNS_EYES_SECRET_KEY", "")
        if ev:
            return ev
        return secrets.token_urlsafe(48)

    _write_env(env_path, pick_session_key())
    print(f"Wrote {env_path}")


if __name__ == "__main__":
    main()
