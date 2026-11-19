#!/usr/bin/env python3
"""Bootstrap deploy/secrets/.env with Portal session crypto only.

Operational passwords (probe SSH, Infoblox GM SSH, WAPI, …) are **not**
written here.  After deploy, add them via Admin → Secrets in the Portal (stored
encrypted in the DB), or reference ``password_file: config/.secret/*.pwd`` in
``ssh_profiles.yaml`` and run ``make deploy-secrets`` so those files are copied
to the target host.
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
        "# ── Credential patterns (do NOT put passwords here) ───────────────────",
        "#",
        "# 1) Portal → Admin → Secrets: probe passwords (password_secret_ref in DB).",
        "#    Requires config/.secret/secrets.key on the host (synced by deploy-secrets).",
        "#",
        "# 2) ssh_profiles.yaml password_file, e.g.:",
        "#      password_file: config/.secret/infoblox.pwd",
        "#    deploy-secrets copies referenced *.pwd files under config/.secret/.",
        "#",
        "# Grid WAPI credentials are configured in the Portal after deploy.",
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
