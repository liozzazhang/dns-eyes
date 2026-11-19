#!/usr/bin/env python3
"""Sync ssh_profiles.yaml and referenced password files into deploy/secrets/."""

from __future__ import annotations

import base64
import secrets
import shutil
from pathlib import Path
from typing import Any

import yaml


def _collect_password_files(node: Any, out: set[str]) -> None:
    if isinstance(node, dict):
        pf = node.get("password_file")
        if pf not in (None, "", "null"):
            out.add(str(pf).strip())
        for value in node.values():
            _collect_password_files(value, out)
    elif isinstance(node, list):
        for item in node:
            _collect_password_files(item, out)


def _ensure_secrets_key(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file() and path.read_text(encoding="utf-8").strip():
        path.chmod(0o600)
        return
    raw = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
    path.write_text(raw + "\n", encoding="utf-8")
    path.chmod(0o600)
    print(f"Generated {path}")


def _copy_file(src: Path, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dest)
    dest.chmod(0o600)


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    local_cfg = root / "config"
    local_secret_dir = local_cfg / ".secret"
    deploy_cfg = root / "deploy" / "secrets" / "config"
    deploy_secret_dir = deploy_cfg / ".secret"

    deploy_cfg.mkdir(parents=True, exist_ok=True)
    deploy_secret_dir.mkdir(parents=True, exist_ok=True)

    local_key = local_secret_dir / "secrets.key"
    _ensure_secrets_key(local_key)
    _copy_file(local_key, deploy_secret_dir / "secrets.key")

    ssh_src = local_cfg / "ssh_profiles.yaml"
    ssh_dest = deploy_cfg / "ssh_profiles.yaml"
    password_files: set[str] = set()

    if ssh_src.is_file():
        _copy_file(ssh_src, ssh_dest)
        print(f"Synced {ssh_src} -> {ssh_dest}")
        doc = yaml.safe_load(ssh_src.read_text(encoding="utf-8")) or {}
        if not isinstance(doc, dict):
            raise SystemExit(f"{ssh_src}: root must be a mapping")
        _collect_password_files(doc, password_files)
    else:
        print(f"Warning: {ssh_src} missing — deploy will use ssh_profiles.example.yaml fallback")

    for rel in sorted(password_files):
        src = Path(rel)
        if not src.is_absolute():
            src = (root / rel).resolve()
        if not src.is_file():
            raise SystemExit(
                f"ssh_profiles.yaml references password_file {rel!r} but {src} is missing"
            )
        dest = deploy_secret_dir / src.name
        _copy_file(src, dest)
        print(f"Synced password file {src.name} -> {dest}")

    if not password_files:
        print("No password_file entries in ssh_profiles.yaml (Portal/DB secrets only)")


if __name__ == "__main__":
    main()
