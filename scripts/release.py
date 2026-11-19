#!/usr/bin/env python3
"""Release/deploy pipeline for dns-eyes.

``dns_eyes.__version__`` is the single source of truth: it names the git tag
(``v{version}``) and the container image tag (``:{version}``).  ``pyproject.toml``
derives its version from the same attribute (``dynamic = ["version"]``), so a
release never rewrites tracked files.

Pipeline phases, in order:

1. version   — read SSOT
2. preflight — clean working tree, tag availability, secrets present
3. tag       — create annotated git tag locally
4. build     — ``docker build`` for the deploy target's platform
5. push      — ``docker push``
6. deploy    — Ansible playbook (optional, ``--deploy``)
7. verify    — HTTP health check from the control node (optional)
8. publish   — ``git push`` the tag

The tag is published only after every earlier phase succeeded.  If anything
fails once the tag exists, the tag is deleted again (locally, and remotely when
it had already been pushed), so a failed release never leaves a dangling tag.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# The deploy target runs linux/amd64.  Building on an arm64 workstation without
# an explicit platform produces an image whose runc invocation dies with
# "can't copy bootstrap data to pipe: write init-p: broken pipe".
DEFAULT_PLATFORM = "linux/amd64"


class ReleaseError(RuntimeError):
    """Any phase failure that should trigger a tag rollback."""


# ── shell helpers ────────────────────────────────────────────────────────────

def _run(cmd: list[str], *, env: dict[str, str] | None = None) -> None:
    print(f"\n+ {' '.join(cmd)}", flush=True)
    proc = subprocess.run(cmd, cwd=ROOT, env=env, text=True, check=False)
    if proc.returncode != 0:
        raise ReleaseError(f"command failed (exit {proc.returncode}): {' '.join(cmd)}")


def _capture(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=False)


# ── version ──────────────────────────────────────────────────────────────────

def _read_version() -> str:
    proc = _capture([sys.executable, str(ROOT / "scripts" / "read_version.py")])
    if proc.returncode != 0:
        raise ReleaseError(f"cannot read version: {proc.stderr.strip()}")
    version = proc.stdout.strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:[-.][0-9A-Za-z.]+)?", version):
        raise ReleaseError(f"version {version!r} is not a valid release version")
    return version


# ── git ──────────────────────────────────────────────────────────────────────

def _git_dirty_files() -> list[str]:
    proc = _capture(["git", "status", "--porcelain"])
    if proc.returncode != 0:
        raise ReleaseError("git status failed")
    return [line for line in proc.stdout.splitlines() if line.strip()]


def _rev(ref: str) -> str | None:
    proc = _capture(["git", "rev-parse", "--verify", "--quiet", ref])
    return proc.stdout.strip() or None


def _local_tag_commit(name: str) -> str | None:
    """Commit for local tag *name*, peeled so annotated tags are comparable."""
    if not _rev(f"refs/tags/{name}"):
        return None
    return _rev(f"refs/tags/{name}^{{commit}}")


def _remote_tag_commit(name: str) -> str | None:
    """Commit that ``origin`` has for tag *name*, peeled the same way."""
    # A trailing glob is required: an exact refspec suppresses the "^{}" peel line.
    proc = _capture(["git", "ls-remote", "--tags", "origin", f"refs/tags/{name}*"])
    if proc.returncode != 0:
        raise ReleaseError(f"cannot read remote tags: {proc.stderr.strip()}")
    revs: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        sha, _, ref = line.partition("\t")
        if ref.strip():
            revs[ref.strip()] = sha.strip()
    # "^{}" is the commit an annotated tag points at; plain ref may be a tag object.
    return revs.get(f"refs/tags/{name}^{{}}") or revs.get(f"refs/tags/{name}")


class TagGuard:
    """Plans the release tag and undoes only what this run actually did.

    ``created_local`` and ``pushed_remote`` are tracked separately: a rollback
    must never delete a tag that already existed before this run.
    """

    def __init__(self, name: str) -> None:
        self.name = name
        self.created_local = False
        self.pushed_remote = False
        self.local_rev: str | None = None
        self.remote_rev: str | None = None

    def plan(self) -> None:
        """Detect conflicts up front, before any build/push/deploy work."""
        head = _rev("HEAD")
        self.local_rev = _local_tag_commit(self.name)
        self.remote_rev = _remote_tag_commit(self.name)

        for scope, rev in (("origin", self.remote_rev), ("local", self.local_rev)):
            if rev and rev != head:
                raise ReleaseError(
                    f"{scope} tag {self.name} already points at {rev[:12]}, "
                    f"but HEAD is {(head or '?')[:12]}.\n"
                    f"This version was already released. Bump __version__, or "
                    f"delete the stale tag if it was a mistake."
                )

    def create(self, version: str) -> None:
        if self.local_rev:
            print(f"Tag {self.name} already exists on HEAD — reusing it.")
            return
        _run(["git", "tag", "-a", self.name, "-m", f"Release {version}"])
        self.created_local = True

    def publish(self) -> None:
        if self.remote_rev:
            print(f"Tag {self.name} is already on origin — nothing to push.")
            return
        _run(["git", "push", "origin", self.name])
        self.pushed_remote = True

    def rollback(self) -> None:
        if not (self.created_local or self.pushed_remote):
            return
        print(f"\nRolling back git tag {self.name} ...", flush=True)
        if self.pushed_remote:
            subprocess.run(
                ["git", "push", "origin", f":refs/tags/{self.name}"],
                cwd=ROOT,
                text=True,
                check=False,
            )
            self.pushed_remote = False
        if self.created_local:
            subprocess.run(["git", "tag", "-d", self.name], cwd=ROOT, text=True, check=False)
            self.created_local = False


# ── phases ───────────────────────────────────────────────────────────────────

def _preflight(args: argparse.Namespace, guard: TagGuard) -> None:
    # A dirty tree only matters when we are about to attach a tag to it.
    if not args.skip_tag:
        guard.plan()
        dirty = _git_dirty_files()
        if dirty and not args.allow_dirty:
            listing = "\n  ".join(dirty[:20])
            raise ReleaseError(
                "working tree is not clean, refusing to tag:\n  "
                f"{listing}\n"
                "Commit the changes, or re-run with ALLOW_DIRTY=1."
            )
        if dirty:
            print(f"WARNING: tagging a dirty working tree ({len(dirty)} change(s))")

    if args.deploy:
        secrets = Path(args.secrets_dir)
        missing = [
            str(p)
            for p in (secrets / ".env", secrets / "docker-config.json")
            if not p.is_file()
        ]
        if missing:
            raise ReleaseError(
                "missing deploy secrets: " + ", ".join(missing) + "\nRun: make deploy-secrets"
            )


def _build(args: argparse.Namespace, version: str, image: str) -> None:
    _run(
        [
            "docker",
            "build",
            "--platform",
            args.platform,
            "--build-arg",
            f"APP_VERSION={version}",
            "-t",
            image,
            ".",
        ]
    )


def _deploy(args: argparse.Namespace, image: str) -> None:
    env = dict(os.environ)
    env["ANSIBLE_CONFIG"] = str(ROOT / args.ansible_dir / "ansible.cfg")
    _run(
        [
            "ansible-playbook",
            "-i",
            str(ROOT / args.ansible_dir / "inventory" / "hosts.yml"),
            str(ROOT / args.ansible_dir / "playbook.yml"),
            "-e",
            f"dns_eyes_image={image}",
            "-e",
            f"deploy_secrets_dir={args.secrets_dir}",
            "-e",
            f"ansible_user={args.deploy_user}",
            "-e",
            f"ansible_ssh_private_key_file={args.ssh_key}",
            "-e",
            f"ansible_host={args.deploy_host}",
        ],
        env=env,
    )


def _verify(url: str, *, attempts: int = 10, delay: float = 5.0) -> None:
    print(f"\n+ verify {url}", flush=True)
    last = ""
    for attempt in range(1, attempts + 1):
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:  # noqa: S310
                if resp.status == 200:
                    print(f"Health check OK ({url})")
                    return
                last = f"HTTP {resp.status}"
        except (urllib.error.URLError, OSError) as exc:
            last = str(exc)
        print(f"  attempt {attempt}/{attempts} failed: {last}")
        if attempt < attempts:
            time.sleep(delay)
    raise ReleaseError(f"health check failed for {url}: {last}")


# ── main ─────────────────────────────────────────────────────────────────────

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", default="registry.example.com")
    parser.add_argument("--image-name", default="dns-eyes")
    parser.add_argument("--platform", default=DEFAULT_PLATFORM)
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--skip-push", action="store_true")
    parser.add_argument("--skip-tag", action="store_true", help="Do not create/push a git tag")
    parser.add_argument("--deploy", action="store_true", help="Run the Ansible deploy phase")
    parser.add_argument("--deploy-host", default="192.0.2.10")
    parser.add_argument("--deploy-user", default="deploy")
    parser.add_argument("--ssh-key", default=str(Path.home() / ".ssh" / "id_rsa"))
    parser.add_argument("--secrets-dir", default=str(ROOT / "deploy" / "secrets"))
    parser.add_argument("--ansible-dir", default="deploy/ansible")
    parser.add_argument(
        "--verify-url",
        default="",
        help="Extra health check from this machine after deploy (the playbook always "
        "checks on the target host itself)",
    )
    parser.add_argument("--allow-dirty", action="store_true")
    args = parser.parse_args()

    version = _read_version()
    image = f"{args.registry}/{args.image_name}:{version}"
    guard = TagGuard(f"v{version}")

    print(f"dns-eyes {version}")
    print(f"  image    {image}")
    print(f"  platform {args.platform}")
    if args.deploy:
        print(f"  deploy   {args.deploy_user}@{args.deploy_host}")

    try:
        _preflight(args, guard)

        if not args.skip_tag:
            guard.create(version)

        if not args.skip_build:
            _build(args, version, image)
        if not args.skip_push:
            _run(["docker", "push", image])
        if args.deploy:
            _deploy(args, image)
        if args.verify_url:
            _verify(args.verify_url)

        if not args.skip_tag:
            guard.publish()
    except ReleaseError as exc:
        print(f"\nFAILED: {exc}", file=sys.stderr)
        guard.rollback()
        return 1
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        guard.rollback()
        return 130

    tag_note = "tag skipped" if args.skip_tag else f"tag {guard.name}"
    print(f"\nDone: {version} ({tag_note}, image {image})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
