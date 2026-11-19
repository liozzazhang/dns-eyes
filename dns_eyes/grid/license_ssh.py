"""Collect per-member license data via SSH ``show license csv`` on the Grid Master.

WAPI REST only exposes ``license:gridwide`` objects.  Most grids use
per-member *static* licenses that are only queryable through the NIOS CLI.
This module SSHes to the Grid Master and parses the CSV output.

Expected ``show license csv`` format::

    public_ip,license_type,exp_date,license_string
    192.0.2.10,NIOS (Model IB-V1415),04/30/2026,...
    192.0.2.10,DNS,04/30/2026,...
"""

from __future__ import annotations

import csv
import io
import logging
import os
import re
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from dns_eyes.config.loader import InfobloxGmSshConfig

log = logging.getLogger(__name__)

SecretResolver = Callable[[str], str | None]
_secret_resolver: SecretResolver | None = None

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "local"})
_PROTO_RE = re.compile(r"^https?://", re.IGNORECASE)
_CONNECT_OPTS = (
    "ConnectTimeout=25",
    "ConnectionAttempts=1",
    "StrictHostKeyChecking=accept-new",
    "LogLevel=ERROR",
)

_SSHPASS_EXIT_HINTS = {
    1: "sshpass invalid command line argument",
    2: "sshpass conflicting arguments",
    3: "sshpass runtime error",
    4: "sshpass could not recognize ssh prompt",
    5: "ssh password rejected",
    6: "ssh host key is unknown; StrictHostKeyChecking=accept-new should accept first-seen keys",
    7: "ssh host key changed; verify the Grid Master host key before retrying",
}

_NIOS_TYPE_RE = re.compile(r"^(?P<base>[A-Za-z0-9_ ]+?)(?:\s*\((?:Model\s+)?(?P<detail>[^)]+)\))?$")

# Banner / advisory lines that NIOS, jump-hosts, and even modern OpenSSH
# may emit on a successful or failing connection.  These carry zero
# diagnostic value for SSH-failure root-cause analysis but, because they
# are typically *long* and printed first, they used to crowd out the
# real error in our 200-byte snippet (e.g. the OpenSSH 9.x post-quantum
# advisory).  We strip them when summarising stderr/stdout for the
# WARNING log line, but the full raw text is still emitted at DEBUG.
_BANNER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\*+\s*WARNING:\s*connection is not using a post-quantum", re.IGNORECASE),
    re.compile(r'^\*+\s*This session may be vulnerable to "store now', re.IGNORECASE),
    re.compile(r"^\*+\s*The server may need to be upgraded", re.IGNORECASE),
    re.compile(r"^Pseudo-terminal will not be allocated", re.IGNORECASE),
    re.compile(r"^Warning:\s*Permanently added", re.IGNORECASE),
)


def _summarise_ssh_failure(
    stdout: str,
    stderr: str,
    *,
    returncode: int | None = None,
    max_chars: int = 400,
) -> str:
    """Return a human-friendly one-liner describing why SSH failed.

    SSH ``exit 255`` covers everything from "host unreachable" to "auth
    failed" to "channel closed", with the *actual* cause emitted on the
    last few lines of stderr.  Banner / advisory lines (PQC notices,
    motd, "Permanently added to known_hosts", …) are stripped so they
    don't crowd out the diagnostic.  Falls back to a truncated raw view
    if nothing useful survives the filter.
    """

    def _filter(text: str) -> list[str]:
        kept: list[str] = []
        for raw_line in (text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n"):
            line = raw_line.strip()
            if not line:
                continue
            if any(p.match(line) for p in _BANNER_PATTERNS):
                continue
            kept.append(line)
        return kept

    err_lines = _filter(stderr)
    out_lines = _filter(stdout)
    chosen = err_lines or out_lines
    hint = _SSHPASS_EXIT_HINTS.get(returncode or -1, "")
    if chosen:
        # Real ssh errors are emitted last; keep the tail.
        msg = " | ".join(chosen[-3:])
        if hint and hint.lower() not in msg.lower():
            msg = f"{hint}: {msg}"
        return msg[:max_chars] + ("…" if len(msg) > max_chars else "")
    # Nothing left after filtering — fall back to a short raw tail so
    # the operator still gets *some* signal.
    if hint:
        return hint
    raw = ((stderr or "") + (stdout or "")).strip()
    if not raw:
        return "(no stderr/stdout)"
    return raw[-max_chars:].replace("\n", " ").strip()


@dataclass(slots=True)
class LicenseRow:
    """One license entry parsed from ``show license csv``."""

    public_ip: str
    license_type: str
    type_detail: str
    expiration: str


def set_secret_resolver(resolver: SecretResolver | None) -> None:
    """Install a resolver for Portal DB-backed GM SSH secrets."""
    global _secret_resolver
    _secret_resolver = resolver


def _resolve_password(cfg: InfobloxGmSshConfig) -> str:
    explicit_ref = str(getattr(cfg, "password_secret_ref", "") or "").strip()
    env_name = str(getattr(cfg, "password_env", "") or "").strip()
    candidate_refs = [r for r in (explicit_ref, env_name) if r]

    if _secret_resolver is not None:
        seen: set[str] = set()
        for ref in candidate_refs:
            if ref in seen:
                continue
            seen.add(ref)
            try:
                secret = (_secret_resolver(ref) or "").strip()
            except Exception:  # noqa: BLE001
                log.warning("GM SSH password secret %r failed to resolve", ref)
                secret = ""
            if secret:
                return secret
    elif explicit_ref:
        log.warning(
            "GM SSH password_secret_ref=%r set but no secret resolver is installed",
            explicit_ref,
        )

    if env_name:
        secret = os.environ.get(env_name, "").strip()
        if secret:
            return secret
    if cfg.password:
        return cfg.password
    if cfg.password_file:
        pf = Path(cfg.password_file).expanduser()
        if pf.is_file():
            return pf.read_text(encoding="utf-8").strip()
    return ""


def _build_ssh_args(cfg: InfobloxGmSshConfig) -> tuple[list[str], dict[str, str] | None]:
    """Build the SSH command prefix and optional env with SSHPASS."""
    secret = _resolve_password(cfg)
    use_pw = bool(secret)
    opts: list[str] = []
    for o in _CONNECT_OPTS:
        opts.extend(["-o", o])
    if cfg.ssh_config:
        opts.extend(["-F", str(cfg.ssh_config)])
    if cfg.identity_file:
        opts.extend(["-i", str(Path(cfg.identity_file).expanduser())])
    if cfg.proxy_jump:
        opts.extend(["-o", f"ProxyJump={cfg.proxy_jump}"])
    for opt in cfg.extra_ssh_options or []:
        opts.extend(["-o", opt])

    if use_pw:
        opts.extend(
            [
                "-o",
                "BatchMode=no",
                "-o",
                "PreferredAuthentications=password,keyboard-interactive,publickey",
            ]
        )
    else:
        opts.extend(["-o", "BatchMode=yes"])

    host = _PROTO_RE.sub("", cfg.host).rstrip("/")
    target = f"{cfg.user}@{host}" if cfg.user else host
    args = ["ssh", "-tt", *opts, target]

    env: dict[str, str] | None = None
    if use_pw:
        if not shutil.which("sshpass"):
            raise RuntimeError("sshpass not on PATH but GM SSH password is configured")
        env = os.environ.copy()
        env["SSHPASS"] = secret
        args = ["sshpass", "-e", *args]

    return args, env


def _auth_mode(env: dict[str, str] | None, cfg: InfobloxGmSshConfig) -> str:
    if env and "SSHPASS" in env:
        return "password"
    if cfg.identity_file:
        return "publickey"
    return "batch"


def _target_label(cfg: InfobloxGmSshConfig) -> str:
    host = _PROTO_RE.sub("", cfg.host).rstrip("/")
    return f"{cfg.user}@{host}" if cfg.user else host


def run_gm_cli(cfg: InfobloxGmSshConfig, cli_cmd: str) -> tuple[str, str | None]:
    """SSH to Grid Master and run a single NIOS CLI command.

    Returns ``(cleaned_output, error_string | None)``.
    """
    if not cfg.host:
        return "", "gm_ssh.host not configured"

    try:
        args, env = _build_ssh_args(cfg)
    except RuntimeError as exc:
        return "", str(exc)

    script = cli_cmd.strip() + "\nexit\nexit\n"
    auth_mode = _auth_mode(env, cfg)
    log.info(
        "GM SSH command starting host=%s user=%s auth=%s timeout=%ss command=%r",
        cfg.host,
        cfg.user or "-",
        auth_mode,
        cfg.timeout,
        cli_cmd.strip(),
    )
    try:
        proc = subprocess.run(
            args,
            input=script,
            capture_output=True,
            text=True,
            timeout=cfg.timeout,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return "", f"SSH timed out after {cfg.timeout}s"

    if proc.returncode != 0:
        log.debug(
            "GM SSH non-zero exit target=%s auth=%s rc=%d args=%r\n--- stdout ---\n%s\n--- stderr ---\n%s",
            _target_label(cfg),
            auth_mode,
            proc.returncode,
            [a for a in args if a != os.environ.get("SSHPASS", "")],
            proc.stdout or "",
            proc.stderr or "",
        )
        snippet = _summarise_ssh_failure(
            proc.stdout or "",
            proc.stderr or "",
            returncode=proc.returncode,
        )
        return "", (
            f"SSH exit {proc.returncode} host={cfg.host} user={cfg.user or '-'} "
            f"auth={auth_mode} timeout={cfg.timeout}s: {snippet}"
        )

    raw = (proc.stdout or "") + (proc.stderr or "")
    return _clean_nios_output(raw, cli_cmd), None


def _clean_nios_output(raw: str, cmd: str) -> str:
    """Strip NIOS prompt/banner noise, leaving only the command output."""
    lines = raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out: list[str] = []
    seen_cmd = False
    for line in lines:
        stripped = line.strip()
        lo = stripped.lower()
        if not seen_cmd:
            if cmd.lower().strip() in lo:
                seen_cmd = True
            continue
        if lo.startswith("infoblox") and ">" in lo:
            break
        if stripped.lower() == "exit":
            continue
        out.append(stripped)
    while out and not out[-1]:
        out.pop()
    while out and not out[0]:
        out.pop(0)
    return "\n".join(out)


def collect_licenses_ssh(cfg: InfobloxGmSshConfig) -> tuple[list[LicenseRow], str | None]:
    """SSH to Grid Master, run ``show license csv``, return parsed rows.

    Returns ``(rows, error_string | None)``.
    """
    if not cfg.host:
        return [], "gm_ssh.host not configured"

    try:
        args, env = _build_ssh_args(cfg)
    except RuntimeError as exc:
        return [], str(exc)

    script = "show license csv\nexit\nexit\n"
    auth_mode = _auth_mode(env, cfg)
    log.info(
        "GM SSH license command starting host=%s user=%s auth=%s timeout=%ss",
        cfg.host,
        cfg.user or "-",
        auth_mode,
        cfg.timeout,
    )
    try:
        proc = subprocess.run(
            args,
            input=script,
            capture_output=True,
            text=True,
            timeout=cfg.timeout,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return [], f"SSH timed out after {cfg.timeout}s"

    if proc.returncode != 0:
        log.debug(
            "GM SSH license collection non-zero exit target=%s auth=%s rc=%d args=%r\n--- stdout ---\n%s\n--- stderr ---\n%s",
            _target_label(cfg),
            auth_mode,
            proc.returncode,
            [a for a in args if a != os.environ.get("SSHPASS", "")],
            proc.stdout or "",
            proc.stderr or "",
        )
        snippet = _summarise_ssh_failure(
            proc.stdout or "",
            proc.stderr or "",
            returncode=proc.returncode,
        )
        return [], (
            f"SSH exit {proc.returncode} host={cfg.host} user={cfg.user or '-'} "
            f"auth={auth_mode} timeout={cfg.timeout}s: {snippet}"
        )

    raw_output = (proc.stdout or "") + (proc.stderr or "")
    return _parse_license_csv(raw_output)


def _parse_license_csv(raw: str) -> tuple[list[LicenseRow], str | None]:
    """Extract license rows from NIOS CLI output containing CSV data.

    The raw output includes NIOS prompt/banner noise around the actual CSV
    block.  We locate the CSV header line and parse from there.
    """
    lines = raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")

    csv_start = -1
    for i, line in enumerate(lines):
        cleaned = line.strip().lower()
        if cleaned.startswith("public_ip,") or cleaned.startswith("public_ip\t"):
            csv_start = i
            break

    if csv_start < 0:
        snippet = raw[:300].replace("\n", " ").strip()
        return [], f"No CSV header found in output ({len(lines)} lines): {snippet[:100]}"

    csv_lines: list[str] = []
    for line in lines[csv_start:]:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith("infoblox") and ">" in stripped:
            break
        if stripped.lower().startswith("exit"):
            continue
        csv_lines.append(stripped)

    if len(csv_lines) < 2:
        return [], "CSV block has no data rows"

    reader = csv.DictReader(io.StringIO("\n".join(csv_lines)))
    rows: list[LicenseRow] = []
    for record in reader:
        ip = (record.get("public_ip") or "").strip()
        raw_type = (record.get("license_type") or "").strip()
        exp = (record.get("exp_date") or "").strip()
        if not ip or not raw_type:
            continue

        m = _NIOS_TYPE_RE.match(raw_type)
        if m:
            base_type = m.group("base").strip()
            detail = (m.group("detail") or "").strip()
        else:
            base_type = raw_type
            detail = ""

        rows.append(
            LicenseRow(
                public_ip=ip,
                license_type=base_type,
                type_detail=detail,
                expiration=exp,
            )
        )

    return rows, None
