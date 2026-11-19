"""Run non-interactive SSH for probe (Linux) and Infoblox (NIOS CLI)."""

from __future__ import annotations

import functools
import logging
import os
import re
import shutil
import subprocess
import time
from collections.abc import Sequence
from pathlib import Path

from dns_eyes.utils.probe_session_noise import strip_ssh_session_stderr_noise

log = logging.getLogger(__name__)

from dns_eyes.targets.profiles import InfobloxSSHProfile, ProbeSSHProfile, ssh_target_spec

# Host values that trigger local (subprocess) execution instead of SSH.
# Useful for container / single-node deployments where the probe tools
# (dig, curl …) are installed on the same machine as dns-eyes.
_LOCAL_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1", "local"})

# Avoid long hangs when a host is unroutable (e.g. management IP off VPN). OpenSSH
# default TCP connect can take minutes without these; subprocess timeout is a second line of defense.
_DEFAULT_QUICK_FAIL_OPTS = (
    "ConnectTimeout=25",
    "ConnectionAttempts=1",
    "LogLevel=ERROR",
)

# Enable SSH connection multiplexing for probe SSH calls.
# Multiple run_probe_ssh() invocations against the same target (e.g. separate dig
# commands for every query in probe_dig_resolver_tcp / probe_dig_instance_dns_service)
# share one TCP session + ProxyJump chain instead of re-authenticating on each call.
# Without this, a rapid burst of connections through a jump host can exceed the
# server's MaxAuthTries (each new connection tries every key in the SSH agent), which
# produces the "Too many authentication failures" error on the 2nd+ dig invocation.
#
# ControlMaster=auto  — act as master if no socket exists, or attach to one
# ControlPersist=600  — keep master alive 10 min after last client exits
# ControlPath         — %C expands to a hash of (local-host, remote-host, port, user),
#                       giving a unique socket per target without hardcoding a path
_PROBE_CONTROL_OPTS = (
    "ControlMaster=auto",
    "ControlPersist=600",
    "ControlPath=/tmp/dns-eyes-%C.sock",
)

# Retry constants for SSH auth failures (independent of timeout retries).
_PROBE_SSH_AUTH_RETRIES = 1
_PROBE_SSH_AUTH_RETRY_DELAY = 3
_PROBE_SSH_DROP_RETRIES = 1
_PROBE_SSH_DROP_RETRY_DELAY = 1


def _which(name: str) -> str | None:
    return shutil.which(name)


# NIOS echoes banner + CLI prompt (``Infoblox >`` or ``hostname >``) and ``exit``; strip for readable output.
# The group is the command echoed after the prompt.
_NIOS_PROMPT_LINE = re.compile(r"^\s*(?:Infoblox|[A-Za-z][A-Za-z0-9_.-]*)\s*>\s*(.*)$")
_TERMINAL_CONTROL = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|[\x00-\x08\x0b-\x1f\x7f]")

#: Turns the NIOS pager off.  NIOS help: "set lines : Set number of lines per page for this session".
NIOS_NO_PAGER = "set lines 0"


def sanitize_nios_cli_output(raw: str) -> str:
    """Drop login banner (lines before first prompt), all NIOS prompt lines, and excess blank lines."""
    if not raw or not raw.strip():
        return ""
    lines = raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out: list[str] = []
    seen_prompt = False
    for line in lines:
        if _NIOS_PROMPT_LINE.match(line):
            seen_prompt = True
            continue
        if not seen_prompt:
            continue
        out.append(line)
    if not seen_prompt:
        text = raw.replace("\r\n", "\n").replace("\r", "\n").strip()
        while "\n\n\n" in text:
            text = text.replace("\n\n\n", "\n\n")
        return text + ("\n" if text else "")
    while out and not out[0].strip():
        out.pop(0)
    while out and not out[-1].strip():
        out.pop()
    text = "\n".join(out)
    while "\n\n\n" in text:
        text = text.replace("\n\n\n", "\n\n")
    return text.strip() + "\n" if text.strip() else ""


def nios_command_output(raw: str, command: str) -> str | None:
    """What NIOS printed for *command*: the lines between its prompt line and the next prompt line.

    ``None`` when no prompt line shows *command*: NIOS did not echo it, or never got to it.
    """
    text = _TERMINAL_CONTROL.sub("", (raw or "").replace("\r\n", "\n").replace("\r", "\n"))
    want = " ".join(command.split())
    out: list[str] | None = None
    for line in text.split("\n"):
        prompt = _NIOS_PROMPT_LINE.match(line)
        if prompt and out is not None:
            break
        if prompt:
            if " ".join(prompt.group(1).split()) == want:
                out = []
        elif out is not None:
            out.append(line)
    if out is None:
        return None
    body = "\n".join(out).strip("\n")
    return body + "\n" if body.strip() else ""


_PROBE_SSH_TIMEOUT_RETRIES = 1
_SSH_AUTH_FAIL_MARKERS = ("Permission denied", "Authentication failed", "Too many authentication failures")


def _is_transient_ssh_failure(proc: subprocess.CompletedProcess[str]) -> bool:
    """Detect SSH auth / connection failures that are worth retrying."""
    if proc.returncode == 0:
        return False
    combined = (proc.stdout or "") + (proc.stderr or "")
    return any(m in combined for m in _SSH_AUTH_FAIL_MARKERS)


def _is_silent_ssh_drop(proc: subprocess.CompletedProcess[str]) -> bool:
    """ssh exited 255 without printing anything: the connection went away mid-command.

    OpenSSH reports a closed or reset connection at INFO level, which
    ``LogLevel=ERROR`` suppresses; the probe commands (``dig``, ``true``) never
    exit 255 themselves.
    """
    return (
        proc.returncode == 255
        and not (proc.stdout or "").strip()
        and not strip_ssh_session_stderr_noise(proc.stderr).strip()
    )


def run_probe_ssh(
    probe: ProbeSSHProfile,
    host: str,
    *,
    user_override: str | None,
    remote_argv: Sequence[str],
    timeout: int | None = 120,
    timeout_retries: int = _PROBE_SSH_TIMEOUT_RETRIES,
) -> subprocess.CompletedProcess[str]:
    """Execute ``remote_argv`` on probe host. Uses sshpass when a password secret is resolved.

    When *host* is ``localhost``, ``127.0.0.1``, ``::1``, or ``local`` the
    command is executed **directly on the local machine** (no SSH).  This is
    useful for container/single-node setups where probe tools are co-located
    with dns-eyes.

    On ``TimeoutExpired`` the command is retried up to *timeout_retries* times
    (default 1) because the timeout is almost always caused by a stale SSH TCP
    session, not by a genuinely slow remote command.

    On SSH auth failures ("Too many authentication failures" / "Permission denied")
    the command is retried once after a short delay.  With ControlMaster=auto
    the retry often succeeds: if any concurrent connection has established the
    master socket in the meantime, the second attempt attaches to it without
    re-authenticating through the ProxyJump chain.

    When ssh exits 255 with no output at all, the connection dropped while the
    command was running; the command is retried once.
    """
    # ── Local execution short-circuit ───────────────────────────────────────
    if host.lower() in _LOCAL_HOSTS:
        from dns_eyes.agents.local import run_local

        log.debug("probe %s: local execution — %s", host, list(remote_argv))
        return run_local(remote_argv, timeout=timeout)

    user = user_override if user_override is not None else probe.user
    target = ssh_target_spec(user, host)
    key_secret_files = getattr(probe, "key_secret_files", {}) or {}
    key_material = key_secret_files.get(host)

    import contextlib

    with contextlib.ExitStack() as stack:
        # A per-probe SSH key secret (encrypted at rest) authenticates via that
        # key only.  Materialise it to an ephemeral 0600 file for the lifetime
        # of the command (including retries); it is removed on exit.
        identity_override: str | None = None
        if key_material:
            from dns_eyes.security import ephemeral_key_file

            key_path = stack.enter_context(ephemeral_key_file(key_material))
            identity_override = str(key_path)
            secret = ""  # key auth → no password
        elif host in getattr(probe, "key_only_hosts", set()):
            # Suppress global password for probes marked key_only in the DB.
            secret = ""
        elif host in (getattr(probe, "host_passwords", None) or {}):
            secret = probe.host_passwords[host]
        else:
            secret = probe.sshpass_secret()

        ssh_part = probe_ssh_prefix(probe, host=host, secret=secret)
        if identity_override:
            ssh_part += [
                "-i",
                identity_override,
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "PreferredAuthentications=publickey",
            ]
        ssh_part += [target, "--", *remote_argv]
        if secret:
            if not _which("sshpass"):
                return subprocess.CompletedProcess(
                    args=["sshpass"],
                    returncode=127,
                    stdout="",
                    stderr="sshpass not on PATH but password is configured (env / yaml / password_file)\n",
                )
            env = os.environ.copy()
            env["SSHPASS"] = secret
            cmd: list[str] = ["sshpass", "-e", *ssh_part]
        else:
            cmd = list(ssh_part)
            env = None

        timeout_count = 0
        auth_count = 0
        drop_count = 0
        total_attempts = 1 + timeout_retries + _PROBE_SSH_AUTH_RETRIES + _PROBE_SSH_DROP_RETRIES
        last_proc: subprocess.CompletedProcess[str] | None = None

        for attempt in range(total_attempts):
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    env=env,
                )
            except subprocess.TimeoutExpired as exc:
                timeout_count += 1
                if timeout_count <= timeout_retries:
                    log.warning(
                        "SSH timed out for %s (attempt %d/%d), retrying …",
                        host,
                        attempt + 1,
                        total_attempts,
                    )
                    continue
                return subprocess.CompletedProcess(
                    args=cmd,
                    returncode=124,
                    stdout=exc.stdout.decode("utf-8", errors="replace")
                    if isinstance(exc.stdout, bytes)
                    else (exc.stdout or ""),
                    stderr=f"SSH command timed out after {timeout}s ({attempt + 1} attempts)\n",
                )

            last_proc = proc
            if _is_transient_ssh_failure(proc):
                auth_count += 1
                if auth_count <= _PROBE_SSH_AUTH_RETRIES:
                    log.warning(
                        "SSH auth failed for %s (attempt %d/%d), retrying in %ds …",
                        host,
                        attempt + 1,
                        total_attempts,
                        _PROBE_SSH_AUTH_RETRY_DELAY,
                    )
                    time.sleep(_PROBE_SSH_AUTH_RETRY_DELAY)
                    continue
            if _is_silent_ssh_drop(proc):
                drop_count += 1
                if drop_count <= _PROBE_SSH_DROP_RETRIES:
                    log.warning(
                        "SSH to %s exited 255 with no output (attempt %d/%d), retrying …",
                        host,
                        attempt + 1,
                        total_attempts,
                    )
                    time.sleep(_PROBE_SSH_DROP_RETRY_DELAY)
                    continue
            return proc

        assert last_proc is not None
        return last_proc


_INFOBLOX_SSH_RETRIES = 2
_INFOBLOX_SSH_RETRY_DELAY = 3


def run_infoblox_ssh(
    ib: InfobloxSSHProfile,
    mgmt_ip: str,
    remote_cli_line: str,
    *,
    timeout: int | None = 120,
    retries: int = _INFOBLOX_SSH_RETRIES,
    paged: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Run one NIOS CLI line on management IP. Uses sshpass when a password secret is resolved.

    NIOS presents ``Infoblox >`` after login; commands must be fed **into that CLI session**. OpenSSH's
    ``ssh user@host -- "show status"`` runs the string in the remote *shell*, not in the NIOS CLI, so
    capture is often empty while exit code is 0. We therefore use ``ssh -tt`` (PTY) **without** a remote
    argv, and pipe ``<line>`` then ``exit`` (twice: leave CLI then shell) on stdin — same idea as
    ``printf 'show status\\nexit\\n' | ssh -tt user@host`` in deployment/playbook scripts.

    NIOS pages long output (``show config``): it stops after each screenful until Enter is pressed and
    does not see input sent before it stopped, so the rest of the script never reaches it and the
    session waits out *timeout*.  A *paged* command therefore runs after ``set lines 0``, which turns
    the pager off for this session only, and the output returned is that command's alone.

    Transient SSH auth failures (e.g. NIOS rate-limiting concurrent sessions) are retried
    up to *retries* times with a short delay between attempts.
    """
    target = ssh_target_spec(ib.user, mgmt_ip)
    secret = ib.sshpass_secret()
    use_pw = bool(secret)
    if use_pw and not _which("sshpass"):
        return subprocess.CompletedProcess(
            args=["sshpass"],
            returncode=127,
            stdout="",
            stderr="sshpass not on PATH but password is configured (env / yaml / password_file)\n",
        )
    args: list[str] = ["ssh", "-tt", *infoblox_ssh_opts(ib, password_mode=use_pw), target]
    lines = [NIOS_NO_PAGER, remote_cli_line.strip()] if paged else [remote_cli_line.strip()]
    script = "\n".join(lines) + "\nexit\nexit\n"
    env: dict[str, str] | None = None
    if use_pw:
        env = os.environ.copy()
        env["SSHPASS"] = secret
        args = ["sshpass", "-e", *args]

    last_proc: subprocess.CompletedProcess[str] | None = None
    for attempt in range(1 + retries):
        try:
            proc = subprocess.run(
                args,
                input=script,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=env,
            )
        except subprocess.TimeoutExpired as exc:
            proc = subprocess.CompletedProcess(
                args=args,
                returncode=124,
                stdout=exc.stdout.decode("utf-8", errors="replace")
                if isinstance(exc.stdout, bytes)
                else (exc.stdout or ""),
                stderr=f"SSH command timed out after {timeout}s\n",
            )
        last_proc = proc
        if proc.returncode == 0 or not _is_transient_ssh_failure(proc):
            break
        if attempt < retries:
            log.warning(
                "SSH auth failed for %s (attempt %d/%d), retrying in %ds …",
                mgmt_ip,
                attempt + 1,
                1 + retries,
                _INFOBLOX_SSH_RETRY_DELAY,
            )
            time.sleep(_INFOBLOX_SSH_RETRY_DELAY)

    assert last_proc is not None
    merged = (last_proc.stdout or "") + (last_proc.stderr or "")
    own = nios_command_output(merged, remote_cli_line) if paged else None
    cleaned = own if own is not None else sanitize_nios_cli_output(merged)
    return subprocess.CompletedProcess(
        args=last_proc.args,
        returncode=last_proc.returncode,
        stdout=cleaned,
        stderr="",
    )


def infoblox_ssh_opts(ib: InfobloxSSHProfile, *, password_mode: bool = False) -> list[str]:
    out: list[str] = []
    for o in _DEFAULT_QUICK_FAIL_OPTS:
        out.extend(["-o", o])
    if ib.ssh_config:
        out.extend(["-F", str(ib.ssh_config)])
    if ib.identity_file:
        out.extend(["-i", str(Path(ib.identity_file).expanduser())])
    if ib.proxy_jump:
        out.extend(["-o", f"ProxyJump={ib.proxy_jump}"])
    for opt in ib.extra_ssh_options or ():
        out.extend(["-o", opt])
    if password_mode:
        out.extend(
            [
                "-o",
                "BatchMode=no",
                "-o",
                "PreferredAuthentications=password,keyboard-interactive,publickey",
            ]
        )
    else:
        out.extend(["-o", "BatchMode=yes"])
    return out


def _is_ssh_config_alias(host: str) -> bool:
    """Heuristic: host without dots or colons is likely an ~/.ssh/config alias."""
    return "." not in host and ":" not in host


@functools.lru_cache(maxsize=128)
def _reached_through_proxy(ssh_opts: tuple[str, ...], host: str) -> bool:
    """Whether ``ssh`` with *ssh_opts* reaches *host* via ProxyJump/ProxyCommand.

    Asks ``ssh -G``, which only evaluates the configuration; nothing is connected.
    """
    try:
        proc = subprocess.run(
            [*ssh_opts[:1], "-G", *ssh_opts[1:], host],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    for line in (proc.stdout or "").splitlines():
        key, _, value = line.partition(" ")
        if key in ("proxyjump", "proxycommand") and value.strip().lower() not in ("", "none"):
            return True
    return False


def probe_ssh_prefix(
    probe: ProbeSSHProfile,
    *,
    host: str | None = None,
    secret: str | None = None,
) -> list[str]:
    """``ssh`` plus options; excludes target and remote command.

    ``secret`` semantics:
    - ``None``  → use the profile's own password (``probe.sshpass_secret()``).
    - ``""``    → explicitly no password; ``BatchMode=yes`` is enforced.
    - any str   → use this value as the password (``BatchMode=no``).
    """
    # Use the explicit secret when given (including "" to suppress password),
    # fall back to the profile's own password only when the caller passes None.
    pw = secret if secret is not None else probe.sshpass_secret()
    out: list[str] = ["ssh"]
    for o in _DEFAULT_QUICK_FAIL_OPTS:
        out.extend(["-o", o])
    conn_opts: list[str] = []
    if probe.ssh_config:
        conn_opts.extend(["-F", str(probe.ssh_config)])
    if probe.identity_file:
        conn_opts.extend(["-i", str(Path(probe.identity_file).expanduser())])
        # Prevent SSH agent from offering all its loaded keys before the specified
        # identity file — avoids "Too many authentication failures" on servers with
        # a low MaxAuthTries (common on Infoblox and hardened Linux).
        conn_opts.extend(["-o", "IdentitiesOnly=yes"])
    for opt in probe.extra_ssh_options or []:
        conn_opts.extend(["-o", opt])
    # ControlMaster multiplexing for direct IP/FQDN targets: dns-eyes manages
    # its own sockets to prevent "Too many authentication failures" when burst-
    # sending multiple commands to the same probe.
    #
    # For SSH-config aliases (e.g. nrt-jump, dfw-jump) we do NOT override
    # ControlPath — the user's ~/.ssh/config already defines ControlMaster
    # sockets that may carry an active authenticated session.  Overriding the
    # path would force a fresh auth attempt that can fail when the host only
    # accepts keys via an existing master connection.
    #
    # sshpass runs ssh as the leader of a new terminal session, so when that
    # ssh exits its ProxyJump/ProxyCommand child gets SIGHUP: a master it
    # backgrounded loses its transport and every command still multiplexed on
    # it ends with exit 255 and no output.  Those commands must not start a master.
    if pw and host and _reached_through_proxy((*out, *conn_opts), host):
        out.extend(["-o", "ControlMaster=no"])
    elif host and _is_ssh_config_alias(host):
        log.debug("probe %s: ssh-config alias — skipping dns-eyes ControlPath", host)
    else:
        for o in _PROBE_CONTROL_OPTS:
            out.extend(["-o", o])
    out.extend(conn_opts)
    if pw:
        out.extend(
            [
                "-o",
                "BatchMode=no",
                "-o",
                "PreferredAuthentications=password,keyboard-interactive,publickey",
            ]
        )
    else:
        out.extend(["-o", "BatchMode=yes"])
    return out
