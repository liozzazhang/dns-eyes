"""Agent protocol — defines how checks are executed on remote targets.

An *Agent* is responsible for running a command on a target (SSH probe,
Infoblox NIOS CLI, local shell, container) and returning the result.
"""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from typing import Protocol


class AgentResult(Protocol):
    """Minimal result contract for agent command execution."""

    @property
    def returncode(self) -> int: ...

    @property
    def stdout(self) -> str: ...

    @property
    def stderr(self) -> str: ...


class ProbeAgent(Protocol):
    """Executes commands on a Linux probe host (e.g. dig, curl)."""

    def run_command(
        self,
        host: str,
        remote_argv: Sequence[str],
        *,
        user_override: str | None = None,
        timeout: int | None = 120,
    ) -> subprocess.CompletedProcess[str]: ...


class InfobloxAgent(Protocol):
    """Executes NIOS CLI commands on an Infoblox management IP."""

    def run_cli(
        self,
        mgmt_ip: str,
        cli_line: str,
        *,
        timeout: int | None = 120,
    ) -> subprocess.CompletedProcess[str]: ...
