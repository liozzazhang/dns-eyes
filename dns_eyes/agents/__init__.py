"""Agent execution layer — SSH probe, NIOS SSH, local, pool.

Available agents:
  - :mod:`.ssh_exec` — core SSH execution (probe + Infoblox)
  - :mod:`.ssh_probe` — remote probe via SSH
  - :mod:`.ssh_infoblox` — Infoblox NIOS CLI via SSH
  - :mod:`.local` — local command execution
  - :mod:`.pool` — concurrent agent pool (thread-based)
  - :mod:`.base` — agent protocol definitions
"""
