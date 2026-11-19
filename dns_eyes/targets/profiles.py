"""SSH profile loading: **probe** vs **infoblox** use disjoint settings and code paths."""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

SecretResolver = Callable[[str], str | None]

_secret_resolver: SecretResolver | None = None


def set_secret_resolver(resolver: SecretResolver | None) -> None:
    """Install the lookup used for ``password_secret_ref`` (portal Admin → Secrets)."""
    global _secret_resolver  # noqa: PLW0603
    _secret_resolver = resolver


def resolve_secret_ref(ref: str | None) -> str | None:
    if not ref or _secret_resolver is None:
        return None
    try:
        return _secret_resolver(str(ref).strip()) or None
    except Exception:
        return None


def _path_or_none(v: Any) -> Path | None:
    if v is None or v == "":
        return None
    return Path(str(v)).expanduser()


def _str_or_none(v: Any) -> str | None:
    if v is None or v == "":
        return None
    return str(v)


def resolve_sshpass_secret(
    password_env: str | None,
    password: str | None,
    password_file: Path | None,
    secret_ref: str | None = None,
) -> str | None:
    """Password for non-interactive SSH (``sshpass -e``), priority:

    0. Portal secret named by ``secret_ref`` (``password_secret_ref``), when a resolver is installed.
    1. Environment variable named by ``password_env``, if set and non-empty (overrides file/YAML).
    2. Inline ``password`` from YAML (local ``ssh_profiles.yaml``, not committed).
    3. First line (strip) from ``password_file`` if the path exists.
    """
    from_ref = resolve_secret_ref(secret_ref)
    if from_ref:
        return from_ref
    if password_env:
        ev = os.environ.get(password_env)
        if ev:
            return ev
    if password:
        return password
    if password_file:
        p = Path(password_file).expanduser()
        if p.is_file():
            raw = p.read_text(encoding="utf-8").strip()
            if raw:
                return raw.splitlines()[0].strip()
    return None


# ─────────────────────────────────────────────────────────────────────────────
# Named Secrets registry
# ─────────────────────────────────────────────────────────────────────────────
# Probes can opt into a per-host password by referencing a named secret defined
# in the top-level ``secrets:`` section of ssh_profiles.yaml.  The DB only
# stores the *name* (``password_secret_ref``); the actual password is resolved
# at runtime through the same three-tier mechanism as the global probe
# password (env > inline > file).
#
# Example ``ssh_profiles.yaml``:
#
#     secrets:
#       ord01_eye:
#         password_env: ORD01_EYE_PWD
#         # password_file: config/.secret/ord11.pwd   # mode 0600, gitignored
#         # password: localdev_only                   # local dev only; never commit
#       jed01_eye:
#         password_env: JED01_EYE_PWD
#
# Probe-level reference (in ProbeRecord.config):
#
#     {"password_secret_ref": "ord01_eye"}


@dataclass(frozen=True)
class NamedSecret:
    """A persisted, name-addressable secret defined in ``ssh_profiles.yaml``.

    Resolution order matches :func:`resolve_sshpass_secret` — env var wins
    over inline YAML which wins over file.  Only the *name* is ever stored in
    the application database.
    """

    name: str
    password_env: str | None
    password: str | None
    password_file: Path | None

    @classmethod
    def from_section(cls, name: str, sec: dict[str, Any]) -> NamedSecret:
        if not isinstance(sec, dict):
            raise ValueError(f"secrets[{name!r}] must be a mapping")
        return cls(
            name=name,
            password_env=(str(sec["password_env"]) if sec.get("password_env") else None),
            password=_str_or_none(sec.get("password")),
            password_file=_path_or_none(sec.get("password_file")),
        )

    def resolve(self) -> str | None:
        return resolve_sshpass_secret(self.password_env, self.password, self.password_file)


def _load_secrets_section(doc: dict[str, Any]) -> dict[str, NamedSecret]:
    """Parse the optional top-level ``secrets:`` section. Empty/missing → {}."""
    sec = doc.get("secrets") or {}
    if not isinstance(sec, dict):
        raise ValueError("ssh_profiles.yaml: 'secrets' must be a mapping")
    out: dict[str, NamedSecret] = {}
    for name, val in sec.items():
        key = str(name).strip()
        if not key:
            continue
        out[key] = NamedSecret.from_section(key, val or {})
    return out


def _effective_ssh_config(sec: dict[str, Any]) -> Path | None:
    """Explicit ``ssh_config`` in YAML, else ``~/.ssh/config`` if that file exists."""
    raw = sec.get("ssh_config")
    if raw is not None and str(raw).strip() != "":
        return _path_or_none(raw)
    default = Path.home() / ".ssh" / "config"
    return default if default.is_file() else None


def _host_entry_item(x: Any) -> tuple[str, str | None]:
    if isinstance(x, str):
        return x.strip(), None
    if isinstance(x, dict) and x.get("host"):
        return str(x["host"]).strip(), (str(x["user"]) if x.get("user") else None)
    raise ValueError(f"Invalid probe host entry: {x!r}")


@dataclass(frozen=True)
class ProbeSSHProfile:
    """Connection policy for **regional test VMs** (Linux).

    Probe layout::

        regions:
          <region>:        # e.g. nam
            <dc>:          # e.g. dfw14
              - host-or-dict

    Authentication: ``ssh_config`` / ``identity_file``, and/or password via
    ``password_env`` (env wins over inline/file), ``password``, or ``password_file``.
    Password mode uses ``sshpass`` (must be on PATH); secret is passed only to the child ``ssh`` via ``SSHPASS``.
    """

    user: str | None
    ssh_config: Path | None
    identity_file: Path | None
    password_env: str | None
    password: str | None
    password_file: Path | None
    extra_ssh_options: tuple[str, ...]
    regions: dict[str, dict[str, list[tuple[str, str | None]]]]
    # Optional top-level named secrets — referenced by probe-level
    # ``password_secret_ref``.  See ``_load_secrets_section`` and the module
    # docstring for the resolution order.
    secrets: dict[str, NamedSecret] = field(default_factory=dict)
    # Hosts that must authenticate via SSH key only (suppress global password).
    # Populated at runtime from DB probe records with ``key_only: true``.
    key_only_hosts: set[str] = field(default_factory=set)
    # Hosts that authenticate via a per-probe **SSH key secret** (encrypted at
    # rest).  Maps hostname → decrypted private-key text.  Populated at runtime
    # from DB probe records with ``key_secret_ref`` when a secret resolver is
    # available.  The key is materialised to an ephemeral 0600 file only at
    # connect time (see ``run_probe_ssh``) — plaintext never persists on disk.
    key_secret_files: dict[str, str] = field(default_factory=dict)
    # Hosts whose DB probe record names a ``password_secret_ref``; maps
    # hostname → resolved password.  Populated at runtime like the above.
    host_passwords: dict[str, str] = field(default_factory=dict)
    password_secret_ref: str | None = None

    @classmethod
    def from_project_doc(cls, doc: dict[str, Any]) -> ProbeSSHProfile:
        sec = doc.get("probe") or {}
        regions: dict[str, dict[str, list[tuple[str, str | None]]]] = {}
        raw_regions = sec.get("regions") or {}
        if not isinstance(raw_regions, dict):
            raise ValueError("probe.regions must be a mapping")
        for reg, dc_map in raw_regions.items():
            if not isinstance(dc_map, dict):
                raise ValueError(f"probe.regions[{reg!r}] must map DC -> host list")
            regions[str(reg)] = {}
            for dc, host_list in dc_map.items():
                if not isinstance(host_list, list):
                    raise ValueError(f"probe.regions[{reg!r}][{dc!r}] must be a list")
                regions[str(reg)][str(dc)] = [_host_entry_item(h) for h in host_list]

        return cls(
            user=sec.get("user"),
            ssh_config=_effective_ssh_config(sec),
            identity_file=_path_or_none(sec.get("identity_file")),
            password_env=(str(sec["password_env"]) if sec.get("password_env") else None),
            password=_str_or_none(sec.get("password")),
            password_file=_path_or_none(sec.get("password_file")),
            extra_ssh_options=tuple(str(x) for x in (sec.get("extra_ssh_options") or []) if x),
            regions=regions,
            secrets=_load_secrets_section(doc),
            password_secret_ref=_str_or_none(sec.get("password_secret_ref")),
        )

    def secret_for_ref(self, ref: str | None) -> str | None:
        """Resolve ``password_secret_ref`` to a concrete password (or None).

        Returns ``None`` when *ref* is empty/unknown or the named secret has
        no resolvable value.  Callers should fall back to the global
        :meth:`sshpass_secret` in that case.
        """
        if not ref:
            return None
        sec = self.secrets.get(str(ref).strip())
        return sec.resolve() if sec else None

    def resolve_hosts(self, region: str, dc: str) -> list[tuple[str, str | None]]:
        """Return ``(hostname, user_override)`` tuples for ``region`` + ``dc`` (lowercased)."""
        dc_l = dc.lower()
        reg = self.regions.get(region)
        if not reg:
            known = ", ".join(sorted(self.regions)) or "(none)"
            raise KeyError(f"Unknown probe region {region!r}; configured: {known}")
        if dc_l in reg:
            return list(reg[dc_l])
        if "default" in reg:
            return list(reg["default"])
        known_dc = ", ".join(sorted(k for k in reg if k != "default")) or "(none)"
        raise KeyError(f"No probe hosts for region={region!r} dc={dc!r}; try keys: {known_dc} or use 'default'")

    def _hosts_for_region_dc(self, region: str, dc_l: str) -> list[tuple[str, str | None]]:
        reg = self.regions.get(region)
        if not reg:
            return []
        if dc_l in reg:
            return list(reg[dc_l])
        if "default" in reg:
            return list(reg["default"])
        return []

    def all_probe_hosts_for_dc(self, dc: str) -> list[tuple[str, str | None]]:
        """Union of probe hosts for *dc* across every configured region (order: regions sorted, then host order)."""
        dc_l = dc.lower()
        seen: set[tuple[str, str | None]] = set()
        out: list[tuple[str, str | None]] = []
        for region in sorted(self.regions.keys()):
            for h in self._hosts_for_region_dc(region, dc_l):
                if h not in seen:
                    seen.add(h)
                    out.append(h)
        return out

    def _all_hosts_global(self) -> list[tuple[str, str | None]]:
        """Every probe entry under ``regions`` (all region × DC keys), deduped, stable order."""
        seen: set[tuple[str, str | None]] = set()
        out: list[tuple[str, str | None]] = []
        for region in sorted(self.regions.keys()):
            dc_map = self.regions[region]
            for dc_key in sorted(dc_map.keys()):
                for h in dc_map[dc_key]:
                    if h not in seen:
                        seen.add(h)
                        out.append(h)
        return out

    def _hosts_for_region_all_dcs(self, region: str) -> list[tuple[str, str | None]]:
        """All hosts listed under ``probe.regions.<region>`` for every DC key (including ``default``)."""
        reg = self.regions.get(region)
        if not reg:
            return []
        seen: set[tuple[str, str | None]] = set()
        out: list[tuple[str, str | None]] = []
        for dc_key in sorted(reg.keys()):
            for h in reg[dc_key]:
                if h not in seen:
                    seen.add(h)
                    out.append(h)
        return out

    def _hosts_for_exact_dc_key(self, dc_key: str) -> list[tuple[str, str | None]]:
        """Hosts for DC key ``dc_key`` wherever it appears under any region (case-insensitive match on key)."""
        want = dc_key.lower()
        seen: set[tuple[str, str | None]] = set()
        out: list[tuple[str, str | None]] = []
        for region in sorted(self.regions.keys()):
            dc_map = self.regions[region]
            for k, hosts in dc_map.items():
                if k.lower() != want:
                    continue
                for h in hosts:
                    if h not in seen:
                        seen.add(h)
                        out.append(h)
        return out

    def _all_dc_keys_flat(self) -> set[str]:
        keys: set[str] = set()
        for dc_map in self.regions.values():
            keys.update(dc_map.keys())
        return keys

    def _hosts_for_dc_prefixes(self, prefixes: list[str]) -> list[tuple[str, str | None]]:
        """DC keys matching any prefix (``dfw`` → ``dfw14``, ``dfwl2``). Prefixes lowercased."""
        prefs = [p.strip().lower() for p in prefixes if p and str(p).strip()]
        if not prefs:
            return []
        seen: set[tuple[str, str | None]] = set()
        out: list[tuple[str, str | None]] = []
        for region in sorted(self.regions.keys()):
            for dc_key, hosts in self.regions[region].items():
                dkl = dc_key.lower()
                if not any(dkl == p or dkl.startswith(p) for p in prefs):
                    continue
                for h in hosts:
                    if h not in seen:
                        seen.add(h)
                        out.append(h)
        return out

    def _expand_multi_tokens(self, tokens: list[str]) -> list[tuple[str, str | None]]:
        """``nam/eu`` or ``nam,eu`` → union of regions if every token is a region key; else mixed/prefix."""
        toks = [t.strip() for t in tokens if t and str(t).strip()]
        if not toks:
            return []
        if all(t in self.regions for t in toks):
            seen: set[tuple[str, str | None]] = set()
            out: list[tuple[str, str | None]] = []
            for t in toks:
                for h in self._hosts_for_region_all_dcs(t):
                    if h not in seen:
                        seen.add(h)
                        out.append(h)
            return out
        seen: set[tuple[str, str | None]] = set()
        out: list[tuple[str, str | None]] = []
        for t in toks:
            chunk: list[tuple[str, str | None]]
            if t in self.regions:
                chunk = self._hosts_for_region_all_dcs(t)
            elif any(k.lower() == t.lower() for k in self._all_dc_keys_flat()):
                chunk = self._hosts_for_exact_dc_key(t)
            else:
                chunk = self._hosts_for_dc_prefixes([t])
            for h in chunk:
                if h not in seen:
                    seen.add(h)
                    out.append(h)
        return out

    def _expand_one_string(self, dc: str, s: str) -> list[tuple[str, str | None]]:
        """Parse one ``probe_region`` string (may contain ``,`` or ``/``)."""
        if not s:
            raise ValueError("probe_region is empty")
        if s.lower() == "all":
            return self._all_hosts_global()
        tokens = [p.strip() for p in re.split(r"[/,]+", s) if p.strip()]
        if len(tokens) >= 2:
            return self._expand_multi_tokens(tokens)
        t = tokens[0]
        if t in self.regions:
            return self._hosts_for_region_all_dcs(t)
        if any(k.lower() == t.lower() for k in self._all_dc_keys_flat()):
            return self._hosts_for_exact_dc_key(t)
        # Prefix match on DC keys (e.g. ``dfw`` alone → dfw14, dfwl2)
        prefix_hosts = self._hosts_for_dc_prefixes([t])
        if prefix_hosts:
            return prefix_hosts
        # Legacy: region name + current verification DC only
        return list(self.resolve_hosts(t, dc))

    def expand_probe_targets(self, dc: str, spec: str | list[str]) -> list[tuple[str, str | None]]:
        """Resolve probe hosts from ``probe_region`` (see config README).

        * ``all`` — every host under ``probe.regions`` (full tree).
        * Region name (e.g. ``nam``) — every DC slot under that region.
        * Exact DC key (e.g. ``dfw14``) — that key in every region that defines it.
        * ``yul/dfw`` or ``yul,dfw`` — DC keys matching those prefixes (``yul*``, ``dfw*``), unless all
          tokens are region names (then union of full regions).
        * List of strings — union of each entry, deduped.
        * Fallback: region + *verification* ``dc`` (``resolve_hosts``), for typos / old single-DC style.
        """
        if isinstance(spec, list):
            seen: set[tuple[str, str | None]] = set()
            out: list[tuple[str, str | None]] = []
            for item in spec:
                chunk = self.expand_probe_targets(dc, item)
                for h in chunk:
                    if h not in seen:
                        seen.add(h)
                        out.append(h)
            return out
        if isinstance(spec, str):
            s = spec.strip()
            if not s:
                raise ValueError("probe_region is empty")
            return self._expand_one_string(dc, s)
        raise ValueError(f"probe_region must be str or list, got {type(spec).__name__}")

    def sshpass_secret(self) -> str | None:
        return resolve_sshpass_secret(self.password_env, self.password, self.password_file, self.password_secret_ref)


def _merge_infoblox_dc_overlay(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    """Shallow merge: *overlay* keys replace *base* (``extra_ssh_options`` replaced as a whole if present)."""
    out = dict(base)
    for k, v in overlay.items():
        if k == "dcs":
            continue
        out[k] = v
    return out


@dataclass(frozen=True)
class InfobloxSSHProfile:
    """Connection policy for **vNIOS management**: NIOS CLI only (`show bgp`, etc.).

    Targets **management IP** from ``dc/<dc>/compute.yaml`` (``port_management``), not LAN/anycast.
    Same password resolution as :class:`ProbeSSHProfile` (``password_env`` > ``password`` > ``password_file``).

    Use ``proxy_jump`` for a bastion (same idea as ``jump_host`` in deployment ``libs/add_linux.py``).
    ``extra_ssh_options`` are passed as repeated ``-o`` flags (e.g. ``LogLevel=ERROR`` to quiet PQC warnings).
    """

    user: str | None
    ssh_config: Path | None
    identity_file: Path | None
    proxy_jump: str | None
    password_env: str | None
    password: str | None
    password_file: Path | None
    extra_ssh_options: tuple[str, ...]
    password_secret_ref: str | None = None

    @classmethod
    def from_section(cls, sec: dict[str, Any]) -> InfobloxSSHProfile:
        """Build from one YAML mapping (no ``dcs`` key)."""
        if not isinstance(sec, dict):
            sec = {}
        return cls(
            user=sec.get("user"),
            ssh_config=_effective_ssh_config(sec),
            identity_file=_path_or_none(sec.get("identity_file")),
            proxy_jump=sec.get("proxy_jump"),
            password_env=(str(sec["password_env"]) if sec.get("password_env") else None),
            password=_str_or_none(sec.get("password")),
            password_file=_path_or_none(sec.get("password_file")),
            extra_ssh_options=tuple(str(x) for x in (sec.get("extra_ssh_options") or []) if x),
            password_secret_ref=_str_or_none(sec.get("password_secret_ref")),
        )

    @classmethod
    def from_project_doc(cls, doc: dict[str, Any]) -> InfobloxSSHProfile:
        """Single global profile from ``infoblox`` (ignores per-DC entries; use :class:`InfobloxSSHProfileBundle`)."""
        inf = doc.get("infoblox") or {}
        if not isinstance(inf, dict):
            return cls.from_section({})
        if "default" in inf and isinstance(inf.get("default"), dict):
            return cls.from_section(inf["default"])
        if "dcs" in inf:
            base = {k: v for k, v in inf.items() if k != "dcs"}
            return cls.from_section(base)
        return cls.from_section(inf)

    def sshpass_secret(self) -> str | None:
        return resolve_sshpass_secret(self.password_env, self.password, self.password_file, self.password_secret_ref)


@dataclass(frozen=True)
class InfobloxSSHProfileBundle:
    """Infoblox SSH: global **default** mapping plus per-DC overrides (YAML: ``infoblox.default`` + sibling DC keys)."""

    default: InfobloxSSHProfile
    by_dc: dict[str, InfobloxSSHProfile]

    def for_dc(self, dc: str) -> InfobloxSSHProfile:
        """Return the effective profile for *dc* (lowercased key). Unknown DC → ``default``."""
        return self.by_dc.get(str(dc).lower(), self.default)


def _infoblox_parse_default_and_overlays(
    raw: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """Return ``(default_section, per_dc_partial_overlays)``.

    **Preferred shape** (flat under ``infoblox``)::

        infoblox:
          default:
            user: admin
            ...
          dfw14:
            user: admin4sh
          dfwl2:
            proxy_jump: user@bastion.example.com

    **Legacy** (still supported): connection keys at top level plus ``dcs: { dc: {...} }``.

    **Legacy**: single flat block with no ``default`` / ``dcs`` — global only, no per-DC.
    """
    if not isinstance(raw, dict):
        return {}, {}

    if "default" in raw:
        dv = raw.get("default")
        if dv is not None and not isinstance(dv, dict):
            raise ValueError("infoblox.default must be a mapping when set")

    # Preferred: explicit default + optional legacy dcs: + sibling DC keys (sibling wins over dcs)
    if "default" in raw and isinstance(raw.get("default"), dict):
        default_sec = dict(raw["default"])
        overlays: dict[str, dict[str, Any]] = {}
        nested = raw.get("dcs")
        if isinstance(nested, dict):
            for dc_key, dc_sec in nested.items():
                if not isinstance(dc_sec, dict):
                    raise ValueError(f"infoblox.dcs[{dc_key!r}] must be a mapping")
                overlays[str(dc_key).lower()] = dict(dc_sec)
        for k, v in raw.items():
            if k in ("default", "dcs"):
                continue
            if not isinstance(v, dict):
                raise ValueError(
                    f"infoblox.{k!r} must be a mapping (per-DC overrides). "
                    "Put global SSH settings under infoblox.default."
                )
            dk = str(k).lower()
            if dk in overlays:
                overlays[dk] = _merge_infoblox_dc_overlay(overlays[dk], v)
            else:
                overlays[dk] = dict(v)
        return default_sec, overlays

    # Legacy: flat global keys + dcs: { ... }
    if "dcs" in raw and isinstance(raw.get("dcs"), dict):
        default_sec = {k: v for k, v in raw.items() if k != "dcs"}
        overlays = {}
        for dc_key, dc_sec in raw["dcs"].items():
            if not isinstance(dc_sec, dict):
                raise ValueError(f"infoblox.dcs[{dc_key!r}] must be a mapping")
            overlays[str(dc_key).lower()] = dict(dc_sec)
        return default_sec, overlays

    # Legacy: global only
    return dict(raw), {}


def _infoblox_bundle_from_doc(doc: dict[str, Any]) -> InfobloxSSHProfileBundle:
    raw = doc.get("infoblox")
    if not isinstance(raw, dict):
        raw = {}
    default_sec, overlays = _infoblox_parse_default_and_overlays(raw)
    default_profile = InfobloxSSHProfile.from_section(default_sec)
    by_dc: dict[str, InfobloxSSHProfile] = {}
    for dc_key, ovl in overlays.items():
        merged = _merge_infoblox_dc_overlay(default_sec, ovl)
        by_dc[dc_key] = InfobloxSSHProfile.from_section(merged)
    return InfobloxSSHProfileBundle(default=default_profile, by_dc=by_dc)


def empty_ssh_profiles() -> tuple[ProbeSSHProfile, InfobloxSSHProfileBundle]:
    """Profiles for an empty ``ssh_profiles.yaml``: no YAML probes, Infoblox defaults only."""
    return ProbeSSHProfile.from_project_doc({}), _infoblox_bundle_from_doc({})


def load_ssh_profiles(path: Path) -> tuple[ProbeSSHProfile, InfobloxSSHProfileBundle]:
    if not path.is_file():
        raise FileNotFoundError(f"SSH profile file not found: {path} (dns-eyes serve creates it on first start)")
    with path.open(encoding="utf-8") as f:
        doc = yaml.safe_load(f)
    if not isinstance(doc, dict):
        raise ValueError(f"SSH profile must be a mapping: {path}")
    return ProbeSSHProfile.from_project_doc(doc), _infoblox_bundle_from_doc(doc)


def build_ssh_base_args(
    *,
    ssh_config: Path | None,
    proxy_jump: str | None,
) -> list[str]:
    """Legacy helper for simple Infoblox-style batch SSH (used by cli_infoblox)."""
    args: list[str] = []
    if ssh_config:
        args.extend(["-F", str(ssh_config)])
    if proxy_jump:
        args.extend(["-o", f"ProxyJump={proxy_jump}"])
    args.extend(["-o", "BatchMode=yes"])
    return args


def ssh_target_spec(user: str | None, host: str) -> str:
    if user:
        return f"{user}@{host}"
    return host
