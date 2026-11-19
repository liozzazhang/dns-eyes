"""Verification plan: DC -> role -> feature list (+ probe region, dig overrides)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from dns_eyes.checks.registry import default_feature_targets, known_features
from dns_eyes.targets.profiles import ProbeSSHProfile


def _parse_anycast_list(v: Any) -> list[str] | None:
    """Single string or list of IPv4/IPv6 strings for ``dig @...`` (see datacenters.example.yaml)."""
    if v is None:
        return None
    if isinstance(v, list):
        return [str(x).strip() for x in v if str(x).strip()]
    s = str(v).strip()
    return [s] if s else None


def _role_anycast_from_merged(
    merged_body: dict[str, Any],
    dc_role_overlay: dict[str, Any] | None = None,
) -> list[str] | None:
    """DC overlay wins over defaults for ``anycast`` / ``anycast_ipv4`` (same merge semantics as other keys)."""
    ob = dc_role_overlay or {}
    if "anycast" in ob:
        return _parse_anycast_list(ob.get("anycast"))
    if "anycast_ipv4" in ob:
        return _parse_anycast_list(ob.get("anycast_ipv4"))
    if merged_body.get("anycast") is not None:
        return _parse_anycast_list(merged_body.get("anycast"))
    if merged_body.get("anycast_ipv4") is not None:
        return _parse_anycast_list(merged_body.get("anycast_ipv4"))
    return None


def _merge_options_raw(base: Any, overlay: Any) -> dict[str, Any]:
    """Merge role ``options`` from defaults + DC: deep-merge per feature_id when both use nested layout."""
    if base is None:
        base = {}
    if overlay is None:
        overlay = {}
    if not isinstance(base, dict):
        base = {}
    if not isinstance(overlay, dict):
        return dict(base)
    kf = frozenset(known_features())

    def is_nested(d: dict[str, Any]) -> bool:
        return bool(d) and all(k in kf for k in d) and all(isinstance(d[k], dict) for k in d)

    if is_nested(base) and is_nested(overlay):
        merged = dict(base)
        for k, v in overlay.items():
            if k in merged and isinstance(merged[k], dict) and isinstance(v, dict):
                merged[k] = {**merged[k], **v}
            else:
                merged[k] = v
        return merged
    return {**base, **overlay}


def _merge_role_body(default: dict[str, Any] | None, overlay: dict[str, Any]) -> dict[str, Any]:
    """Merge ``defaults.roles.<ns|ens>`` with ``dcs.<dc>.roles.<ns|ens>`` (options deep-merge, overrides concat)."""
    base = dict(default or {})
    out = dict(base)
    for k, v in overlay.items():
        if k == "options":
            out["options"] = _merge_options_raw(base.get("options"), v)
        elif k == "instance_overrides":
            bi = base.get("instance_overrides") or []
            ov = v if isinstance(v, list) else []
            out["instance_overrides"] = list(bi) + list(ov)
        else:
            out[k] = v
    return out


def _normalize_role_options(raw: Any) -> dict[str, Any]:
    """Flat key->value (legacy), or nested ``feature_id: { option_key: value }`` (recommended).

    Also handles *mixed* dicts that combine feature-sub-dicts **and** plain top-level
    keys (e.g. ``hostname_bind_min_distinct_overrides`` alongside
    ``probe_dig_resolver_tcp: {...}``).  Feature-keyed sub-dicts are expanded in-place;
    any non-feature top-level key is kept as-is.
    """
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("role options must be a mapping")
    if not raw:
        return {}
    kf = frozenset(known_features())

    # Detect whether there are any feature-ID keys whose values are dicts.
    has_nested = any(k in kf and isinstance(raw[k], dict) for k in raw)
    if not has_nested:
        # Pure flat format — return unchanged.
        return dict(raw)

    # Flatten feature-ID sub-dicts; keep non-feature-keyed entries at the top level.
    merged: dict[str, Any] = {}
    for k, v in raw.items():
        if k in kf and isinstance(v, dict):
            merged.update(v)
        else:
            merged[k] = v
    return merged


@dataclass
class RolePlan:
    role: str
    features: list[str]
    probe_region: Any = None
    anycast: list[str] | None = None
    instance_overrides: list[dict[str, Any]] | None = None
    options: dict[str, Any] = field(default_factory=dict)


@dataclass
class DCPlan:
    dc: str
    roles: dict[str, RolePlan]


def parse_probe_concurrency_value(raw: Any) -> int:
    """``defaults.probe_concurrency`` / env: max parallel probe workers for probe-class features; default 1."""
    if raw is None:
        return 1
    try:
        n = int(raw)
    except (TypeError, ValueError):
        return 1
    return max(1, min(n, 64))


def _parse_detail_max_chars(raw: Any) -> int:
    """``output.detail_max_chars``: default 500; ``0`` = do not truncate (use with care)."""
    if raw is None:
        return 500
    try:
        n = int(raw)
    except (TypeError, ValueError):
        return 500
    if n < 0:
        return 0
    return min(n, 50_000_000)


@dataclass
class OutputConfig:
    """Report files: only written when ``directory`` is set (see cli_verify)."""

    formats: list[str]
    directory: Path | None
    readiness_portal_directory: Path | None = None
    detail_max_chars: int = 500


@dataclass
class VerifyConfig:
    defaults_probe_region: Any
    dcs: dict[str, DCPlan]
    output: OutputConfig
    feature_targets: dict[str, list[str]]
    probe_concurrency: int = 1
    dc_root: Path | None = None


def _resolve_template_roles(
    raw: dict[str, Any],
    defaults: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    """Build a lookup of named templates from ``templates:`` section.

    Falls back to ``defaults.roles`` as the implicit ``default`` template for
    backward compatibility with YAML-anchor-based configs.
    """
    templates_section = raw.get("templates") or {}
    if not isinstance(templates_section, dict):
        templates_section = {}

    resolved: dict[str, dict[str, Any]] = {}
    for tpl_name, tpl_body in templates_section.items():
        if not isinstance(tpl_body, dict):
            continue
        tpl_roles = tpl_body.get("roles")
        if isinstance(tpl_roles, dict):
            resolved[str(tpl_name)] = tpl_roles

    default_roles_raw = defaults.get("roles")
    if isinstance(default_roles_raw, dict) and "default" not in resolved:
        resolved["default"] = default_roles_raw

    return resolved


def load_verify_config(path: Path) -> VerifyConfig:
    with path.open(encoding="utf-8") as f:
        raw = yaml.safe_load(f)
    if not isinstance(raw, dict):
        raise ValueError(f"Verify config must be a mapping: {path}")

    defaults = raw.get("defaults") or {}
    def_region = defaults.get("probe_region")

    ft_raw = defaults.get("feature_targets")
    if isinstance(ft_raw, dict) and (ft_raw.get("probe") or ft_raw.get("infoblox")):
        feature_targets = {
            "probe": [str(x) for x in (ft_raw.get("probe") or [])],
            "infoblox": [str(x) for x in (ft_raw.get("infoblox") or [])],
        }
    else:
        feature_targets = default_feature_targets()

    named_templates = _resolve_template_roles(raw, defaults)
    default_roles_raw = named_templates.get("default", {})

    dcs: dict[str, DCPlan] = {}
    raw_dcs = raw.get("dcs") or {}
    if not isinstance(raw_dcs, dict):
        raise ValueError("'dcs' must be a mapping")

    for dc_name, dc_body in raw_dcs.items():
        dc_l = str(dc_name).lower()
        if not isinstance(dc_body, dict):
            raise ValueError(f"dcs[{dc_name!r}] must be a mapping")

        tpl_name = dc_body.get("template")
        tpl_roles = named_templates.get(str(tpl_name), {}) if tpl_name else default_roles_raw

        roles_raw = dc_body.get("roles") or {}
        if not isinstance(roles_raw, dict):
            raise ValueError(f"dcs[{dc_name!r}].roles must be a mapping")
        dc_options_raw = dc_body.get("options")

        all_role_names = set(tpl_roles.keys()) | set(roles_raw.keys())

        role_plans: dict[str, RolePlan] = {}
        for role_name in all_role_names:
            role_l = str(role_name).lower()
            role_body = roles_raw.get(role_name) or roles_raw.get(role_l)
            if role_body is not None and not isinstance(role_body, dict):
                raise ValueError(f"role {dc_name}.{role_name} must be a mapping")
            role_body = role_body or {}

            dr = tpl_roles.get(role_l) or tpl_roles.get(role_name)
            merged_body = _merge_role_body(dr if isinstance(dr, dict) else None, role_body)
            if dc_options_raw is not None:
                merged_body["options"] = _merge_options_raw(dc_options_raw, merged_body.get("options"))
            feats = merged_body.get("features") or []
            if not isinstance(feats, list):
                raise ValueError(f"role {dc_name}.{role_name}.features must be a list")
            ov_raw = merged_body.get("instance_overrides")
            if ov_raw is not None and not isinstance(ov_raw, list):
                raise ValueError(f"role {dc_name}.{role_name}.instance_overrides must be a list")
            instance_overrides = [dict(x) for x in ov_raw] if ov_raw else None

            role_plans[role_l] = RolePlan(
                role=role_l,
                features=[str(x) for x in feats],
                probe_region=merged_body.get("probe_region"),
                anycast=_role_anycast_from_merged(merged_body, role_body),
                instance_overrides=instance_overrides,
                options=_normalize_role_options(merged_body.get("options")),
            )

        dcs[dc_l] = DCPlan(dc=dc_l, roles=role_plans)

    def_out = defaults.get("output") if isinstance(defaults.get("output"), dict) else {}
    top_out = raw.get("output") if isinstance(raw.get("output"), dict) else {}
    merged_out = {**def_out, **top_out}
    fmt_list = merged_out.get("formats")
    if not fmt_list:
        fmt_list = ["html", "json"]
    if not isinstance(fmt_list, list):
        raise ValueError("output.formats must be a list")
    out_dir = merged_out.get("directory")
    out_path = Path(str(out_dir)).expanduser() if out_dir else None
    rpd = merged_out.get("readiness_portal_directory")
    rpd_path = Path(str(rpd)).expanduser() if rpd else None
    dmc = _parse_detail_max_chars(merged_out.get("detail_max_chars"))

    def_pc = defaults.get("probe_concurrency")
    top_pc = raw.get("probe_concurrency")
    pc_raw = top_pc if top_pc is not None else def_pc
    probe_concurrency = parse_probe_concurrency_value(pc_raw)
    ev_pc = os.environ.get("VERIFICATION_PROBE_CONCURRENCY", "").strip()
    if ev_pc:
        probe_concurrency = parse_probe_concurrency_value(ev_pc)

    dc_root_raw = raw.get("dc_root") or defaults.get("dc_root")
    dc_root: Path | None = None
    ev_dcr = os.environ.get("VERIFICATION_DC_ROOT", "").strip()
    if ev_dcr:
        dc_root = Path(ev_dcr).expanduser()
    elif dc_root_raw:
        dc_root = Path(str(dc_root_raw)).expanduser()

    return VerifyConfig(
        defaults_probe_region=def_region,
        dcs=dcs,
        output=OutputConfig(
            formats=[str(x).lower() for x in fmt_list],
            directory=out_path,
            readiness_portal_directory=rpd_path,
            detail_max_chars=dmc,
        ),
        feature_targets=feature_targets,
        probe_concurrency=probe_concurrency,
        dc_root=dc_root,
    )


def expand_probe_hosts(
    probe_prof: ProbeSSHProfile,
    plan: VerifyConfig,
    role: RolePlan,
    dc: str,
    *,
    probe_region_override: Any | None = None,
) -> list[tuple[str, str | None]]:
    """Resolve probe SSH targets from ``defaults.probe_region`` / ``role.probe_region``."""
    spec = (
        probe_region_override
        if probe_region_override is not None
        else (role.probe_region if role.probe_region is not None else plan.defaults_probe_region)
    )
    if spec is None or (isinstance(spec, str) and not str(spec).strip()):
        raise ValueError(f"Set defaults.probe_region or role.probe_region for role {role.role!r}")
    return probe_prof.expand_probe_targets(dc, spec)


def normalize_cli_probe_region(s: str | None) -> Any | None:
    """``--region`` value: non-empty string overrides YAML ``probe_region``; omitted or blank -> no override."""
    if s is None:
        return None
    t = str(s).strip()
    return t if t else None
