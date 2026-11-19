"""OpenAPI schema enrichment for the portal API explorer."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from fastapi import FastAPI
from fastapi.openapi.utils import get_openapi

PARAM_DESCRIPTIONS = {
    "dc": "Data center filter, for example WEST01.",
    "dc_name": "Data center name, for example WEST01 or west01.",
    "scope": "Sync scope. Use all for a full sync, or a narrower scope when the endpoint supports it.",
    "snapshot_id": "Infoblox Grid snapshot ID. Omit it to use the latest snapshot.",
    "search": "Case-insensitive search text. The fields searched depend on the endpoint.",
    "query": "Filter text or query string, depending on the endpoint.",
    "status": "Run status filter.",
    "status_filter": "Exact status filter, for example success, failed, or running.",
    "zone_kind": "Infoblox zone kind filter, for example authoritative or delegated.",
    "view_name": "Infoblox DNS view name.",
    "ns_mode": "Name-server mode filter used by Infoblox zone views.",
    "ns_group": "Infoblox name-server group filter.",
    "enabled_only": "When true, return only enabled records.",
    "with_total": "When true, return an object with items and total instead of a bare list.",
    "limit": "Maximum number of records to return.",
    "offset": "Zero-based pagination offset.",
    "page": "One-based page number.",
    "page_size": "Number of records per page.",
    "hours": "Look-back window in hours.",
    "since": "ISO 8601 timestamp lower bound.",
    "feature": "Feature/check identifier filter.",
}


FIELD_DESCRIPTIONS = {
    "access_token": "Bearer token value. For personal tokens this plaintext value is returned once at creation.",
    "category": "Logical category shown in the portal.",
    "check_id": "Check definition ID.",
    "config": "Check-specific configuration object.",
    "dc_name": PARAM_DESCRIPTIONS["dc_name"],
    "description": "Human-readable description.",
    "display_name": "User-visible display name.",
    "email": "User email address.",
    "enabled": "Whether this record is active.",
    "expires_at": "Expiration timestamp in ISO 8601 format. It must be in the future.",
    "hostname": "Probe or host DNS name.",
    "interval_hours": "Backup interval in hours.",
    "metadata": "Free-form metadata object.",
    "name": "Human-readable name.",
    "password": "Local-login password.",
    "retention_days": "How many days of generated backups to keep.",
    "role": "Legacy/global user role. SSO users derive effective permissions from RBAC roles.",
    "token_id": "Personal API token record ID. This is metadata, not the secret token value.",
    "token_prefix": "Short display prefix for identifying a personal API token without exposing it.",
    "username": "Local username or SSO username.",
}


PARAM_EXAMPLES = {
    "dc": "WEST01",
    "dc_name": "WEST01",
    "status": "success",
    "status_filter": "success",
    "limit": 500,
    "offset": 0,
    "page": 1,
    "page_size": 20,
}


FIELD_EXAMPLES = {
    "expires_at": "2026-09-24T00:00:00Z",
    "name": "dns-eyes automation",
    "dc_name": "WEST01",
    "count": 1,
}


TAG_DESCRIPTIONS = {
    "auth": "Login, SSO, effective permissions, and personal API tokens.",
    "grid": "Infoblox Grid sync snapshots, members, zones, licenses, and service inventory.",
    "runs": "Verification run history and run details.",
    "dcs": "Data center configuration.",
    "users": "User administration.",
    "system": "Health and service metadata.",
}


OPERATION_DESCRIPTIONS = {
    ("post", "/api/auth/tokens"): (
        "Create a personal Bearer token for the current user. The plaintext access_token "
        "is returned once; store it before leaving the response."
    ),
    ("get", "/api/auth/tokens"): "List personal API tokens for the current user without revealing secret values.",
    ("delete", "/api/auth/tokens/{token_id}"): "Revoke and remove one personal API token owned by the current user.",
}


def _set_description(target: dict[str, Any], description: str) -> None:
    if not target.get("description"):
        target["description"] = description


def _set_example(target: dict[str, Any], value: Any) -> None:
    if "example" not in target and "examples" not in target:
        target["example"] = value


def _enrich_parameter(param: dict[str, Any]) -> None:
    name = param.get("name")
    if not isinstance(name, str):
        return
    description = PARAM_DESCRIPTIONS.get(name) or FIELD_DESCRIPTIONS.get(name)
    if description:
        _set_description(param, description)
        schema = param.get("schema")
        if isinstance(schema, dict):
            _set_description(schema, description)
    if name in PARAM_EXAMPLES:
        _set_example(param, PARAM_EXAMPLES[name])


def _enrich_schema_properties(schema: dict[str, Any]) -> None:
    props = schema.get("properties")
    if not isinstance(props, dict):
        return
    for name, prop in props.items():
        if not isinstance(prop, dict):
            continue
        description = FIELD_DESCRIPTIONS.get(str(name)) or PARAM_DESCRIPTIONS.get(str(name))
        if description:
            _set_description(prop, description)
        if name in FIELD_EXAMPLES:
            _set_example(prop, deepcopy(FIELD_EXAMPLES[str(name)]))


def enrich_openapi_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Add descriptions/examples missing from the generated OpenAPI schema."""
    for path, methods in (schema.get("paths") or {}).items():
        if not isinstance(methods, dict):
            continue
        for method, operation in methods.items():
            if not isinstance(operation, dict):
                continue
            description = OPERATION_DESCRIPTIONS.get((str(method).lower(), str(path)))
            if description:
                _set_description(operation, description)
            for param in operation.get("parameters") or []:
                if isinstance(param, dict):
                    _enrich_parameter(param)

    schemas = (schema.get("components") or {}).get("schemas") or {}
    if isinstance(schemas, dict):
        for component in schemas.values():
            if isinstance(component, dict):
                _enrich_schema_properties(component)

    tags = schema.setdefault("tags", [])
    existing = {tag.get("name") for tag in tags if isinstance(tag, dict)}
    for name, description in TAG_DESCRIPTIONS.items():
        if name not in existing:
            tags.append({"name": name, "description": description})
    return schema


def install_openapi_docs(app: FastAPI) -> None:
    """Install an OpenAPI builder that keeps route code readable."""

    def custom_openapi() -> dict[str, Any]:
        if app.openapi_schema:
            return app.openapi_schema
        schema = get_openapi(
            title=app.title,
            version=app.version,
            openapi_version=app.openapi_version,
            summary=app.summary,
            description=app.description,
            routes=app.routes,
            webhooks=app.webhooks.routes,
            tags=app.openapi_tags,
            servers=app.servers,
            terms_of_service=app.terms_of_service,
            contact=app.contact,
            license_info=app.license_info,
            separate_input_output_schemas=app.separate_input_output_schemas,
        )
        app.openapi_schema = enrich_openapi_schema(schema)
        return app.openapi_schema

    app.openapi = custom_openapi  # type: ignore[method-assign]
