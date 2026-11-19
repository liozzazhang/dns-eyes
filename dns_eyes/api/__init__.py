"""Website portal backend — FastAPI REST + WebSocket server (Phase 3+).

This package will serve the ThousandEyes-style live dashboard:

* REST API for runs, DC configs, users, alerts
* WebSocket endpoint for real-time check progress
* Static file serving for the React/HTMX frontend (``portal-ui/``)

See ``dns_eyes.store`` for the data layer and ``dns_eyes.config.models``
for the RBAC / user models.
"""
