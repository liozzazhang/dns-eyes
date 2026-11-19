"""Data persistence — pluggable store backends.

The store layer holds **all** persistent data:

* **Runs** — verification run results (:class:`RunStoreBase`)
* **DC configs** — data-center definitions (:class:`DCStoreBase`)
* **Users** — portal user accounts / RBAC (:class:`UserStoreBase`)
* **Status** — DC health snapshots & history (:class:`StatusStoreBase`)
* **Probes** — registered probe endpoints (:class:`ProbeStoreBase`)
* **Check defs** — configurable check items (:class:`CheckDefStoreBase`)

The :class:`StoreBase` facade groups them behind a single handle.

Backends:
  - ``sqlite.py``     — SQLite (default, zero-config)
  - ``postgresql.py`` — PostgreSQL (planned)
  - ``mongodb.py``    — MongoDB (planned)
"""

from dns_eyes.store.base import (
    CheckDefStoreBase,
    CheckTemplateStoreBase,
    DCStoreBase,
    GridStoreBase,
    LatencyStoreBase,
    ProbeStoreBase,
    RunStoreBase,
    StatusStoreBase,
    StoreBase,
    UserStoreBase,
)
from dns_eyes.store.sqlite import SQLiteRunStore, SQLiteStore

RunStore = SQLiteRunStore

__all__ = [
    "StoreBase",
    "RunStoreBase",
    "DCStoreBase",
    "UserStoreBase",
    "StatusStoreBase",
    "ProbeStoreBase",
    "CheckDefStoreBase",
    "CheckTemplateStoreBase",
    "GridStoreBase",
    "LatencyStoreBase",
    "SQLiteStore",
    "SQLiteRunStore",
    "RunStore",
]
