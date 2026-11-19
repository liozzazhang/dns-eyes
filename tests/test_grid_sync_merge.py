from __future__ import annotations

from dns_eyes.config.loader import DnsEyesConfig
from dns_eyes.config.models import GridLicenseRecord
from dns_eyes.grid.models import GridSyncPayload
from dns_eyes.grid.sync import GridSyncService
from dns_eyes.store.sqlite import SQLiteStore

# pylint: disable=protected-access


def test_run_once_merges_wapi_and_ssh_licenses(tmp_path):
    db = tmp_path / "grid.db"
    cfg = DnsEyesConfig.model_validate(
        {
            "store": {"backend": "sqlite", "sqlite": {"path": str(db)}},
            "portal": {"enabled": False, "secret_key": "test-secret-key"},
            "infoblox": {
                "gm_ssh": {"host": "gm.example.test"},
                "sync": {"snapshot_retention": 5},
            },
        }
    )
    store = SQLiteStore(db)
    service = GridSyncService(client=None, gm_ssh=cfg.infoblox.gm_ssh)

    service.collect = lambda scope="all": GridSyncPayload(  # type: ignore[method-assign]
        members=[
            {
                "_ref": "member/1",
                "host_name": "grid01.example.test",
                "ipv4addr": "192.0.2.10",
                "node_info": [{"service_status": [{"service": "NODE_STATUS", "status": "WORKING"}]}],
                "service_status": [{"service": "DNS", "status": "WORKING"}],
            }
        ],
        raw_licenses=[
            {
                "type": "DNS",
                "expiration_status": "PERMANENT",
            }
        ],
    )
    service._collect_version_ssh = lambda: ""  # type: ignore[method-assign]
    service._collect_licenses_ssh = lambda snapshot_id, members: (  # type: ignore[method-assign]
        [
            GridLicenseRecord(
                snapshot_id=snapshot_id,
                member_ref="grid01.example.test",
                license_type="DNS",
                type_detail="",
                expiration="Permanent",
            ),
            GridLicenseRecord(
                snapshot_id=snapshot_id,
                member_ref="grid01.example.test",
                license_type="NIOS",
                type_detail="IB-V1415",
                expiration="2026-04-30",
            ),
        ],
        [],
    )

    snapshot_id = service.run_once(store, cfg)
    snapshot = store.grid.get_snapshot(snapshot_id)
    assert snapshot is not None
    assert snapshot.metadata["license_source"] == "wapi+gm_ssh"
    assert snapshot.metadata["license_rows_wapi"] == 1
    assert snapshot.metadata["license_rows_ssh"] == 2

    summary = store.grid.license_summary(snapshot_id=snapshot_id)
    assert {row.license_type for row in summary} == {"DNS", "NIOS"}

    store.close()


def test_scoped_license_sync_updates_gm_ssh_metadata(tmp_path):
    db = tmp_path / "grid.db"
    cfg = DnsEyesConfig.model_validate(
        {
            "store": {"backend": "sqlite", "sqlite": {"path": str(db)}},
            "portal": {"enabled": False, "secret_key": "test-secret-key"},
            "infoblox": {
                "gm_ssh": {"host": "gm.example.test"},
                "sync": {"snapshot_retention": 5},
            },
        }
    )
    store = SQLiteStore(db)
    service = GridSyncService(client=None, gm_ssh=cfg.infoblox.gm_ssh)

    service.collect = lambda scope="all": GridSyncPayload(  # type: ignore[method-assign]
        members=[
            {
                "_ref": "member/1",
                "host_name": "grid01.example.test",
                "ipv4addr": "192.0.2.10",
                "node_info": [{"service_status": [{"service": "NODE_STATUS", "status": "WORKING"}]}],
            }
        ],
        raw_licenses=[
            {
                "type": "DNS",
                "expiration_status": "PERMANENT",
            }
        ]
        if scope in ("all", "members", "licenses")
        else [],
        source_stats={
            "sync_scope": scope,
            "raw_license_source": "license:gridwide(1)",
            "raw_license_objects": 1,
        },
    )
    service._collect_version_ssh = lambda: ""  # type: ignore[method-assign]
    service._collect_licenses_ssh = lambda snapshot_id, members: (  # type: ignore[method-assign]
        [
            GridLicenseRecord(
                snapshot_id=snapshot_id,
                member_ref="grid01.example.test",
                license_type="NIOS",
                type_detail="IB-V1415",
                expiration="2026-04-30",
            ),
        ],
        [],
    )

    snapshot_id = service.run_once(store, cfg)
    service.run_once(store, cfg, scope="licenses")

    snapshot = store.grid.get_snapshot(snapshot_id)
    assert snapshot is not None
    assert snapshot.metadata["last_scoped_sync"] == "licenses"
    assert snapshot.metadata["license_source"] == "wapi+gm_ssh"
    assert snapshot.metadata["license_rows_wapi"] == 1
    assert snapshot.metadata["license_rows_ssh"] == 1
    assert snapshot.metadata["license_rows"] == 2

    summary = store.grid.license_summary(snapshot_id=snapshot_id)
    assert {row.license_type for row in summary} == {"DNS", "NIOS"}

    store.close()
