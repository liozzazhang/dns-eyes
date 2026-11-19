"""compute.yaml comes from the deployment repository, not a local checkout.

A production host has no checkout of infoblox-dc-config, so the portal
mirrors ``dc/`` from GitHub Enterprise.  A fake GitHub stands in for the
network here: it serves the commit, tree and blob calls a sync makes, records
every request, and can be told to fail.
"""

from __future__ import annotations

import base64
import contextlib
import json
import logging
import secrets
import threading
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

import pytest
import requests
import yaml
from fastapi.testclient import TestClient

from dns_eyes.api.app import create_app
from dns_eyes.api.auth import hash_password
from dns_eyes.api.rbac import AccessLevel, Module, resolve_api_requirement
from dns_eyes.config.dc_source import (
    SETTING_KEY,
    DCSourceConfig,
    DCSourceError,
    DCSourceService,
    GitHubRepoClient,
    _SnapshotDir,
    parse_repo_url,
)
from dns_eyes.config.loader import DnsEyesConfig, SchedulerConfig
from dns_eyes.config.models import AccessRole, AuthSource, SecretRecord, UserRecord, UserRole
from dns_eyes.engine import runner
from dns_eyes.engine.verify_scheduler import VerifyScheduler
from dns_eyes.store.sqlite import SQLiteStore
from dns_eyes.targets.compute import load_compute_for_verify

HOST = "ghe.example.test"
OWNER, NAME = "example-org", "infoblox-dc-config"
REPO_URL = f"https://{HOST}/{OWNER}/{NAME}"
TOKEN_SECRET = "ghe-dc-read"
# Made up per run.  Tests fail if it shows up anywhere but the Authorization header.
TOKEN = secrets.token_urlsafe(24)
PASSWORD = secrets.token_urlsafe(12)


def _compute(*names: str, net: int = 1) -> str:
    return yaml.safe_dump(
        {
            "instances": [
                {
                    "instance_name": name,
                    "port_management": [
                        {"name": "mgmt", "network": "mgmt", "fixed_ips": [{"address": f"10.{net}.0.{10 + i}"}]}
                    ],
                }
                for i, name in enumerate(names)
            ]
        }
    )


REPO_FILES = {
    "README.md": "# deployment\n",
    "scripts/add_linux.py": "print('not mirrored')\n",
    "scripts/hosts.yaml": "outside: the dc directory\n",
    "dc/README.md": "not YAML, not mirrored\n",
    "dc/lhr15/compute.yaml": _compute("NS101", "NS102"),
    "dc/lhr15/network.yml": "vlan: 10\n",
    "dc/maa11/compute.yaml": _compute("NS101", net=2),
}
MIRRORED = ["lhr15/compute.yaml", "lhr15/network.yml", "maa11/compute.yaml"]


class FakeGitHub(requests.adapters.BaseAdapter):
    """The commit, tree and blob API of one GitHub Enterprise repository, in memory."""

    def __init__(self) -> None:
        super().__init__()
        self.refs: dict[str, str] = {}
        self.commits: dict[str, dict] = {}
        self.trees: dict[str, list[dict]] = {}
        self.blobs: dict[str, bytes] = {}
        self._blob_ids: dict[bytes, str] = {}
        self._counter = 0
        self.calls: list[dict] = []
        #: ``(status, body, headers)`` to answer every call with.
        self.answer: tuple[int, dict, dict] | None = None
        self.error: Exception | None = None
        #: Appended to every recursive listing, as a broken or hostile server might.
        self.extra_entries: list[dict] = []
        self.truncated = False

    def _new_id(self) -> str:
        self._counter += 1
        return f"{self._counter:040x}"

    def blob_id(self, content: bytes) -> str:
        if content not in self._blob_ids:
            oid = self._blob_ids[content] = self._new_id()
            self.blobs[oid] = content
        return self._blob_ids[content]

    def push(self, files: dict[str, str], *, ref: str = "master", message: str = "Update compute.yaml") -> str:
        """Commit *files* as the whole repository to *ref*; returns the commit id."""
        root: dict = {}
        for path, content in files.items():
            node = root
            *dirs, leaf = path.split("/")
            for part in dirs:
                node = node.setdefault(part, {})
            node[leaf] = content.encode()
        commit = self._new_id()
        self.commits[commit] = {
            "tree": self._write_tree(root),
            "message": f"{message}\n\nbody",
            "date": "2026-09-30T08:00:00Z",
        }
        self.refs[ref] = commit
        return commit

    def _write_tree(self, node: dict) -> str:
        entries = []
        for name, child in sorted(node.items()):
            if isinstance(child, dict):
                entries.append({"path": name, "mode": "040000", "type": "tree", "sha": self._write_tree(child)})
            else:
                entries.append(
                    {"path": name, "mode": "100644", "type": "blob", "sha": self.blob_id(child), "size": len(child)}
                )
        oid = self._new_id()
        self.trees[oid] = entries
        return oid

    def _walk(self, tree: str, prefix: str = "") -> list[dict]:
        out = []
        for entry in self.trees[tree]:
            out.append({**entry, "path": prefix + entry["path"]})
            if entry["type"] == "tree":
                out.extend(self._walk(entry["sha"], prefix + entry["path"] + "/"))
        return out

    def client_factory(self, cfg: DCSourceConfig, token: str) -> GitHubRepoClient:
        session = requests.Session()
        session.mount("https://", self)
        session.mount("http://", self)
        return GitHubRepoClient(cfg.repo, token, secret_name=cfg.token_secret_ref, session=session)

    def paths(self) -> list[str]:
        return [call["path"].split(f"/repos/{OWNER}/{NAME}/", 1)[-1] for call in self.calls]

    def send(self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):
        url = urlparse(request.url)
        self.calls.append(
            {
                "url": request.url,
                "host": url.netloc,
                "path": url.path,
                "authorization": request.headers.get("Authorization"),
                "verify": verify,
                "timeout": timeout,
            }
        )
        if self.error is not None:
            raise self.error
        if url.netloc != HOST:
            raise requests.exceptions.ConnectionError(f"no route to {url.netloc}")
        if self.answer is not None:
            return self._reply(request, *self.answer)
        if request.headers.get("Authorization") != f"Bearer {TOKEN}":
            return self._reply(request, 401, {"message": "Bad credentials"})
        prefix = f"/api/v3/repos/{OWNER}/{NAME}/"
        rest = url.path[len(prefix) :] if url.path.startswith(prefix) else ""
        if rest.startswith("commits/"):
            ref = unquote(rest[len("commits/") :])
            sha = self.refs.get(ref) or (ref if ref in self.commits else None)
            if sha is not None:
                commit = self.commits[sha]
                return self._reply(
                    request,
                    200,
                    {
                        "sha": sha,
                        "commit": {
                            "tree": {"sha": commit["tree"]},
                            "message": commit["message"],
                            "committer": {"date": commit["date"]},
                        },
                    },
                )
        elif rest.startswith("git/trees/") and rest[len("git/trees/") :] in self.trees:
            oid = rest[len("git/trees/") :]
            if parse_qs(url.query).get("recursive") == ["1"]:
                return self._reply(
                    request,
                    200,
                    {"sha": oid, "tree": self._walk(oid) + self.extra_entries, "truncated": self.truncated},
                )
            return self._reply(request, 200, {"sha": oid, "tree": self.trees[oid], "truncated": False})
        elif rest.startswith("git/blobs/") and rest[len("git/blobs/") :] in self.blobs:
            oid = rest[len("git/blobs/") :]
            data = self.blobs[oid]
            return self._reply(
                request,
                200,
                {"sha": oid, "size": len(data), "encoding": "base64", "content": base64.encodebytes(data).decode()},
            )
        return self._reply(request, 404, {"message": "Not Found"})

    @staticmethod
    def _reply(request, status: int, body: dict, headers: dict | None = None) -> requests.Response:
        resp = requests.Response()
        resp.status_code = status
        resp._content = json.dumps(body).encode()
        resp.headers.update({"Content-Type": "application/json", **(headers or {})})
        resp.url = request.url
        resp.request = request
        resp.encoding = "utf-8"
        return resp

    def close(self) -> None:
        pass


class _Settings:
    """The ``site_settings`` pair the service reads and writes."""

    def __init__(self) -> None:
        self.values: dict[str, str] = {}

    def get_setting(self, key: str, default: str | None = None) -> str | None:
        return self.values.get(key, default)

    def set_setting(self, key: str, value: str) -> None:
        self.values[key] = value


def _point(settings: _Settings, **source: str) -> None:
    settings.set_setting(
        SETTING_KEY,
        json.dumps(
            {
                "repo_url": REPO_URL,
                "ref": "master",
                "path": "dc",
                "token_secret_ref": TOKEN_SECRET,
                **source,
            }
        ),
    )


def _service(tmp_path: Path, fake: FakeGitHub, *, configured: bool = True) -> tuple[DCSourceService, _Settings]:
    settings = _Settings()
    service = DCSourceService(
        lambda: settings, {TOKEN_SECRET: TOKEN}.get, tmp_path / "dc-source", client_factory=fake.client_factory
    )
    if configured:
        _point(settings)
    return service, settings


def _instances(repo_root: Path, dc: str) -> list[str]:
    return [i["instance_name"] for i in load_compute_for_verify(repo_root, dc)["instances"]]


# ── The mirror ────────────────────────────────────────────────────────


def test_a_sync_mirrors_only_the_yaml_under_the_path_where_the_existing_readers_look(tmp_path):
    fake = FakeGitHub()
    head = fake.push(REPO_FILES, message="Add LHR15")
    service, _settings = _service(tmp_path, fake)

    snapshot = service.snapshot(max_age=0)

    assert (snapshot.commit, snapshot.commit_message, snapshot.stale) == (head, "Add LHR15", False)
    assert sorted(snapshot.files) == MIRRORED
    assert snapshot.dc_names() == ["lhr15", "maa11"]
    on_disk = sorted(p.relative_to(snapshot.dc_root).as_posix() for p in snapshot.dc_root.rglob("*") if p.is_file())
    assert on_disk == MIRRORED
    assert _instances(snapshot.repo_root, "LHR15") == ["NS101", "NS102"]


def test_the_token_only_travels_in_the_authorization_header_over_verified_tls(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    fake = FakeGitHub()
    fake.push(REPO_FILES)
    service, settings = _service(tmp_path, fake)

    service.snapshot(max_age=0)

    assert fake.calls
    for call in fake.calls:
        assert call["host"] == HOST and call["url"].startswith("https://")
        assert call["authorization"] == f"Bearer {TOKEN}"
        assert TOKEN not in call["url"]
        assert call["verify"] not in (False, None, "")
        assert call["timeout"]
    written = [p.read_bytes() for p in (tmp_path / "dc-source").rglob("*") if p.is_file()]
    assert written and not [data for data in written if TOKEN.encode() in data]
    assert TOKEN not in json.dumps(settings.values)
    assert TOKEN not in json.dumps(service.status())
    assert TOKEN not in caplog.text


def test_an_unchanged_head_costs_one_request_and_a_new_commit_downloads_only_what_changed(tmp_path):
    fake = FakeGitHub()
    fake.push(REPO_FILES)
    service, _settings = _service(tmp_path, fake)
    first = service.snapshot(max_age=0)

    fake.calls.clear()
    assert service.snapshot(max_age=0).commit == first.commit
    assert fake.paths() == ["commits/master"]

    fake.calls.clear()
    head = fake.push({**REPO_FILES, "dc/lhr15/compute.yaml": _compute("NS101", "NS102", "NS103")}, message="Add NS103")
    after = service.snapshot(max_age=0)

    assert (after.commit, after.commit_message) == (head, "Add NS103")
    assert len([p for p in fake.paths() if p.startswith("git/blobs/")]) == 1
    assert after.files["maa11/compute.yaml"] == first.files["maa11/compute.yaml"]
    assert _instances(after.repo_root, "lhr15") == ["NS101", "NS102", "NS103"]
    assert _instances(after.repo_root, "maa11") == ["NS101"]
    # A verify run that started on the previous commit still reads it.
    assert _instances(first.repo_root, "lhr15") == ["NS101", "NS102"]


def test_a_failed_check_keeps_the_last_snapshot_in_use_marked_stale_and_is_not_retried_by_every_reader(tmp_path):
    fake = FakeGitHub()
    fake.push(REPO_FILES)
    service, _settings = _service(tmp_path, fake)
    good = service.snapshot(max_age=0)
    fake.answer = (401, {"message": "Bad credentials"}, {})

    stale = service.snapshot(max_age=0)
    fake.calls.clear()
    run_root = service.dc_root_for_run(Path("/local/checkout/dc"))

    assert (stale.commit, stale.dc_root, stale.stale) == (good.commit, good.dc_root, True)
    assert "the token in secret 'ghe-dc-read' was rejected (401): Bad credentials" in stale.error
    assert run_root == good.dc_root
    assert fake.calls == []

    fake.answer = None
    healed = service.snapshot(max_age=0)
    assert (healed.stale, healed.error) == (False, None)


def test_with_nothing_synced_a_failure_is_an_error_rather_than_an_empty_dc_root(tmp_path):
    fake = FakeGitHub()
    fake.push(REPO_FILES)
    fake.answer = (404, {"message": "Not Found"}, {})
    service, _settings = _service(tmp_path, fake)

    with pytest.raises(DCSourceError, match=r"\(404\)"):
        service.snapshot(max_age=0)
    with pytest.raises(DCSourceError, match=r"\(404\)"):
        service.dc_root_for_run(Path("/local/checkout/dc"))
    assert service.current() is None


def test_without_a_source_the_local_dc_root_is_used_and_github_is_never_called(tmp_path):
    fake = FakeGitHub()
    service, _settings = _service(tmp_path, fake, configured=False)

    assert service.snapshot(max_age=0) is None
    assert service.dc_root_for_run(Path("/local/checkout/dc")) == Path("/local/checkout/dc")
    assert service.status()["configured"] is False
    assert fake.calls == []


@pytest.mark.parametrize(
    ("status", "headers", "expected"),
    [
        (401, {}, "the token in secret 'ghe-dc-read' was rejected (401)"),
        (403, {"X-RateLimit-Remaining": "0"}, "rate limit is used up (403)"),
        (403, {}, "may not read example-org/infoblox-dc-config (403)"),
        (404, {}, "or the token cannot see the repository (404)"),
        (301, {"Location": "https://elsewhere.example.test/api/v3/repos/o/r/commits/master"}, "redirect (301)"),
        (502, {}, "GitHub answered HTTP 502"),
    ],
)
def test_github_errors_read_plainly_and_redirects_are_not_followed(tmp_path, status, headers, expected):
    fake = FakeGitHub()
    fake.push(REPO_FILES)
    fake.answer = (status, {"message": "server says no"}, headers)
    service, _settings = _service(tmp_path, fake)

    with pytest.raises(DCSourceError) as raised:
        service.snapshot(max_age=0)

    assert expected in str(raised.value) and str(raised.value).endswith(": server says no")
    assert TOKEN not in str(raised.value)
    assert {call["host"] for call in fake.calls} == {HOST}


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (
            requests.exceptions.SSLError("certificate verify failed"),
            "TLS verification failed for ghe.example.test: its certificate is not trusted here",
        ),
        (requests.exceptions.ConnectTimeout("slow"), "ghe.example.test did not answer within 15s"),
        (requests.exceptions.ConnectionError("refused"), "cannot reach ghe.example.test (ConnectionError)"),
    ],
)
def test_network_failures_name_the_host_and_nothing_else(tmp_path, error, expected):
    fake = FakeGitHub()
    fake.push(REPO_FILES)
    fake.error = error
    service, _settings = _service(tmp_path, fake)

    with pytest.raises(DCSourceError) as raised:
        service.snapshot(max_age=0)

    assert str(raised.value) == expected


def test_entries_that_are_not_plain_yaml_files_inside_the_path_are_skipped_and_reported(tmp_path):
    fake = FakeGitHub()
    fake.push(REPO_FILES)
    planted = b"owned: true\n"
    oid = fake.blob_id(planted)
    fake.extra_entries = [
        {"path": "../../escape.yaml", "mode": "100644", "type": "blob", "sha": oid, "size": len(planted)},
        {"path": "lhr15/../../../escape.yaml", "mode": "100644", "type": "blob", "sha": oid, "size": len(planted)},
        {"path": "/etc/escape.yaml", "mode": "100644", "type": "blob", "sha": oid, "size": len(planted)},
        {"path": "lhr15/link.yaml", "mode": "120000", "type": "blob", "sha": oid, "size": len(planted)},
        {"path": "vendored.yaml", "mode": "160000", "type": "commit", "sha": oid},
        {"path": "lhr15/huge.yaml", "mode": "100644", "type": "blob", "sha": oid, "size": 3 * 1024 * 1024},
    ]
    service, _settings = _service(tmp_path, fake)

    snapshot = service.snapshot(max_age=0)

    assert sorted(snapshot.files) == MIRRORED
    assert sorted(snapshot.skipped) == [
        "../../escape.yaml: unsupported file name",
        "/etc/escape.yaml: unsupported file name",
        "lhr15/../../../escape.yaml: unsupported file name",
        "lhr15/huge.yaml: larger than 2 MiB",
        "lhr15/link.yaml: not a regular file",
    ]
    assert not list(tmp_path.rglob("escape.yaml"))
    assert not list(tmp_path.rglob("link.yaml"))


def test_the_writer_refuses_a_path_outside_the_snapshot_and_leaves_nothing_half_written(tmp_path):
    mirror = _SnapshotDir(tmp_path / "dc-source")
    key = "a" * 40 + "-dc"

    with pytest.raises(DCSourceError, match="refusing to write outside the snapshot"):
        mirror.install(key, {"lhr15/compute.yaml": b"instances: []\n", "../../escape.yaml": b"x"})

    assert not list(tmp_path.rglob("escape.yaml"))
    assert not mirror.has(key)
    assert list((tmp_path / "dc-source" / "snapshots").iterdir()) == []


def test_a_truncated_listing_or_a_blob_that_disagrees_with_the_tree_installs_nothing(tmp_path):
    fake = FakeGitHub()
    fake.push(REPO_FILES)
    fake.truncated = True
    service, _settings = _service(tmp_path, fake)

    with pytest.raises(DCSourceError, match="more entries than the GitHub tree API returns"):
        service.snapshot(max_age=0)

    fake.truncated = False
    fake.blobs[fake.blob_id(REPO_FILES["dc/lhr15/compute.yaml"].encode())] = b"instances: []\n"
    with pytest.raises(DCSourceError, match="lhr15/compute.yaml: blob size does not match the tree"):
        service.snapshot(max_age=0)
    assert service.current() is None
    assert not list((tmp_path / "dc-source").rglob("*.yaml"))


def test_a_changed_source_never_serves_the_previous_sources_files(tmp_path):
    fake = FakeGitHub()
    fake.push({**REPO_FILES, "inventory/dc/lhr15/compute.yaml": _compute("NS201")})
    fake.push({**REPO_FILES, "dc/lhr15/compute.yaml": _compute("NS301")}, ref="release")
    service, settings = _service(tmp_path, fake)
    service.snapshot(max_age=0)

    # A ref change keeps the path, so only the identity check keeps the master snapshot out.
    for change, instances in (({"ref": "release"}, ["NS301"]), ({"path": "inventory/dc"}, ["NS201"])):
        _point(settings, **change)
        assert service.current() is None, change
        with pytest.raises(DCSourceError, match="has not been synced yet"):
            service.snapshot(max_age=None)
        moved = service.snapshot(max_age=0)
        assert _instances(moved.repo_root, "lhr15") == instances, change


def test_a_new_source_is_saved_only_after_a_sync_from_it_succeeds(tmp_path):
    fake = FakeGitHub()
    fake.push(REPO_FILES)
    service, settings = _service(tmp_path, fake)
    good = service.snapshot(max_age=0)
    before = dict(settings.values)

    with pytest.raises(DCSourceError, match=r"\(404\)"):
        service.replace_config({"repo_url": f"https://{HOST}/{OWNER}/no-such-repo", "token_secret_ref": TOKEN_SECRET})
    with pytest.raises(DCSourceError, match="secret 'nobody' is missing, empty, or cannot be decrypted"):
        service.replace_config({"repo_url": REPO_URL, "token_secret_ref": "nobody"})
    assert settings.values == before
    assert service.current() == good

    fake.push(REPO_FILES, ref="release", message="Cut release")
    moved = service.replace_config(
        {"repo_url": f"git@{HOST}:{OWNER}/{NAME}.git", "ref": "release", "token_secret_ref": TOKEN_SECRET}
    )
    saved = json.loads(settings.values[SETTING_KEY])
    assert (saved["repo_url"], saved["ref"], saved["path"]) == (REPO_URL, "release", "dc")
    assert moved.commit == fake.refs["release"] and service.current() == moved


def test_a_failed_settings_write_puts_the_mirror_back_as_it_was(tmp_path):
    fake = FakeGitHub()
    fake.push(REPO_FILES)
    fake.push(REPO_FILES, ref="release")
    service, settings = _service(tmp_path, fake)
    good = service.snapshot(max_age=0)
    state_before = json.loads((tmp_path / "dc-source" / "state.json").read_text())

    def locked(key: str, value: str) -> None:
        raise RuntimeError("database is locked")

    settings.set_setting = locked
    with pytest.raises(RuntimeError):
        service.replace_config({"repo_url": REPO_URL, "ref": "release", "token_secret_ref": TOKEN_SECRET})

    assert json.loads((tmp_path / "dc-source" / "state.json").read_text()) == state_before
    assert service.current() == good


def test_old_snapshots_are_pruned_and_the_one_in_use_is_kept(tmp_path):
    fake = FakeGitHub()
    service, _settings = _service(tmp_path, fake)
    for n in range(1, 9):
        fake.push({**REPO_FILES, "dc/lhr15/compute.yaml": _compute(*[f"NS{100 + i}" for i in range(n)])})
        latest = service.snapshot(max_age=0)

    installed = list((tmp_path / "dc-source" / "snapshots").iterdir())
    assert len(installed) == 5
    assert latest.dc_root.parent in installed
    assert len(_instances(latest.repo_root, "lhr15")) == 8


def test_a_broken_compute_yaml_is_reported_with_its_line(tmp_path):
    fake = FakeGitHub()
    fake.push({**REPO_FILES, "dc/maa11/compute.yaml": "instances:\n  - instance_name: NS101\n  bad: [\n"})
    service, _settings = _service(tmp_path, fake)

    snapshot = service.snapshot(max_age=0)

    assert list(snapshot.yaml_errors) == ["maa11/compute.yaml"]
    assert snapshot.yaml_errors["maa11/compute.yaml"].startswith("not valid YAML (line ")


# ── Configuration ─────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "url",
    [
        "https://ghe.example.test/example-org/infoblox-dc-config",
        "https://ghe.example.test/example-org/infoblox-dc-config.git",
        "git@ghe.example.test:example-org/infoblox-dc-config.git",
        "ssh://git@ghe.example.test/example-org/infoblox-dc-config.git",
    ],
)
def test_the_usual_clone_addresses_all_mean_the_same_repository(url):
    repo = parse_repo_url(url)

    assert (repo.host, repo.owner, repo.name) == ("ghe.example.test", "example-org", "infoblox-dc-config")
    assert repo.api_base == "https://ghe.example.test/api/v3"
    assert parse_repo_url("https://github.com/o/r").api_base == "https://api.github.com"


def test_anything_else_is_refused_without_repeating_what_was_pasted():
    pasted = secrets.token_hex(12)
    for url in (
        f"https://oauth2:{pasted}@{HOST}/{OWNER}/{NAME}.git",
        f"https://{pasted}@{HOST}/{OWNER}/{NAME}",
        f"https://{HOST}/{OWNER}/{NAME}?access_token={pasted}",
        f"http://{HOST}/{OWNER}/{NAME}",
        f"https://{HOST}/{OWNER}/{NAME}/tree/master",
        f"https://{HOST}/../{NAME}",
        f"ftp://{HOST}/{OWNER}/{NAME}",
        "",
    ):
        with pytest.raises(DCSourceError) as raised:
            parse_repo_url(url)
        assert pasted not in str(raised.value), url


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("ref", "../master"),
        ("ref", "-delete"),
        ("ref", "a..b"),
        ("ref", "main.lock"),
        ("ref", "a//b"),
        ("path", "../dc"),
        ("path", "dc/../.."),
        ("path", "dc/./x"),
        ("path", "d c"),
    ],
)
def test_ref_and_path_must_stay_inside_the_repository(field, value):
    with pytest.raises(DCSourceError):
        DCSourceConfig.parse({"repo_url": REPO_URL, "token_secret_ref": TOKEN_SECRET, field: value})


# ── The portal ────────────────────────────────────────────────────────

VERIFY_YAML = """\
defaults:
  dc_root: {missing}
dcs:
  lhr15:
    roles:
      ns:
        features: [ns_health]
  maa11:
    roles:
      ns:
        features: [ns_health]
  lab01:
    roles:
      ns:
        features: [ns_health]
"""

SOURCE = {"repo_url": f"git@{HOST}:{OWNER}/{NAME}.git", "ref": "master", "path": "dc", "token_secret_ref": TOKEN_SECRET}


@contextlib.contextmanager
def _portal(
    tmp_path: Path,
    *,
    saved_source: dict | None = None,
    fake: FakeGitHub | None = None,
    auto_seed: bool = False,
    scheduler: bool = False,
    infoblox: dict | None = None,
):
    verify = tmp_path / "verify.yaml"
    # Like production: verify.yaml names a checkout this host does not have.
    verify.write_text(VERIFY_YAML.format(missing=tmp_path / "no-checkout" / "dc"), encoding="utf-8")
    cfg = DnsEyesConfig.model_validate(
        {
            "verification": {"config": str(verify), "ssh_profiles": str(tmp_path / "ssh_profiles.yaml")},
            "store": {"backend": "sqlite", "sqlite": {"path": str(tmp_path / "portal.db")}},
            "portal": {
                "enabled": True,
                "auto_seed": auto_seed,
                "probe_health_enabled": False,
                "secret_key": secrets.token_hex(24),
                "scheduler": {"enabled": scheduler},
            },
            "auth": {"admin_email": "admin@test.com"},
            **({"infoblox": infoblox} if infoblox is not None else {}),
        }
    )
    store = SQLiteStore(cfg.store.sqlite.path)
    for email, role in (
        ("admin@test.com", UserRole.ADMIN),
        ("operator@test.com", UserRole.OPERATOR),
        ("viewer@test.com", UserRole.VIEWER),
    ):
        store.users.save_user(
            UserRecord(
                email=email,
                display_name=email,
                role=role,
                password_hash=hash_password(PASSWORD),
                auth_source=AuthSource.LOCAL,
            )
        )
    store.secrets.save_secret(SecretRecord(name=TOKEN_SECRET, encrypted_blob=bytes(16)))
    if saved_source is not None:
        store.set_setting(SETTING_KEY, json.dumps(saved_source))
    if fake is None:
        fake = FakeGitHub()
        fake.push(REPO_FILES)
    app = create_app(config=cfg, store_override=store)
    app.state.dc_source.resolve_secret = {TOKEN_SECRET: TOKEN}.get
    app.state.dc_source.client_factory = fake.client_factory
    try:
        with TestClient(app) as client:
            for thread in threading.enumerate():
                if thread.name == "dc-source-sync":
                    thread.join(timeout=10)
            yield client, store, fake
    finally:
        store.close()


def _as(client: TestClient, email: str) -> dict[str, str]:
    resp = client.post("/api/auth/login", json={"email": email, "password": PASSWORD})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _states(client: TestClient, headers: dict[str, str]) -> dict[str, str]:
    return {d["dc_name"]: d["state"] for d in client.get("/api/dc-source", headers=headers).json()["dcs"]}


def _hostnames(store: SQLiteStore, dc: str) -> list[str]:
    return sorted(i.hostname for role in store.dcs.get_dc(dc).roles.values() for i in role.instances)


def test_the_api_is_registered_under_data_centers():
    for path, method, level in (
        ("/api/dc-source", "GET", AccessLevel.READONLY),
        ("/api/dc-source", "PUT", AccessLevel.ADMIN),
        ("/api/dc-source", "DELETE", AccessLevel.ADMIN),
        ("/api/dc-source/sync", "POST", AccessLevel.ADMIN),
        ("/api/dc-source/secret-refs", "GET", AccessLevel.READONLY),
    ):
        requirement = resolve_api_requirement(path, method)
        assert (requirement.modules, requirement.level) == ((Module.DATACENTERS,), level), (path, method)


def test_an_operator_may_sync_and_refresh_but_only_a_secrets_admin_may_change_where_the_token_goes(tmp_path):
    with _portal(tmp_path) as (client, store, fake):
        admin, operator, viewer = (_as(client, f"{who}@test.com") for who in ("admin", "operator", "viewer"))

        refused = [
            client.put("/api/dc-source", headers=operator, json=SOURCE),
            client.delete("/api/dc-source", headers=operator),
            client.get("/api/dc-source/secret-refs", headers=operator),
            client.post("/api/dc-source/sync", headers=viewer),
            client.put("/api/dc-source", headers=viewer, json=SOURCE),
        ]
        viewer_status = client.get("/api/dc-source", headers=viewer)
        operator_status = client.get("/api/dc-source", headers=operator)
        untouched = (store.get_setting(SETTING_KEY), list(fake.calls))
        saved = client.put("/api/dc-source", headers=admin, json=SOURCE)
        synced = client.post("/api/dc-source/sync", headers=operator)
        refreshed = client.post("/api/dcs/lhr15/import", headers=operator)

    assert [r.status_code for r in refused] == [403, 403, 403, 403, 403]
    assert "admin on secrets" in refused[0].json()["detail"]
    assert viewer_status.status_code == 200 and operator_status.json()["can_edit"] is False
    assert untouched == (None, [])
    assert saved.status_code == 200, saved.text
    assert saved.json()["can_edit"] is True
    assert synced.status_code == 200, synced.text
    assert refreshed.status_code == 200, refreshed.text


def test_sso_roles_need_secrets_admin_on_top_of_datacenters_admin(tmp_path):
    with _portal(tmp_path) as (client, store, _fake):
        for role_id, permissions in (
            ("dc-admins", {Module.DATACENTERS: AccessLevel.ADMIN}),
            ("dc-and-secret-admins", {Module.DATACENTERS: AccessLevel.ADMIN, Module.SECRETS: AccessLevel.ADMIN}),
        ):
            store.roles.save_role(
                AccessRole(role_id=role_id, name=role_id, permissions=permissions, sso_groups=[role_id])
            )
            store.users.save_user(
                UserRecord(
                    email=f"{role_id}@test.com",
                    display_name=role_id,
                    role=UserRole.VIEWER,
                    password_hash=hash_password(PASSWORD),
                    auth_source=AuthSource.SSO,
                    sso_groups=[role_id],
                )
            )
        dc_only, both = _as(client, "dc-admins@test.com"), _as(client, "dc-and-secret-admins@test.com")

        refused = client.put("/api/dc-source", headers=dc_only, json=SOURCE)
        names_refused = client.get("/api/dc-source/secret-refs", headers=dc_only)
        names = client.get("/api/dc-source/secret-refs", headers=both)
        saved = client.put("/api/dc-source", headers=both, json=SOURCE)

    assert (refused.status_code, names_refused.status_code) == (403, 403)
    assert names.json() == {"names": [TOKEN_SECRET]}
    assert saved.status_code == 200, saved.text


def test_a_pasted_credential_or_an_unknown_secret_is_refused_before_github_is_called(tmp_path):
    pasted = secrets.token_hex(12)
    with _portal(tmp_path) as (client, store, fake):
        admin = _as(client, "admin@test.com")
        with_credential = client.put(
            "/api/dc-source",
            headers=admin,
            json={**SOURCE, "repo_url": f"https://oauth2:{pasted}@{HOST}/{OWNER}/{NAME}.git"},
        )
        unknown_secret = client.put("/api/dc-source", headers=admin, json={**SOURCE, "token_secret_ref": "nope"})
        saved, calls = store.get_setting(SETTING_KEY), list(fake.calls)

    assert with_credential.status_code == 400 and pasted not in with_credential.text
    assert unknown_secret.status_code == 400
    assert unknown_secret.json()["detail"] == "No secret named 'nope' in the Secret Store"
    assert (saved, calls) == (None, [])


def test_a_source_that_cannot_be_synced_is_not_saved(tmp_path):
    with _portal(tmp_path) as (client, store, fake):
        admin = _as(client, "admin@test.com")
        fake.answer = (403, {"message": "Resource not accessible by personal access token"}, {})
        refused = client.put("/api/dc-source", headers=admin, json=SOURCE)
        status = client.get("/api/dc-source", headers=admin).json()
        saved = store.get_setting(SETTING_KEY)

    assert refused.status_code == 502
    assert refused.json()["detail"] == (
        "Not saved: the token in secret 'ghe-dc-read' may not read example-org/infoblox-dc-config (403): "
        "Resource not accessible by personal access token"
    )
    assert status["configured"] is False and saved is None


def test_refresh_reads_the_repository_and_each_dc_shows_whether_it_is_behind(tmp_path):
    with _portal(tmp_path) as (client, store, fake):
        admin = _as(client, "admin@test.com")
        saved = client.put("/api/dc-source", headers=admin, json=SOURCE).json()
        first = client.post("/api/dcs/lhr15/import", headers=admin).json()
        hosts_first = _hostnames(store, "lhr15")
        after_first = _states(client, admin)

        files = dict(REPO_FILES)
        files["dc/maa11/compute.yaml"] = _compute("NS101", "NS102", net=2)
        fake.push(files, message="Grow MAA11")
        client.post("/api/dc-source/sync", headers=admin)
        after_other_dc = _states(client, admin)

        files["dc/lhr15/compute.yaml"] = _compute("NS101", "NS102", "NS103")
        head = fake.push(files, message="Add NS103 to LHR15")
        synced = client.post("/api/dc-source/sync", headers=admin).json()
        after_change = _states(client, admin)
        hosts_before_refresh = _hostnames(store, "lhr15")

        second = client.post("/api/dcs/lhr15/import", headers=admin).json()
        after_refresh = _states(client, admin)
        status = client.get("/api/dc-source", headers=admin)

    assert saved["changes"]["from"] is None and saved["changes"]["added"] == MIRRORED
    assert saved["config"]["repo_url"] == REPO_URL and saved["config"]["token_secret_ref"] == TOKEN_SECRET
    assert (first["instances"], first["warnings"]) == (2, [])
    assert first["source"]["file"] == "dc/lhr15/compute.yaml"
    assert hosts_first == ["NS101", "NS102"]
    assert after_first == {"lhr15": "current"}
    assert after_other_dc == {"lhr15": "current"}
    assert synced["changes"]["to"] == head and synced["changes"]["changed"] == ["lhr15/compute.yaml"]
    assert after_change == {"lhr15": "behind"}
    assert hosts_before_refresh == ["NS101", "NS102"]
    assert (second["instances"], second["source"]["commit"]) == (3, head)
    assert after_refresh == {"lhr15": "current"}
    assert status.json()["snapshot"]["commit_message"] == "Add NS103 to LHR15"
    assert status.json()["not_in_verify"] == []
    assert TOKEN not in status.text


def test_a_dc_the_repository_has_no_file_for_is_refreshed_with_a_warning(tmp_path):
    with _portal(tmp_path) as (client, _store, _fake):
        admin = _as(client, "admin@test.com")
        client.put("/api/dc-source", headers=admin, json=SOURCE)
        refreshed = client.post("/api/dcs/lab01/import", headers=admin).json()
        states = _states(client, admin)

    assert refreshed["instances"] == 0
    [warning] = refreshed["warnings"]
    assert warning.startswith("dc/lab01/compute.yaml is not in ghe.example.test/example-org/infoblox-dc-config at ")
    assert states == {"lab01": "missing"}


def test_refresh_with_nothing_synced_is_a_502_and_leaves_the_dc_alone(tmp_path):
    fake = FakeGitHub()
    fake.push(REPO_FILES)
    fake.answer = (503, {"message": "maintenance"}, {})
    with _portal(tmp_path, saved_source={**SOURCE, "repo_url": REPO_URL}, fake=fake) as (client, store, _fake):
        admin = _as(client, "admin@test.com")
        refreshed = client.post("/api/dcs/lhr15/import", headers=admin)
        probes = client.post("/api/probes/import", headers=admin, json={"import_type": "infoblox"})
        reseed = client.post("/api/config/reseed", headers=admin)
        dc = store.dcs.get_dc("lhr15")

    assert refreshed.status_code == 502
    assert refreshed.json()["detail"] == "DC source unavailable: GitHub answered HTTP 503: maintenance"
    assert (probes.status_code, reseed.status_code) == (502, 502)
    assert dc is None


def test_refresh_during_an_outage_uses_the_last_snapshot_and_says_so(tmp_path):
    with _portal(tmp_path) as (client, _store, fake):
        admin = _as(client, "admin@test.com")
        installed = client.put("/api/dc-source", headers=admin, json=SOURCE).json()["snapshot"]
        fake.answer = (502, {"message": "Bad gateway"}, {})
        refreshed = client.post("/api/dcs/lhr15/import", headers=admin).json()
        sync = client.post("/api/dc-source/sync", headers=admin)

    assert (refreshed["instances"], refreshed["source"]["commit"]) == (2, installed["commit"])
    [warning] = refreshed["warnings"]
    assert warning.startswith(
        f"The remote check failed (GitHub answered HTTP 502: Bad gateway); used {installed['short']}"
    )
    assert sync.status_code == 502
    assert sync.json()["detail"].endswith(f"still using {installed['short']} from {installed['synced_at']}")


def test_a_broken_compute_yaml_stops_the_refresh_and_names_the_commit(tmp_path):
    with _portal(tmp_path) as (client, store, fake):
        admin = _as(client, "admin@test.com")
        fake.push({**REPO_FILES, "dc/lhr15/compute.yaml": "instances: [\n"})
        short = client.put("/api/dc-source", headers=admin, json=SOURCE).json()["snapshot"]["short"]
        refreshed = client.post("/api/dcs/lhr15/import", headers=admin)
        dc = store.dcs.get_dc("lhr15")

    assert refreshed.status_code == 422
    assert refreshed.json()["detail"].startswith(f"dc/lhr15/compute.yaml at {short} is not valid YAML (line ")
    assert refreshed.json()["detail"].endswith("fix it in ghe.example.test/example-org/infoblox-dc-config")
    assert dc is None


def test_probe_import_and_reseed_read_the_snapshot_too(tmp_path):
    with _portal(tmp_path) as (client, store, _fake):
        admin = _as(client, "admin@test.com")
        client.put("/api/dc-source", headers=admin, json=SOURCE)
        probes = client.post("/api/probes/import", headers=admin, json={"import_type": "infoblox"})
        reseed = client.post("/api/config/reseed", headers=admin)
        maa11 = store.dcs.get_dc("maa11")

    assert probes.status_code == 200, probes.text
    assert probes.json()["imported"] == 3
    assert reseed.status_code == 200, reseed.text
    assert [i.hostname for role in maa11.roles.values() for i in role.instances] == ["NS101"]
    assert maa11.metadata["compute_source"]["kind"] == "git"


def test_a_failing_source_does_not_hold_up_startup_and_its_error_is_shown(tmp_path):
    fake = FakeGitHub()
    fake.push(REPO_FILES)
    fake.answer = (401, {"message": "Bad credentials"}, {})
    with _portal(tmp_path, saved_source={**SOURCE, "repo_url": REPO_URL}, fake=fake) as (client, _store, _fake):
        status = client.get("/api/dc-source", headers=_as(client, "viewer@test.com")).json()

    assert status["configured"] is True and status["snapshot"] is None
    assert status["check"]["ok"] is False
    assert status["check"]["error"] == "the token in secret 'ghe-dc-read' was rejected (401): Bad credentials"


def test_removing_the_source_goes_back_to_the_local_checkout(tmp_path):
    with _portal(tmp_path) as (client, _store, fake):
        admin = _as(client, "admin@test.com")
        client.put("/api/dc-source", headers=admin, json=SOURCE)
        removed = client.delete("/api/dc-source", headers=admin)
        fake.calls.clear()
        status = client.get("/api/dc-source", headers=admin).json()
        refreshed = client.post("/api/dcs/lhr15/import", headers=admin).json()
        sync = client.post("/api/dc-source/sync", headers=admin)

    assert removed.status_code == 200 and status["configured"] is False
    assert refreshed["source"]["kind"] == "local" and refreshed["instances"] == 0
    assert refreshed["warnings"] == [
        "No DC source is configured and the local dc_root was not found, "
        "so instances come only from verify.yaml instance_overrides"
    ]
    assert sync.status_code == 409
    assert fake.calls == []


# ── Verify runs ───────────────────────────────────────────────────────


def test_the_portal_scheduler_and_the_startup_seed_read_the_snapshot(tmp_path):
    (tmp_path / "ssh_profiles.yaml").write_text("{}\n", encoding="utf-8")
    with _portal(tmp_path, scheduler=True) as (client, _store, fake):
        client.put("/api/dc-source", headers=_as(client, "admin@test.com"), json=SOURCE)
        run_root = client.app.state.verify_scheduler._dc_root_provider()

    # A restart onto an empty DC table seeds from the installed snapshot.
    with _portal(tmp_path, auto_seed=True) as (_client, store, _fake):
        seeded = _hostnames(store, "lhr15")

    assert run_root == tmp_path / "dc-source" / "snapshots" / f"{fake.refs['master']}-dc" / "dc"
    assert seeded == ["NS101", "NS102"]


def test_every_verify_run_asks_for_the_dc_root_and_an_unavailable_source_fails_the_run(tmp_path, monkeypatch):
    seen: list[Path | None] = []

    def fake_run(*_args, **kwargs):
        seen.append(kwargs["dc_root_override"])
        return 0, {"status": "success"}, None

    monkeypatch.setattr(runner, "run_verify_matrix_for_dc", fake_run)
    roots = iter([tmp_path / "snapshot-a" / "dc", tmp_path / "snapshot-b" / "dc"])

    def outage() -> Path:
        raise DCSourceError("GitHub answered HTTP 503")

    store = SQLiteStore(tmp_path / "runs.db")
    try:

        def scheduler(provider):
            return VerifyScheduler(
                store,
                verify_config_path=tmp_path / "verify.yaml",
                ssh_profiles_path=tmp_path / "ssh_profiles.yaml",
                scheduler_cfg=SchedulerConfig(),
                dc_root_override=tmp_path / "local" / "dc",
                dc_root_provider=provider,
            )

        following = scheduler(lambda: next(roots))
        results = [following._run_verify_sync("lhr15"), following._run_verify_sync("lhr15")]
        failed = scheduler(outage)._run_verify_sync("lhr15")
    finally:
        store.close()

    assert [code for code, _result, _rows in results] == [0, 0]
    assert seen == [tmp_path / "snapshot-a" / "dc", tmp_path / "snapshot-b" / "dc"]
    assert failed == (2, {"status": "failure", "error": "DC source unavailable: GitHub answered HTTP 503"}, None)
