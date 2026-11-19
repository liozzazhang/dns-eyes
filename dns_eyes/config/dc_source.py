"""Mirror the deployment repo's ``dc/`` tree from GitHub.

``compute.yaml`` is edited in git (``infoblox-dc-config``) and a
production host has no checkout of it.  With a source configured, dns-eyes
copies the YAML files under ``<path>/`` at the branch head into
``<root>/snapshots/<commit>-<path>/dc/`` and points every server-side reader
of ``dc_root`` there.  A snapshot never changes once it is renamed into
place, and ``state.json`` names the one in use, so a reader never sees half
a sync.

The token is looked up by name in the Secret Store for each sync.  It is sent
only in the ``Authorization`` header, only to the configured host, and is
never written to disk, the settings table or the log.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import shutil
import threading
import time
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

import requests
import yaml
from pydantic import BaseModel

log = logging.getLogger(__name__)

SETTING_KEY = "dc_source"

#: How old the last head check may be before a verify run asks the remote again.
RUN_MAX_AGE = 60.0

_KEEP_SNAPSHOTS = 5
_MAX_FILES = 2000
_MAX_FILE_BYTES = 2 * 1024 * 1024
_MAX_TOTAL_BYTES = 32 * 1024 * 1024
_STAGING_PREFIX = ".staging-"
_STAGING_MAX_AGE = 3600.0
_COMPLETE_MARKER = ".complete"
_YAML_SUFFIXES = (".yaml", ".yml")

_NAME_RE = re.compile(r"[A-Za-z0-9_.-]+")
_HOST_RE = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*(?::[0-9]{1,5})?")
_REF_RE = re.compile(r"[A-Za-z0-9._/-]+")
_OBJECT_ID_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_HTTPS_URL = re.compile(r"https://([^/@\s]+)/([^/\s]+)/([^/\s]+?)(?:\.git)?/?")
_SSH_URL = re.compile(r"(?:ssh://)?git@([^/:@\s]+)[:/]([^/\s]+)/([^/\s]+?)(?:\.git)?/?")


class DCSourceError(Exception):
    """A source problem to show an admin.  The message never carries a secret."""


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _age_seconds(stamp: Any) -> float | None:
    try:
        then = datetime.fromisoformat(str(stamp))
    except ValueError:
        return None
    if then.tzinfo is None:
        then = then.replace(tzinfo=UTC)
    return (datetime.now(UTC) - then).total_seconds()


# ── Configuration ─────────────────────────────────────────────────────


@dataclass(frozen=True)
class RepoLocation:
    host: str
    owner: str
    name: str

    @property
    def api_base(self) -> str:
        if self.host == "github.com":
            return "https://api.github.com"
        return f"https://{self.host}/api/v3"

    @property
    def slug(self) -> str:
        return f"{self.host}/{self.owner}/{self.name}"

    @property
    def web_url(self) -> str:
        return f"https://{self.slug}"


def parse_repo_url(url: str) -> RepoLocation:
    """Accept ``https://host/owner/repo`` or the ``git@host:owner/repo.git`` clone form.

    Only the location is kept: the API is always reached over HTTPS.  The
    error does not repeat the input, which may hold a pasted token.
    """
    text = (url or "").strip()
    match = _HTTPS_URL.fullmatch(text) or _SSH_URL.fullmatch(text)
    if match:
        host, owner, name = match.groups()
        if _HOST_RE.fullmatch(host) and all(
            _NAME_RE.fullmatch(part) and part not in (".", "..") for part in (owner, name)
        ):
            return RepoLocation(host.lower(), owner, name)
    raise DCSourceError(
        "repo_url must look like https://<host>/<owner>/<repo> or git@<host>:<owner>/<repo>.git; "
        "credentials do not belong in the URL, they come from the token secret"
    )


def _clean_ref(value: Any) -> str:
    ref = str(value or "").strip() or "master"
    segments = ref.split("/")
    if (
        len(ref) > 200
        or not _REF_RE.fullmatch(ref)
        or ".." in ref
        or ref.startswith("-")
        or ref.endswith(".lock")
        or any(seg in ("", ".") for seg in segments)
    ):
        raise DCSourceError("ref must be a branch, tag or commit id")
    return ref


def _clean_path(value: Any) -> str:
    parts = (str(value or "").strip() or "dc").strip("/").split("/")
    if any(part in ("", ".", "..") or not _NAME_RE.fullmatch(part) for part in parts):
        raise DCSourceError("path must be a directory inside the repository, such as dc")
    return "/".join(parts)


class DCSourceConfig(BaseModel):
    """Where the ``dc/`` tree lives.  ``token_secret_ref`` is a Secret Store name, not a token."""

    repo_url: str
    ref: str = "master"
    path: str = "dc"
    token_secret_ref: str

    @classmethod
    def parse(cls, raw: Any) -> DCSourceConfig:
        if not isinstance(raw, dict):
            raise DCSourceError("the DC source must be an object")
        repo = parse_repo_url(str(raw.get("repo_url") or ""))
        secret = str(raw.get("token_secret_ref") or "").strip()
        if not secret:
            raise DCSourceError("token_secret_ref must name a Secret Store entry that holds a read-only token")
        return cls(
            repo_url=repo.web_url,
            ref=_clean_ref(raw.get("ref")),
            path=_clean_path(raw.get("path")),
            token_secret_ref=secret,
        )

    @property
    def repo(self) -> RepoLocation:
        return parse_repo_url(self.repo_url)

    def identity(self) -> dict[str, str]:
        return {"repo": self.repo.slug, "ref": self.ref, "path": self.path}


# ── GitHub client ─────────────────────────────────────────────────────


class _BearerAuth(requests.auth.AuthBase):
    """Adds the header per request; ``repr`` never shows the token."""

    def __init__(self, token: str) -> None:
        self._token = token

    def __call__(self, request: requests.PreparedRequest) -> requests.PreparedRequest:
        request.headers["Authorization"] = f"Bearer {self._token}"
        return request

    def __repr__(self) -> str:
        return "<bearer token>"


@dataclass(frozen=True)
class HeadCommit:
    sha: str
    tree: str
    date: str
    message: str


@dataclass(frozen=True)
class SourceFile:
    path: str  # relative to the source path, e.g. ``lhr15/compute.yaml``
    blob: str
    size: int


def _github_message(resp: requests.Response) -> str:
    try:
        body = resp.json()
    except ValueError:
        return ""
    message = body.get("message") if isinstance(body, dict) else None
    return " ".join(str(message or "").split())[:200]


def _entry_problem(entry: dict[str, Any], rel: str) -> str | None:
    if entry.get("mode") not in ("100644", "100755"):
        return "not a regular file"
    if any(part in ("", ".", "..") or not _NAME_RE.fullmatch(part) for part in rel.split("/")):
        return "unsupported file name"
    if not _OBJECT_ID_RE.fullmatch(str(entry.get("sha") or "")):
        return "no blob id"
    size = entry.get("size")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        return "no size"
    if size > _MAX_FILE_BYTES:
        return f"larger than {_MAX_FILE_BYTES // (1024 * 1024)} MiB"
    return None


class GitHubRepoClient:
    """The read-only calls a sync needs, against github.com or GitHub Enterprise."""

    def __init__(
        self,
        repo: RepoLocation,
        token: str,
        *,
        secret_name: str,
        timeout: float = 15.0,
        session: requests.Session | None = None,
    ) -> None:
        self._repo = repo
        self._secret_name = secret_name
        self._timeout = timeout
        self._session = session or requests.Session()
        self._session.auth = _BearerAuth(token)
        self._session.headers.update({"Accept": "application/vnd.github+json", "User-Agent": "dns-eyes"})

    def close(self) -> None:
        self._session.close()

    def head(self, ref: str) -> HeadCommit:
        body = self._get(f"commits/{quote(ref, safe='/')}")
        commit = body.get("commit") if isinstance(body.get("commit"), dict) else {}
        tree = commit.get("tree") if isinstance(commit.get("tree"), dict) else {}
        sha, tree_sha = str(body.get("sha") or ""), str(tree.get("sha") or "")
        if not (_OBJECT_ID_RE.fullmatch(sha) and _OBJECT_ID_RE.fullmatch(tree_sha)):
            raise DCSourceError(f"GitHub did not return a commit for ref {ref!r}")
        committer = commit.get("committer") if isinstance(commit.get("committer"), dict) else {}
        lines = str(commit.get("message") or "").strip().splitlines()
        return HeadCommit(sha, tree_sha, str(committer.get("date") or ""), lines[0][:200] if lines else "")

    def files(self, tree: str, path: str) -> tuple[list[SourceFile], list[str]]:
        """YAML files under *path* at *tree*, and the ones left out with the reason."""
        for part in path.split("/"):
            listing = self._get(f"git/trees/{tree}")
            entry = next(
                (
                    e
                    for e in listing.get("tree") or []
                    if isinstance(e, dict) and e.get("path") == part and e.get("type") == "tree"
                ),
                None,
            )
            if entry is None or not _OBJECT_ID_RE.fullmatch(str(entry.get("sha") or "")):
                raise DCSourceError(f"{path}/ is not a directory at this commit")
            tree = str(entry["sha"])
        listing = self._get(f"git/trees/{tree}", params={"recursive": "1"})
        if listing.get("truncated"):
            raise DCSourceError(f"{path}/ has more entries than the GitHub tree API returns at once")

        files: list[SourceFile] = []
        skipped: list[str] = []
        for entry in listing.get("tree") or []:
            if not isinstance(entry, dict) or entry.get("type") != "blob":
                continue
            rel = str(entry.get("path") or "")
            if not rel.endswith(_YAML_SUFFIXES):
                continue
            problem = _entry_problem(entry, rel)
            if problem:
                skipped.append(f"{rel}: {problem}")
                continue
            files.append(SourceFile(rel, str(entry["sha"]), int(entry["size"])))
        if len(files) > _MAX_FILES:
            raise DCSourceError(f"{path}/ holds {len(files)} YAML files; the limit is {_MAX_FILES}")
        if sum(f.size for f in files) > _MAX_TOTAL_BYTES:
            raise DCSourceError(f"{path}/ holds more than {_MAX_TOTAL_BYTES // (1024 * 1024)} MiB of YAML")
        return files, skipped

    def blob(self, item: SourceFile) -> bytes:
        body = self._get(f"git/blobs/{item.blob}")
        if body.get("encoding") != "base64":
            raise DCSourceError(f"{item.path}: unexpected blob encoding")
        try:
            data = base64.b64decode(str(body.get("content") or ""))
        except ValueError:
            raise DCSourceError(f"{item.path}: blob content is not valid base64") from None
        if len(data) != item.size:
            raise DCSourceError(f"{item.path}: blob size does not match the tree")
        return data

    def _get(self, path: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        url = f"{self._repo.api_base}/repos/{self._repo.owner}/{self._repo.name}/{path}"
        host = self._repo.host
        try:
            # A redirect could lead anywhere; the token goes to the configured host only.
            resp = self._session.get(url, params=params, timeout=self._timeout, allow_redirects=False)
        except requests.exceptions.SSLError:
            raise DCSourceError(f"TLS verification failed for {host}: its certificate is not trusted here") from None
        except requests.exceptions.Timeout:
            raise DCSourceError(f"{host} did not answer within {self._timeout:g}s") from None
        except requests.exceptions.RequestException as exc:
            raise DCSourceError(f"cannot reach {host} ({type(exc).__name__})") from None
        if resp.status_code != 200:
            raise DCSourceError(self._explain(resp))
        try:
            body = resp.json()
        except ValueError:
            raise DCSourceError(f"{host} answered with something other than JSON") from None
        if not isinstance(body, dict):
            raise DCSourceError(f"{host} answered with an unexpected JSON shape")
        return body

    def _explain(self, resp: requests.Response) -> str:
        where = f"{self._repo.owner}/{self._repo.name}"
        status = resp.status_code
        if status == 401:
            text = f"the token in secret {self._secret_name!r} was rejected (401)"
        elif status == 403 and resp.headers.get("X-RateLimit-Remaining") == "0":
            text = "the GitHub API rate limit is used up (403); try again later"
        elif status == 403:
            text = f"the token in secret {self._secret_name!r} may not read {where} (403)"
        elif status == 404:
            text = f"{where}, the ref or the path does not exist, or the token cannot see the repository (404)"
        elif 300 <= status < 400:
            text = f"{where} answered with a redirect ({status}); if the repository moved, update the DC source"
        else:
            text = f"GitHub answered HTTP {status}"
        detail = _github_message(resp)
        return f"{text}: {detail}" if detail else text


def _github_client(cfg: DCSourceConfig, token: str) -> GitHubRepoClient:
    return GitHubRepoClient(cfg.repo, token, secret_name=cfg.token_secret_ref)


# ── Snapshots on disk ─────────────────────────────────────────────────


@dataclass(frozen=True)
class Snapshot:
    """One installed commit of the ``dc/`` tree."""

    dc_root: Path
    repo: str
    ref: str
    path: str
    commit: str
    commit_date: str
    commit_message: str
    synced_at: str
    files: dict[str, dict[str, Any]]
    skipped: list[str] = field(default_factory=list)
    yaml_errors: dict[str, str] = field(default_factory=dict)
    stale: bool = False
    error: str | None = None

    @property
    def repo_root(self) -> Path:
        """Parent of ``dc/``, the form ``load_compute_for_verify`` takes."""
        return self.dc_root.parent

    @property
    def short(self) -> str:
        return self.commit[:12]

    def dc_file(self, dc_name: str) -> dict[str, Any] | None:
        return self.files.get(f"{dc_name.lower()}/compute.yaml")

    def dc_names(self) -> list[str]:
        return sorted(
            rel.split("/", 1)[0] for rel in self.files if rel.count("/") == 1 and rel.endswith("/compute.yaml")
        )

    def provenance(self, dc_name: str) -> dict[str, Any]:
        """What a DC record keeps about the ``compute.yaml`` it was built from."""
        entry = self.dc_file(dc_name)
        return {
            "kind": "git",
            "repo": self.repo,
            "ref": self.ref,
            "commit": self.commit,
            "file": f"{self.path}/{dc_name.lower()}/compute.yaml",
            "blob": entry.get("blob") if entry else None,
            "synced_at": self.synced_at,
        }


def local_provenance(repo_root: Path | None) -> dict[str, Any]:
    """Provenance for a DC refreshed from a checkout rather than a source."""
    return {"kind": "local", "path": str(repo_root) if repo_root is not None else None}


def _snapshot_key(commit: str, path: str) -> str:
    # ``~`` is outside the path charset, so the mapping cannot collide.
    return f"{commit}-{path.replace('/', '~')}"


def _yaml_errors(contents: dict[str, bytes]) -> dict[str, str]:
    problems: dict[str, str] = {}
    for rel, data in contents.items():
        try:
            yaml.safe_load(data)
        except yaml.YAMLError as exc:
            mark = getattr(exc, "problem_mark", None)
            problems[rel] = f"not valid YAML (line {mark.line + 1})" if mark is not None else "not valid YAML"
    return problems


class _SnapshotDir:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.snapshots = root / "snapshots"
        self.state_file = root / "state.json"

    def read_state(self) -> dict[str, Any]:
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, ValueError):
            log.warning("DC source: %s is unreadable; treating the mirror as empty", self.state_file)
            return {}
        return data if isinstance(data, dict) else {}

    def write_state(self, state: dict[str, Any]) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        tmp = self.root / f".state-{uuid.uuid4().hex}.json"
        tmp.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.state_file)

    def dc_root(self, key: str) -> Path:
        return self.snapshots / key / "dc"

    def has(self, key: str) -> bool:
        return (self.snapshots / key / _COMPLETE_MARKER).is_file()

    def read(self, key: str, rel: str) -> bytes | None:
        try:
            return (self.dc_root(key) / rel).read_bytes()
        except OSError:
            return None

    def install(self, key: str, contents: dict[str, bytes]) -> None:
        if self.has(key):
            return
        self.snapshots.mkdir(parents=True, exist_ok=True)
        final = self.snapshots / key
        staging = self.snapshots / f"{_STAGING_PREFIX}{uuid.uuid4().hex}"
        base = staging / "dc"
        try:
            base.mkdir(parents=True)
            resolved_base = base.resolve()
            for rel, data in contents.items():
                target = base / rel
                if not target.resolve().is_relative_to(resolved_base):
                    raise DCSourceError(f"{rel}: refusing to write outside the snapshot")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            (staging / _COMPLETE_MARKER).write_text(key, encoding="utf-8")
            if self.has(key):
                return
            if final.exists():
                shutil.rmtree(final)
            os.replace(staging, final)
        finally:
            if staging.exists():
                shutil.rmtree(staging, ignore_errors=True)

    def prune(self, keep: str) -> None:
        if not self.snapshots.is_dir():
            return
        installed: list[tuple[float, Path]] = []
        for entry in self.snapshots.iterdir():
            try:
                mtime = entry.stat().st_mtime
            except OSError:
                continue
            if entry.name.startswith(_STAGING_PREFIX):
                if time.time() - mtime > _STAGING_MAX_AGE:
                    shutil.rmtree(entry, ignore_errors=True)
            elif entry.is_dir():
                installed.append((mtime, entry))
        installed.sort(key=lambda item: item[0], reverse=True)
        survivors = {keep, *(entry.name for _, entry in installed[:_KEEP_SNAPSHOTS])}
        for _, entry in installed:
            if entry.name not in survivors:
                shutil.rmtree(entry, ignore_errors=True)


# ── Service ───────────────────────────────────────────────────────────


def _matches(record: Any, identity: dict[str, str]) -> bool:
    return isinstance(record, dict) and all(record.get(k) == v for k, v in identity.items())


def compare_to_snapshot(provenance: Any, snapshot: Snapshot | None, dc_name: str) -> str:
    """How a DC record's instances relate to the snapshot in use.

    ``current`` / ``behind`` / ``missing`` (the snapshot has no ``compute.yaml`` for the DC) /
    ``local`` (refreshed from a checkout) / ``unknown`` (never refreshed from a source).
    """
    if snapshot is None or not isinstance(provenance, dict):
        return "unknown"
    if provenance.get("kind") == "local":
        return "local"
    if provenance.get("kind") != "git":
        return "unknown"
    expected = snapshot.provenance(dc_name)
    if expected["blob"] is None:
        return "missing"
    if provenance.get("repo") != expected["repo"] or provenance.get("file") != expected["file"]:
        return "behind"
    return "current" if provenance.get("blob") == expected["blob"] else "behind"


class DCSourceService:
    """The configured source and the local mirror of it.

    Readers call :meth:`snapshot`; one lock serialises syncs, so concurrent
    readers wait for a running sync instead of starting their own.
    """

    def __init__(
        self,
        get_store: Callable[[], Any],
        resolve_secret: Callable[[str], str | None] | None,
        root: Path,
        *,
        client_factory: Callable[[DCSourceConfig, str], Any] | None = None,
    ) -> None:
        self._get_store = get_store
        self.resolve_secret = resolve_secret
        self.client_factory = client_factory or _github_client
        self._dir = _SnapshotDir(root)
        self._lock = threading.Lock()

    @property
    def root(self) -> Path:
        return self._dir.root

    # ── configuration ──

    def config(self) -> DCSourceConfig | None:
        raw = self._get_store().get_setting(SETTING_KEY)
        if not raw:
            return None
        try:
            return DCSourceConfig.parse(json.loads(raw))
        except (ValueError, DCSourceError):
            log.warning("DC source: the stored setting is unreadable; ignoring it")
            return None

    def replace_config(self, raw: Any) -> Snapshot:
        """Switch to a new source, but only once a sync from it has succeeded."""
        candidate = DCSourceConfig.parse(raw)
        with self._lock:
            state = self._dir.read_state()
            before = json.loads(json.dumps(state))
            snapshot = self._sync_locked(candidate, state, record_failure=False)
            try:
                self._get_store().set_setting(SETTING_KEY, candidate.model_dump_json())
            except Exception:
                self._dir.write_state(before)
                raise
        return snapshot

    def clear_config(self) -> None:
        with self._lock:
            self._get_store().set_setting(SETTING_KEY, "")

    # ── reading ──

    def snapshot(self, *, max_age: float | None) -> Snapshot | None:
        """The snapshot readers should use; ``None`` when no source is configured.

        *max_age* bounds how old the last check of the branch head may be
        before the remote is asked again: ``0`` always asks, ``None`` never
        does.  Failed checks count too, so an unreachable host is not retried
        by every reader.  A failed check keeps serving the installed snapshot,
        marked stale.  Raises :class:`DCSourceError` when a source is
        configured but nothing from it is installed.
        """
        cfg = self.config()
        if cfg is None:
            return None
        with self._lock:
            state = self._dir.read_state()
            if max_age is not None and not self._checked_within(state, cfg, max_age):
                try:
                    return self._sync_locked(cfg, state, record_failure=True)
                except DCSourceError:
                    pass
            current = self._installed(state, cfg)
            if current is None:
                check = self._check(state, cfg) or {}
                raise DCSourceError(check.get("error") or "the DC source has not been synced yet")
            return current

    def current(self) -> Snapshot | None:
        """The installed snapshot for the configured source, without asking the remote."""
        cfg = self.config()
        if cfg is None:
            return None
        return self._installed(self._dir.read_state(), cfg)

    def dc_root_for_run(self, fallback: Path | None) -> Path | None:
        """``dc/`` for a verify run: the snapshot when a source is configured, else *fallback*."""
        snapshot = self.snapshot(max_age=RUN_MAX_AGE)
        if snapshot is None:
            return fallback
        if snapshot.stale:
            log.warning(
                "DC source: verifying against %s; the last remote check failed: %s",
                snapshot.short,
                snapshot.error,
            )
        return snapshot.dc_root

    def refresh_in_background(self) -> None:
        """Bring the mirror up to date without holding up startup."""

        def _run() -> None:
            try:
                self.snapshot(max_age=0)
            except DCSourceError as exc:
                log.warning("DC source: startup sync failed: %s", exc)
            except Exception:
                log.exception("DC source: startup sync crashed")

        threading.Thread(target=_run, name="dc-source-sync", daemon=True).start()

    def status(self, records: Iterable[Any] = (), verify_dcs: Iterable[str] = ()) -> dict[str, Any]:
        """What the DC Sites page shows.  Holds names only, never a secret value."""
        cfg = self.config()
        if cfg is None:
            return {
                "configured": False,
                "config": None,
                "snapshot": None,
                "check": None,
                "dcs": [],
                "not_in_verify": [],
            }
        state = self._dir.read_state()
        snapshot = self._installed(state, cfg)
        check = self._check(state, cfg)
        dcs = []
        for record in records:
            provenance = (getattr(record, "metadata", None) or {}).get("compute_source")
            commit = provenance.get("commit") if isinstance(provenance, dict) else None
            dcs.append(
                {
                    "dc_name": record.dc_name,
                    "state": compare_to_snapshot(provenance, snapshot, record.dc_name),
                    "commit": commit,
                    "short": commit[:12] if isinstance(commit, str) else None,
                }
            )
        verify_names = {name.lower() for name in verify_dcs}
        return {
            "configured": True,
            "config": {**cfg.model_dump(), "repo": cfg.repo.slug},
            "snapshot": None
            if snapshot is None
            else {
                "commit": snapshot.commit,
                "short": snapshot.short,
                "commit_date": snapshot.commit_date,
                "commit_message": snapshot.commit_message,
                "synced_at": snapshot.synced_at,
                "file_count": len(snapshot.files),
                "dc_names": snapshot.dc_names(),
                "skipped": snapshot.skipped,
                "yaml_errors": snapshot.yaml_errors,
                "stale": snapshot.stale,
                "error": snapshot.error,
            },
            "check": None
            if check is None
            else {
                "at": check.get("at"),
                "ok": check.get("ok"),
                "error": check.get("error"),
                "checked_at": check.get("checked_at"),
            },
            "dcs": dcs,
            "not_in_verify": []
            if snapshot is None
            else [name for name in snapshot.dc_names() if name.lower() not in verify_names],
        }

    # ── internals ──

    def _check(self, state: dict[str, Any], cfg: DCSourceConfig) -> dict[str, Any] | None:
        check = state.get("check")
        return check if _matches(check, cfg.identity()) else None

    def _checked_within(self, state: dict[str, Any], cfg: DCSourceConfig, max_age: float) -> bool:
        check = self._check(state, cfg)
        if check is None or max_age <= 0:
            return False
        age = _age_seconds(check.get("at"))
        return age is not None and 0 <= age < max_age

    def _installed(self, state: dict[str, Any], cfg: DCSourceConfig) -> Snapshot | None:
        snap = state.get("snapshot")
        if not _matches(snap, cfg.identity()):
            return None
        commit = str(snap.get("commit") or "")
        key = _snapshot_key(commit, cfg.path)
        if not _OBJECT_ID_RE.fullmatch(commit) or not self._dir.has(key):
            return None
        check = self._check(state, cfg) or {}
        stale = check.get("ok") is False
        error = str(check.get("error") or "") or None
        return Snapshot(
            dc_root=self._dir.dc_root(key),
            repo=cfg.repo.slug,
            ref=cfg.ref,
            path=cfg.path,
            commit=commit,
            commit_date=str(snap.get("commit_date") or ""),
            commit_message=str(snap.get("commit_message") or ""),
            synced_at=str(snap.get("synced_at") or ""),
            files=dict(snap.get("files") or {}),
            skipped=list(snap.get("skipped") or []),
            yaml_errors=dict(snap.get("yaml_errors") or {}),
            stale=stale,
            error=error if stale else None,
        )

    def _token(self, cfg: DCSourceConfig) -> str:
        token = (self.resolve_secret(cfg.token_secret_ref) if self.resolve_secret else None) or ""
        if not token.strip():
            raise DCSourceError(f"secret {cfg.token_secret_ref!r} is missing, empty, or cannot be decrypted")
        return token.strip()

    def _sync_locked(self, cfg: DCSourceConfig, state: dict[str, Any], *, record_failure: bool) -> Snapshot:
        """Install the branch head.  Updates *state* in place and on disk."""
        identity = cfg.identity()
        now = _now()
        try:
            installed = self._fetch(cfg, state, now)
        except DCSourceError as exc:
            log.warning("DC source %s@%s: sync failed: %s", identity["repo"], cfg.ref, exc)
            if record_failure:
                previous = self._check(state, cfg) or {}
                state["check"] = {
                    **identity,
                    "at": now,
                    "ok": False,
                    "error": str(exc),
                    "checked_at": previous.get("checked_at"),
                }
                self._dir.write_state(state)
            raise
        state["snapshot"] = installed
        state["check"] = {**identity, "at": now, "ok": True, "error": None, "checked_at": now}
        self._dir.write_state(state)
        self._dir.prune(keep=_snapshot_key(installed["commit"], cfg.path))
        snapshot = self._installed(state, cfg)
        if snapshot is None:
            raise DCSourceError("the snapshot disappeared right after it was installed")
        return snapshot

    def _fetch(self, cfg: DCSourceConfig, state: dict[str, Any], now: str) -> dict[str, Any]:
        identity = cfg.identity()
        client = self.client_factory(cfg, self._token(cfg))
        try:
            head = client.head(cfg.ref)
            current = state.get("snapshot") if isinstance(state.get("snapshot"), dict) else {}
            key = _snapshot_key(head.sha, cfg.path)
            if _matches(current, identity) and current.get("commit") == head.sha and self._dir.has(key):
                return current

            files, skipped = client.files(head.tree, cfg.path)
            reusable = self._reusable(current)
            contents: dict[str, bytes] = {}
            downloaded = 0
            for item in files:
                data = reusable(item)
                if data is None:
                    data = client.blob(item)
                    downloaded += 1
                contents[item.path] = data
            self._dir.install(key, contents)
        except (OSError, KeyError, TypeError, ValueError) as exc:
            log.warning("DC source %s@%s: sync failed", identity["repo"], cfg.ref, exc_info=True)
            raise DCSourceError(f"sync failed ({type(exc).__name__}); see the server log") from None
        finally:
            close = getattr(client, "close", None)
            if callable(close):
                close()
        log.info(
            "DC source %s@%s: installed %s (%d file(s), %d downloaded)",
            identity["repo"],
            cfg.ref,
            head.sha[:12],
            len(files),
            downloaded,
        )
        return {
            **identity,
            "commit": head.sha,
            "commit_date": head.date,
            "commit_message": head.message,
            "synced_at": now,
            "files": {f.path: {"blob": f.blob, "size": f.size} for f in files},
            "skipped": skipped,
            "yaml_errors": _yaml_errors(contents),
        }

    def _reusable(self, current: dict[str, Any]) -> Callable[[SourceFile], bytes | None]:
        """Files of the installed snapshot, by blob id, so unchanged ones are not downloaded again."""
        commit, path = str(current.get("commit") or ""), str(current.get("path") or "")
        key = _snapshot_key(commit, path)
        known = current.get("files") if isinstance(current.get("files"), dict) else {}
        by_blob = {
            entry.get("blob"): rel for rel, entry in known.items() if isinstance(entry, dict) and entry.get("blob")
        }
        usable = bool(commit and path and self._dir.has(key))

        def _lookup(item: SourceFile) -> bytes | None:
            rel = by_blob.get(item.blob) if usable else None
            data = self._dir.read(key, rel) if rel else None
            return data if data is not None and len(data) == item.size else None

        return _lookup
