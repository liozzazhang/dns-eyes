"""The portal's static files, without the TLS material kept beside them."""

from __future__ import annotations

import os
from pathlib import Path

from fastapi.staticfiles import StaticFiles

#: Inside the portal's static directory but not a static asset: the portal's
#: certificate and its private key are kept there.
HIDDEN = "certs"


class PortalStaticFiles(StaticFiles):
    """Static files that never serve anything inside :data:`HIDDEN`.

    The check is by device and inode, not by name: on a case-insensitive file
    system the directory answers to more than one spelling.
    """

    def __init__(self, *, directory: str | os.PathLike[str]) -> None:
        super().__init__(directory=directory)
        self._root = Path(os.path.realpath(directory))
        self._hidden = self._root / HIDDEN

    def lookup_path(self, path: str) -> tuple[str, os.stat_result | None]:
        full_path, stat_result = super().lookup_path(path)
        if stat_result is not None and self._in_hidden(Path(full_path)):
            return "", None
        return full_path, stat_result

    def _in_hidden(self, path: Path) -> bool:
        try:
            hidden = self._hidden.stat()
        except OSError:
            return False
        for candidate in (path, *path.parents):
            if candidate == self._root:
                return False
            try:
                found = candidate.stat()
            except OSError:
                continue
            if (found.st_dev, found.st_ino) == (hidden.st_dev, hidden.st_ino):
                return True
        return False
