"""Authenticate whole state files against a protected, separate latest tag.

Only the service account may access the sibling trust directory. Keeping the
tag *outside* the data directory detects even a replay of an older valid file.
An interrupted pair of writes is unavailable until recovered, never accepted
as an older or unsigned snapshot.
"""

import os
import secrets
import stat
import tempfile
from functools import lru_cache
from pathlib import Path

from warden.signer.state import authenticate


def directory(data_dir: Path) -> Path:
    data = data_dir.absolute()
    if data.is_symlink() or not data.name:
        raise ValueError("state requires a dedicated, non-symlink data directory")
    return data.parent / f".{data.name}.warden-integrity"


def prepare(data_dir: Path) -> Path:
    from .store import sync_dir

    root = directory(data_dir)
    if not root.exists():
        root.mkdir(mode=0o700, exist_ok=True)
        sync_dir(root.parent)
    _check_dir(root)
    return root


def _check_dir(root):
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("state integrity directory must be private and service-owned")


def fingerprint(path: Path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("state requires regular, unlinked files")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _paths(path):
    root = directory(path.parent)
    return path, root / (path.name + ".tag"), root / "secret.key"


@lru_cache(maxsize=8)
def _verified(paths, versions):
    path, tag, secret = paths
    _check_dir(tag.parent)
    data = path.read_bytes()
    expected = authenticate(secret.read_bytes(), path.name, data)
    if not secrets.compare_digest(tag.read_bytes(), expected):
        raise ValueError(f"{path.name} failed integrity verification")
    if versions != tuple(map(fingerprint, paths)):
        raise ValueError("state changed while verifying")
    return data


def read(path: Path) -> bytes | None:
    paths = _paths(path)
    versions = tuple(map(fingerprint, paths))
    data, tag, key = versions
    if not data and not tag:
        return None
    if not data or not tag or not key:
        raise ValueError(f"{path.name} or its integrity record is missing")
    _check_dir(paths[1].parent)
    return _verified(paths, versions)


def atomic_write(path: Path, data: bytes):
    from .store import sync_dir

    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".warden-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        sync_dir(path.parent)
    finally:
        Path(tmp).unlink(missing_ok=True)


def write(path: Path, data: bytes):
    """Called under the file's writer lock, after authenticating existing state."""
    from .store import locked

    _, tag, secret = _paths(path)
    root = prepare(path.parent)
    with locked(root / ".key.lock"):
        if not fingerprint(secret):
            if any(root.glob("*.tag")):
                raise ValueError("state authentication key is missing")
            atomic_write(secret, secrets.token_bytes(32))
    mac = authenticate(secret.read_bytes(), path.name, data)
    atomic_write(path, data)
    atomic_write(tag, mac)
