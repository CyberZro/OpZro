"""Streaming, immutable SHA-256 storage in a private POSIX filesystem directory."""

import asyncio
import fcntl
import hashlib
import os
import re
import shutil
import stat
import tempfile
from collections.abc import AsyncIterable, Callable
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import IO, Iterator, ParamSpec, TypeVar

_P = ParamSpec("_P")
_T = TypeVar("_T")
_SHA256 = re.compile(r"[0-9a-f]{64}")


class ArtifactTooLarge(ValueError):
    """The streamed artifact exceeded the authoritative receiver limit."""


class ArtifactCapacityExceeded(RuntimeError):
    """The configured storage quota or free-space reserve is unavailable."""


async def _disk(operation: Callable[_P, _T], *args: _P.args, **kwargs: _P.kwargs) -> _T:
    """Let an in-flight file operation finish before cancellation closes its file."""
    worker = asyncio.create_task(asyncio.to_thread(operation, *args, **kwargs))
    try:
        return await asyncio.shield(worker)
    except asyncio.CancelledError:
        while not worker.done():
            try:
                await asyncio.shield(worker)
            except asyncio.CancelledError:
                continue
        worker.result()
        raise


def _sync_directory(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _require_directory(directory: Path) -> None:
    if not stat.S_ISDIR(directory.lstat().st_mode):
        raise NotADirectoryError(f"unsafe storage directory: {directory}")


class ArtifactStore:
    def __init__(
        self, root: Path, *, max_artifact_bytes: int = 8 * 1024 * 1024,
        max_store_bytes: int = 8 * 1024 * 1024 * 1024,
        min_free_bytes: int = 256 * 1024 * 1024,
    ) -> None:
        if max_artifact_bytes <= 0 or max_store_bytes < max_artifact_bytes or min_free_bytes < 0:
            raise ValueError("invalid artifact storage limits")
        self.root = Path(os.path.abspath(root))
        self.objects = self.root / "objects"
        self.max_artifact_bytes = max_artifact_bytes
        self.max_store_bytes = max_store_bytes
        self.min_free_bytes = min_free_bytes
        # Check every existing component without following symlinks. The service
        # controls this tree and never renames or replaces an object once linked.
        for directory in (*reversed(self.objects.parents), self.objects):
            try:
                _require_directory(directory)
            except FileNotFoundError:
                directory.mkdir(mode=0o700, exist_ok=True)
                _require_directory(directory)
                _sync_directory(directory.parent)
        for directory, forbidden_bits in ((self.root, 0o022), (self.objects, 0o077)):
            metadata = directory.lstat()
            if metadata.st_uid != os.geteuid() or metadata.st_mode & forbidden_bits:
                raise PermissionError(f"unsafe storage directory ownership or permissions: {directory}")
        self._quota_lock = self.root / ".artifact-quota.lock"
        try:
            fd = os.open(
                self._quota_lock, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_RDWR, 0o600,
            )
        except FileExistsError:
            pass
        else:
            os.close(fd)
            _sync_directory(self.root)
        self._validate_quota_lock()

    def _validate_quota_lock(self) -> None:
        metadata = self._quota_lock.lstat()
        if (
            not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077
            or metadata.st_uid != os.geteuid() or metadata.st_nlink != 1
        ):
            raise PermissionError("unsafe artifact quota lock")

    @contextmanager
    def _locked_quota(self) -> Iterator[None]:
        self._validate_quota_lock()
        fd = os.open(self._quota_lock, os.O_RDWR | os.O_NOFOLLOW)
        try:
            metadata = os.fstat(fd)
            if (
                not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077
                or metadata.st_uid != os.geteuid() or metadata.st_nlink != 1
            ):
                raise PermissionError("unsafe artifact quota lock")
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def _usage(self) -> tuple[int, int]:
        """Return quota usage and remaining staging reservations under the quota lock."""
        usage = 0
        reserved = 0
        for path in self.objects.iterdir():
            metadata = path.lstat()
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid():
                raise OSError("unsafe artifact storage entry")
            if _SHA256.fullmatch(path.name):
                usage += metadata.st_size
            elif path.name.startswith(".upload-"):
                if metadata.st_size > self.max_artifact_bytes:
                    raise OSError("oversized artifact staging file")
                usage += self.max_artifact_bytes
                reserved += self.max_artifact_bytes - metadata.st_size
            else:
                raise OSError("unexpected artifact storage entry")
        return usage, reserved

    def _require_capacity(self, additional_reservation: int = 0) -> None:
        usage, reserved = self._usage()
        if usage + additional_reservation > self.max_store_bytes:
            raise ArtifactCapacityExceeded("artifact storage quota exceeded")
        free = shutil.disk_usage(self.objects).free
        if free < self.min_free_bytes + reserved + additional_reservation:
            raise ArtifactCapacityExceeded("artifact storage free-space reserve reached")

    def path_for(self, sha256: str) -> Path:
        if not _SHA256.fullmatch(sha256):
            raise ValueError("expected a lowercase SHA-256 digest")
        _require_directory(self.root)
        _require_directory(self.objects)
        path = self.objects / sha256
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            return path
        if not stat.S_ISREG(mode):
            raise OSError("unsafe artifact file type")
        return path

    def exists(self, sha256: str) -> bool:
        path = self.path_for(sha256)
        try:
            return stat.S_ISREG(path.lstat().st_mode)
        except FileNotFoundError:
            return False

    def verified(self, sha256: str) -> bool:
        """Check the bytes before using this artifact as promotion evidence."""
        path = self.path_for(sha256)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return False
        with os.fdopen(fd, "rb") as stored:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("unsafe artifact file type")
            return hashlib.file_digest(stored, "sha256").hexdigest() == sha256

    async def put(self, chunks: AsyncIterable[bytes]) -> tuple[str, bool]:
        digest = hashlib.sha256()
        resources = ExitStack()
        written = 0

        def stage() -> tuple[Path, IO[bytes]]:
            _require_directory(self.root)
            _require_directory(self.objects)
            with self._locked_quota():
                self._require_capacity(self.max_artifact_bytes)
                fd, name = tempfile.mkstemp(dir=self.objects, prefix=".upload-")
            path = Path(name)
            resources.callback(path.unlink, missing_ok=True)
            return path, resources.enter_context(os.fdopen(fd, "wb"))

        try:
            path, file = await _disk(stage)

            def append(chunk: bytes) -> None:
                nonlocal written
                if len(chunk) > self.max_artifact_bytes - written:
                    raise ArtifactTooLarge("artifact exceeds receiver byte limit")
                with self._locked_quota():
                    # Account for every active upload's remaining reservation so
                    # admitted streams cannot collectively consume the disk reserve.
                    self._require_capacity()
                    file.write(chunk)
                    digest.update(chunk)
                    written += len(chunk)

            async for chunk in chunks:
                if chunk:
                    await _disk(append, chunk)

            def finish() -> tuple[str, bool]:
                key = digest.hexdigest()
                target = self.path_for(key)
                with self._locked_quota():
                    self._require_capacity()
                    file.flush()
                    os.fsync(file.fileno())
                    try:
                        os.link(path, target, follow_symlinks=False)
                        created = True
                    except FileExistsError:
                        if not self.verified(key):
                            raise OSError("existing artifact failed SHA-256 verification") from None
                        created = False
                    resources.close()  # Remove the staging name before syncing the directory.
                    _sync_directory(self.objects)
                    return key, created

            return await _disk(finish)
        finally:
            await _disk(resources.close)
