"""Per-repository file locking (shared-read / exclusive-write).

The CLI takes a per-repo lock before analysis runs. It is a readers-writer
lock: a *build/write* pass takes the lock **exclusively** (only one holder,
excludes everyone), while a *read-only* pass — a cache-hit replay that never
mutates the on-disk index — takes it **shared**, so any number of read-only
passes on the same repo proceed concurrently. A shared reader and an exclusive
writer are always mutually exclusive, so a reader never observes a half-written
index: the writer must release (having finished writing) before any reader can
acquire.

Properties:
- One lock per repo (keyed by identity hash).
- Fails fast by default: if the lock cannot be taken in the requested mode,
  raise immediately (an exclusive acquire loses to any holder; a shared acquire
  loses only to a writer). ``acquire(timeout=...)`` instead polls for a bounded
  time before giving up, for callers that would rather wait than fail.
- Automatic release on process exit (including crashes).
- Shared by the CLI (``flawed scan``) and the Python API
  (:func:`flawed._session.open_repo_view`, FLAW-402), so an API open and a scan
  of one repo exclude each other exactly as two scans do.
"""

from __future__ import annotations

import fcntl
import os
import time
from pathlib import Path
from typing import TYPE_CHECKING

from flawed._config.paths import RepoIdentity, repo_lock_path

if TYPE_CHECKING:
    from types import TracebackType


class LockHeldError(Exception):
    """Raised when another flawed process holds the repo lock."""

    def __init__(self, identity: RepoIdentity) -> None:
        self.identity = identity
        super().__init__(
            f"Another flawed process is running on {identity.canonical!r}. "
            f"Lock: {repo_lock_path(Path(), identity)}",
        )


class RepoLock:
    """Per-repo file lock using ``fcntl`` — shared (read) or exclusive (write).

    Pass ``exclusive=False`` for a read-only pass (a cache-hit replay that does
    not mutate the index); many such holders run concurrently. The default,
    ``exclusive=True``, is a build/write lock that excludes every other holder.

    Usage::

        with RepoLock(state_dir, identity):  # build/write
            build_index()
        with RepoLock(state_dir, identity, exclusive=False):  # read-only replay
            run_rules_from_cache()
    """

    def __init__(self, state_dir: Path, identity: RepoIdentity, *, exclusive: bool = True) -> None:
        self._lock_path = repo_lock_path(state_dir, identity)
        self._identity = identity
        self._exclusive = exclusive
        self._fd: int | None = None

    def acquire(self, *, timeout: float = 0.0, poll_interval: float = 0.1) -> None:
        """Acquire the lock in the configured mode.

        Raises ``LockHeldError`` if it cannot be taken within *timeout* seconds
        (the default, ``0``, is a single non-blocking attempt): an exclusive
        acquire loses to *any* current holder; a shared acquire loses only to an
        exclusive writer (other shared holders are compatible). A positive
        *timeout* retries every *poll_interval* seconds until the deadline --
        polling rather than a blocking ``flock`` so the wait stays interruptible
        and bounded.
        """
        self._lock_path.parent.mkdir(parents=True, exist_ok=True)
        # O_RDWR (not O_WRONLY): a shared lock is conceptually a reader, and an
        # fd open for both read and write keeps ``flock`` mode-agnostic on any
        # platform that ties lock mode to the file's open mode.
        fd = os.open(str(self._lock_path), os.O_RDWR | os.O_CREAT, 0o644)
        mode = fcntl.LOCK_EX if self._exclusive else fcntl.LOCK_SH
        deadline = time.monotonic() + max(timeout, 0.0)
        try:
            while True:
                try:
                    fcntl.flock(fd, mode | fcntl.LOCK_NB)
                except BlockingIOError:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise LockHeldError(self._identity) from None
                    time.sleep(min(poll_interval, remaining))
                else:
                    break
        except BaseException:
            os.close(fd)
            raise
        self._fd = fd

    def release(self) -> None:
        """Release the lock if held."""
        if self._fd is not None:
            fcntl.flock(self._fd, fcntl.LOCK_UN)
            os.close(self._fd)
            self._fd = None

    def __enter__(self) -> RepoLock:
        self.acquire()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.release()
