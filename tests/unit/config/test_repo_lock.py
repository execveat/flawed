"""RepoLock shared-read / exclusive-write semantics (FLAW-356).

A readers-writer lock: any number of *shared* holders (read-only cache-hit
replays that never mutate the index) may run concurrently, but an *exclusive*
holder (a build/write) excludes every other holder. Non-blocking throughout —
an unavailable lock fails immediately with ``LockHeldError``.

flock contention is per open file description, so two separate ``RepoLock``
instances in this one process contend exactly as two processes would (Linux
flock(2): "an attempt to lock the file using one of these file descriptors may
be denied by a lock that the calling process has placed via another file
descriptor"; BSD/macOS behaves the same). No subprocess needed — the guardrail
stays satisfied.
"""

from __future__ import annotations

import pytest

from flawed._config.lock import LockHeldError, RepoLock
from flawed._config.paths import RepoIdentity


def _identity(tmp_path):
    return RepoIdentity.from_path(tmp_path)


def test_two_shared_readers_hold_simultaneously(tmp_path) -> None:
    """Two concurrent read-only passes on one repo BOTH proceed (the bug fix)."""
    identity = _identity(tmp_path)
    state = tmp_path / "state"
    reader_a = RepoLock(state, identity, exclusive=False)
    reader_b = RepoLock(state, identity, exclusive=False)
    # The second shared acquisition must NOT raise — this is what the old
    # always-exclusive lock got wrong (it raised LockHeldError here).
    with reader_a, reader_b:
        assert reader_a._fd is not None
        assert reader_b._fd is not None


def test_writer_excludes_reader(tmp_path) -> None:
    """An exclusive holder (build/write) denies a shared reader."""
    identity = _identity(tmp_path)
    state = tmp_path / "state"
    holder = RepoLock(state, identity, exclusive=True)
    with holder, pytest.raises(LockHeldError):
        RepoLock(state, identity, exclusive=False).acquire()


def test_reader_excludes_writer(tmp_path) -> None:
    """A shared reader denies an exclusive writer (no build while a reader holds)."""
    identity = _identity(tmp_path)
    state = tmp_path / "state"
    holder = RepoLock(state, identity, exclusive=False)
    with holder, pytest.raises(LockHeldError):
        RepoLock(state, identity, exclusive=True).acquire()


def test_exclusive_excludes_exclusive(tmp_path) -> None:
    """Regression: the default (exclusive) lock still self-excludes as before."""
    identity = _identity(tmp_path)
    state = tmp_path / "state"
    holder = RepoLock(state, identity)  # default exclusive=True preserves old behavior
    with holder, pytest.raises(LockHeldError):
        RepoLock(state, identity).acquire()


def test_release_frees_the_lock(tmp_path) -> None:
    """After a holder releases, the next acquirer (any mode) succeeds."""
    identity = _identity(tmp_path)
    state = tmp_path / "state"
    first = RepoLock(state, identity, exclusive=True)
    first.acquire()
    first.release()
    # A fresh exclusive acquisition now succeeds — the fd was released, not leaked.
    second = RepoLock(state, identity, exclusive=True)
    second.acquire()
    second.release()
    assert second._fd is None
