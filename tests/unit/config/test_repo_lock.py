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

import threading
import time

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


# ── bounded wait (FLAW-402: the API waits for a conflicting holder) ─────────


def test_default_acquire_stays_non_blocking(tmp_path) -> None:
    """Without a timeout a contended acquire fails at once (the CLI contract)."""
    identity = _identity(tmp_path)
    state = tmp_path / "state"
    started = time.monotonic()
    with RepoLock(state, identity), pytest.raises(LockHeldError):
        RepoLock(state, identity).acquire()
    assert time.monotonic() - started < 1.0


def test_timeout_acquire_gives_up_after_the_deadline(tmp_path) -> None:
    """A held lock raises LockHeldError once the wait budget is spent, leaking no fd."""
    identity = _identity(tmp_path)
    state = tmp_path / "state"
    waiter = RepoLock(state, identity, exclusive=False)
    started = time.monotonic()
    with RepoLock(state, identity, exclusive=True), pytest.raises(LockHeldError):
        waiter.acquire(timeout=0.3, poll_interval=0.02)
    elapsed = time.monotonic() - started
    assert 0.3 <= elapsed < 3.0
    assert waiter._fd is None


def test_timeout_acquire_succeeds_when_the_holder_releases(tmp_path) -> None:
    """A waiter obtains the lock as soon as the writer releases it (no polling lag cliff)."""
    identity = _identity(tmp_path)
    state = tmp_path / "state"
    writer = RepoLock(state, identity, exclusive=True)
    writer.acquire()
    timer = threading.Timer(0.2, writer.release)
    timer.start()
    reader = RepoLock(state, identity, exclusive=False)
    try:
        reader.acquire(timeout=5.0, poll_interval=0.02)
        assert reader._fd is not None
    finally:
        reader.release()
        timer.join()


def test_interrupt_while_waiting_leaks_no_descriptor(tmp_path, monkeypatch) -> None:
    """Ctrl-C during the timed wait closes the fd and leaves the lock acquirable."""
    identity = _identity(tmp_path)
    state = tmp_path / "state"

    def _interrupt(_seconds: float) -> None:
        raise KeyboardInterrupt

    waiter = RepoLock(state, identity, exclusive=True)
    with RepoLock(state, identity, exclusive=True):
        monkeypatch.setattr("flawed._config.lock.time.sleep", _interrupt)
        with pytest.raises(KeyboardInterrupt):
            waiter.acquire(timeout=5.0, poll_interval=0.01)
        assert waiter._fd is None
    after = RepoLock(state, identity, exclusive=True)
    after.acquire()  # the interrupted waiter left nothing behind
    after.release()
