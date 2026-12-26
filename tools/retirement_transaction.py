"""Root-side WSS retirement journal and crash recovery.

The caller MUST hold the common Xray lifecycle lock, independently derive
and core-validate the candidate from the full configuration, and authorize
the operation before calling this module. This module is deliberately not
an IPC capability: a HUB transaction coordinator and lifecycle-wide
pending-transaction interlock are required before wiring it to the adapter.

PREPARED: backup and intent durable, live configuration may have changed.
APPLIED: candidate live and restart health checked; HUB has yet to confirm.
COMMITTED: HUB confirmed its durable database commit.
ROLLED_BACK: original bytes restored and restart health checked.

A PREPARED or APPLIED transaction blocks a new retirement. After a crash
the coordinator must reconcile the DB and journal before choosing commit
or rollback. Never infer DB commit from Xray health or automatically undo
an APPLIED transaction merely because the caller disconnected.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile


class RetirementError(RuntimeError):
    pass


def _require(condition, message):
    if not condition:
        raise RetirementError(message)


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _private_directory(path, *, create=False):
    if create:
        try:
            path.mkdir(mode=0o700)
            _sync_dir(path.parent)
        except FileExistsError:
            pass
    meta = path.lstat()
    _require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == os.geteuid()
             and stat.S_IMODE(meta.st_mode) == 0o700,
             "unsafe retirement journal directory")


def _private_read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        _require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid()
                 and meta.st_nlink == 1 and stat.S_IMODE(meta.st_mode) == 0o600,
                 "unsafe retirement journal file")
        data = stream.read(limit + 1)
    _require(len(data) <= limit, "retirement journal file exceeds limit")
    return data


def _atomic_private(path, data):
    fd, temp = tempfile.mkstemp(prefix=".retirement-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        _sync_dir(path.parent)
    finally:
        Path(temp).unlink(missing_ok=True)


class RetirementTransaction:
    MAX_CONFIG = 2 * 1024 * 1024
    states = {"PREPARED", "APPLIED", "COMMITTED", "ROLLED_BACK"}
    terminal = {"COMMITTED", "ROLLED_BACK"}
    id_pattern = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
    router_pattern = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,62}[A-Za-z0-9])?")
    sha_pattern = re.compile(r"[0-9a-f]{64}")

    def __init__(self, config, directory, atomic_replace, restart_healthy):
        self.config = Path(config)
        self.directory = Path(directory)
        self.replace = atomic_replace
        self.restart = restart_healthy  # (recovering=bool) -> bool

    def _root(self, create=False):
        # The production caller supplies a fixed path inside a root-managed
        # directory. Also reject an unsafe direct parent before creating it.
        meta = self.directory.parent.lstat()
        _require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == os.geteuid()
                 and not meta.st_mode & 0o022, "unsafe retirement journal parent")
        if not create and not os.path.lexists(self.directory):
            return False
        _private_directory(self.directory, create=create)
        return True

    def _path(self, transaction_id):
        _require(isinstance(transaction_id, str)
                 and self.id_pattern.fullmatch(transaction_id),
                 "invalid retirement transaction ID")
        return self.directory / transaction_id

    def _record(self, path):
        _private_directory(path)
        try:
            record = json.loads(_private_read(path / "receipt.json", 4096))
        except (OSError, ValueError):
            raise RetirementError("retirement journal is incomplete or unreadable") from None
        _require(isinstance(record, dict)
                 and set(record) == {"transaction_id", "router_id", "state",
                                     "previous_sha256", "candidate_sha256"}
                 and record["transaction_id"] == path.name
                 and isinstance(record["state"], str) and record["state"] in self.states
                 and isinstance(record["router_id"], str)
                 and self.router_pattern.fullmatch(record["router_id"])
                 and record["router_id"].lower() != "main"
                 and all(isinstance(record[key], str) and self.sha_pattern.fullmatch(record[key])
                         for key in ("previous_sha256", "candidate_sha256"))
                 and record["previous_sha256"] != record["candidate_sha256"],
                 "invalid retirement journal receipt")
        return record

    def _save(self, path, record, state):
        result = {**record, "state": state}
        _atomic_private(path / "receipt.json",
                        (json.dumps(result, sort_keys=True) + "\n").encode())
        return result

    def _live(self):
        # The adapter's config path is fixed. Never read more than the maximum
        # admitted size and never accept a symlink.
        fd = os.open(self.config, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            meta = os.fstat(stream.fileno())
            _require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid()
                     and not meta.st_mode & 0o022 and meta.st_nlink == 1,
                     "unsafe live Xray configuration")
            data = stream.read(self.MAX_CONFIG + 1)
        _require(len(data) <= self.MAX_CONFIG, "live Xray configuration exceeds limit")
        return data

    def pending(self):
        """Read-only check for the required lifecycle-wide mutation interlock."""
        if not self._root():
            return []
        pending = []
        for path in sorted(self.directory.iterdir()):
            self._path(path.name)
            record = self._record(path)
            if record["state"] not in self.terminal:
                pending.append(record)
        _require(len(pending) <= 1, "multiple unresolved retirement transactions")
        return pending

    def status(self, transaction_id):
        path = self._path(transaction_id)
        _require(self._root(), "retirement journal is absent")
        result = self._record(path)
        # Expose only digests and state, never the backup or Xray config.
        live = _digest(self._live())
        return {**result, "live_config": (
            "previous" if live == result["previous_sha256"] else
            "candidate" if live == result["candidate_sha256"] else "other")}

    def stage(self, transaction_id, router_id, original, candidate,
              *, expected_sha256, candidate_sha256):
        """Stage a core-tested candidate; parameters are internal, not IPC."""
        path = self._path(transaction_id)
        _require(isinstance(router_id, str) and self.router_pattern.fullmatch(router_id)
                 and router_id.lower() != "main", "invalid retirement router ID")
        _require(isinstance(original, bytes) and isinstance(candidate, bytes)
                 and 0 < len(original) <= self.MAX_CONFIG
                 and 0 < len(candidate) <= self.MAX_CONFIG
                 and original != candidate
                 and _digest(original) == expected_sha256
                 and _digest(candidate) == candidate_sha256,
                 "retirement digest or candidate differs from the preview")
        _require(not self.pending(), "a retirement is already pending")
        _require(self._live() == original, "Xray configuration changed since preview")
        self._root(create=True)
        _require(not os.path.lexists(path), "retirement transaction ID already used")
        path.mkdir(mode=0o700)
        _sync_dir(self.directory)
        # If interrupted before PREPARED is durable, the orphaned directory
        # fails closed in pending(). The live file has not been touched.
        _atomic_private(path / "previous.json", original)
        record = {"transaction_id": transaction_id, "router_id": router_id,
                  "previous_sha256": expected_sha256,
                  "candidate_sha256": candidate_sha256}
        record = self._save(path, record, "PREPARED")
        try:
            _require(self._live() == original, "Xray changed before retirement apply")
            self.replace(self.config, candidate)
            _require(self.restart(recovering=False) is True,
                     "retirement candidate failed Xray health check")
            _require(_digest(self._live()) == candidate_sha256,
                     "Xray changed after retirement restart")
            return self._save(path, record, "APPLIED")
        except Exception:
            # Even an exception after replace/fsync may leave candidate bytes.
            # Roll back only a recognized digest; never overwrite other edits.
            try:
                self.rollback(transaction_id)
            except Exception:
                raise RetirementError("retirement recovery required; journal preserved") from None
            raise RetirementError("retirement failed; original Xray restored") from None

    def commit(self, transaction_id):
        """Call only AFTER the coordinator's durable HUB database commit."""
        path = self._path(transaction_id)
        state = self.status(transaction_id)
        if state["state"] == "COMMITTED":
            return self._record(path)  # idempotent lost reply, no mutation
        _require(state["state"] == "APPLIED" and state["live_config"] == "candidate",
                 "retirement is not a verified applied transaction")
        return self._save(path, self._record(path), "COMMITTED")

    def rollback(self, transaction_id):
        """Call only while the coordinator has ruled out a HUB DB commit."""
        path = self._path(transaction_id)
        state = self.status(transaction_id)
        if state["state"] == "ROLLED_BACK":
            return self._record(path)
        _require(state["state"] in {"PREPARED", "APPLIED"},
                 "committed retirement cannot be rolled back")
        _require(state["live_config"] in {"previous", "candidate"},
                 "Xray configuration changed outside the retirement; recovery required")
        original = _private_read(path / "previous.json", self.MAX_CONFIG)
        _require(_digest(original) == state["previous_sha256"],
                 "retirement backup digest mismatch")
        # Recheck just before writing or restarting. Caller also holds the
        # lifecycle lock; do not restart an unrelated configuration.
        expected = state["candidate_sha256"] if state["live_config"] == "candidate" else state["previous_sha256"]
        _require(_digest(self._live()) == expected,
                 "Xray configuration changed before recovery")
        if state["live_config"] == "candidate":
            self.replace(self.config, original)
        _require(_digest(self._live()) == state["previous_sha256"],
                 "original Xray configuration was not restored")
        # PREPARED with original on disk may still have the candidate running.
        # Always restart the fixed container and verify its health.
        _require(self.restart(recovering=True) is True,
                 "original Xray restart failed; retirement recovery required")
        _require(_digest(self._live()) == state["previous_sha256"],
                 "Xray changed after retirement recovery")
        return self._save(path, self._record(path), "ROLLED_BACK")
