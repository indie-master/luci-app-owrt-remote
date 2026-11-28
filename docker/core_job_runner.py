#!/usr/bin/env python3
"""Root-only Xray maintenance job invoked by a fixed systemd template unit.

The HUB never receives docker.sock and cannot provide arbitrary commands,
image names, paths or Docker flags. Operations are whitelisted.
"""
from __future__ import annotations
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path("/opt/router-orchestrator")
JOBS = ROOT / "data" / "core-jobs"
LOCK = ROOT / "data" / "core-jobs.lock"
SCRIPTS = ROOT / "src" / "docker"
VERSION_RE = re.compile(r"^v[0-9]{1,4}\.[0-9]{1,3}\.[0-9]{1,3}$")
ACTIONS = ("prepare", "upgrade", "restart", "rollback")
UNIFIED_ACTIONS = (*ACTIONS, "downgrade", "start", "stop")
HISTORY_LIMIT = 24
HISTORY_SECONDS = 12 * 3600
REQUEST_TTL_MS = 5 * 60 * 1000
REQUEST_FUTURE_MS = 30 * 1000
REQUEST_LIMIT = 256


def require(ok, message):
    if not ok:
        raise ValueError(message)


def checked_job_id(value):
    try:
        parsed = uuid.UUID(value)
    except (ValueError, TypeError, AttributeError):
        raise ValueError("invalid job ID") from None
    require(str(parsed) == value, "non-canonical job ID")
    return value


def update(path, document):
    fd, tmp = tempfile.mkstemp(prefix=".job-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(document, stream, ensure_ascii=False, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(tmp).unlink(missing_ok=True)


def command_for(action, version):
    require(action in ACTIONS, "unsupported action")
    if action in ("prepare", "upgrade"):
        require(isinstance(version, str) and VERSION_RE.fullmatch(version),
                "invalid core version")
    else:
        require(not version, "version is not allowed for this action")
    if action == "prepare":
        return [sys.executable, str(SCRIPTS / "xray_releases.py"),
                "prepare", "--version", version]
    if action == "upgrade":
        return [sys.executable, str(SCRIPTS / "xray_lifecycle.py"),
                "upgrade", "--image", "router-orchestrator-xray:" + version[1:]]
    return [sys.executable, str(SCRIPTS / "xray_lifecycle.py"), action]


def run_job(job_id):
    require(os.geteuid() == 0, "root required")
    checked_job_id(job_id)
    path = JOBS / (job_id + ".json")
    for script in (SCRIPTS / "xray_releases.py", SCRIPTS / "xray_lifecycle.py"):
        info = script.stat()
        require(info.st_uid == 0 and info.st_mode & 0o022 == 0,
                "unsafe lifecycle script ownership/permissions")

    LOCK.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with LOCK.open("a+") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(path.is_file() and not path.is_symlink(), "job record absent")
        meta = path.stat()
        require(meta.st_uid == 0 and meta.st_mode & 0o077 == 0, "unsafe job metadata")
        document = json.loads(path.read_text())
        require(document.get("id") == job_id and document.get("status") == "pending",
                "job is already executed or malformed")
        action = document.get("action")
        version = document.get("version")
        command = command_for(action, version)
        document.update(status="running", started_unix=int(time.time()))
        update(path, document)
        try:
            result = subprocess.run(
                command, capture_output=True, text=True,
                timeout=900, check=False, cwd=str(ROOT), pass_fds=(lock.fileno(),),
                env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                     "HOME": "/root", "LANG": "C.UTF-8"},
            )
            document.update(
                status="success" if result.returncode == 0 else "failed",
                exit_code=result.returncode,
                output=(result.stdout or "")[-1200:],
                error=(result.stderr or "")[-1200:],
            )
        except subprocess.TimeoutExpired:
            document.update(status="failed", error="operation timed out")
        except Exception as exc:
            document.update(status="failed", error=str(exc)[:160])
        document["finished_unix"] = int(time.time())
        update(path, document)
        return 0 if document["status"] == "success" else 1


def unified_directory(stack):
    return stack.path.parent / (".core-jobs-" + stack.name)


def request_timestamp(job_id):
    parsed = uuid.UUID(checked_job_id(job_id))
    return parsed.int >> 80 if parsed.version == 7 else None


def request_cutoff(stack):
    from unified_xray_state import read_private

    try:
        cutoff = json.loads(read_private(unified_directory(stack) / ".request-cutoff", 128))["cutoff_ms"]
        require(type(cutoff) is int and cutoff >= 0, "Invalid core request cutoff")
        return cutoff
    except FileNotFoundError:
        return -1


def ensure_unified_directory(stack):
    from stack_runtime import protected

    directory = unified_directory(stack)
    directory.mkdir(mode=0o700, exist_ok=True)
    require(protected(directory).is_dir() and not directory.stat().st_mode & 0o077,
            "Unsafe core-job directory")
    fd = os.open(directory.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return directory


def persist_request_cutoff(stack, cutoff):
    # The caller holds deployment_lock. Persist expiry before discarding its admission record.
    if cutoff > request_cutoff(stack):
        update(ensure_unified_directory(stack) / ".request-cutoff", {"cutoff_ms": cutoff})


def missing_unified_job(stack, job_id):
    """Called under deployment_lock after a second lookup."""
    timestamp = request_timestamp(job_id)
    if timestamp is None:
        return {"job": None, "request_state": "closed"}
    if timestamp <= request_cutoff(stack):
        return {"job": None, "request_state": "closed"}
    cutoff = int(time.time() * 1000) - REQUEST_TTL_MS
    if timestamp <= cutoff:
        persist_request_cutoff(stack, cutoff)
        return {"job": None, "request_state": "closed"}
    return {"job": None, "request_state": "unknown"}


def read_unified_job(stack, job_id):
    from unified_xray_state import read_private

    path = unified_directory(stack) / (checked_job_id(job_id) + ".json")
    job = json.loads(read_private(path, 8192))
    require(job["id"] == job_id and job["status"] in {"pending", "running", "success", "failed"},
            "Invalid core job record")
    return path, job


def job_with_receipt(job, record):
    receipt = record.get("core_receipt", {})
    pending = record["pending"]
    if pending and pending.get("kind") == "core" and pending["id"] == job["id"]:
        job = dict(job, status="running")
        job.pop("finished_unix", None)
    elif receipt.get("id") == job["id"]:
        details = record.get("core_result", {})
        job = dict(job, status=receipt["status"])
        if details.get("id") == job["id"]:
            job.update({key: value for key, value in details.items() if key != "id"})
    return job


def unified_job_status(stack, job_id):
    from unified_core_manager import load_record

    _, job = read_unified_job(stack, job_id)
    record = load_record(stack)
    image = record["current"]["config"]["RO_XRAY_IMAGE"]
    return {"job": job_with_receipt(job, record), "running_image": None if record["pending"] else image}


def settle_unified_job(stack, job_id, *, record=None):
    from unified_core_manager import load_record

    if record is None:
        record = load_record(stack)
    pending = record["pending"]
    if pending and pending.get("kind") == "core" and pending["id"] == job_id:
        return
    path, persisted = read_unified_job(stack, job_id)
    job = job_with_receipt(persisted, record)
    if persisted["status"] in ("pending", "running") or persisted != job:
        if job["status"] in ("pending", "running"):
            job.update(status="failed", error="Core job interrupted")
        job.setdefault("finished_unix", int(time.time()))
        update(path, job)


def settle_unified_jobs(stack):
    from stack_runtime import protected
    from unified_core_manager import load_record

    directory = unified_directory(stack)
    if not directory.exists() and not directory.is_symlink():
        return
    require(protected(directory).is_dir() and not directory.stat().st_mode & 0o077,
            "Unsafe core-job directory")
    record = load_record(stack)
    for path in directory.glob("*.json"):
        settle_unified_job(stack, path.stem, record=record)


def unified_history(stack, record):
    from stack_runtime import protected

    directory = unified_directory(stack)
    if not directory.exists() and not directory.is_symlink():
        return []
    require(protected(directory).is_dir() and not directory.stat().st_mode & 0o077,
            "Unsafe core-job directory")
    jobs = []
    for path in directory.glob("*.json"):
        try:
            _, job = read_unified_job(stack, path.stem)
        except FileNotFoundError:
            continue  # The watchdog may expire completed entries during a read.
        jobs.append(job_with_receipt(job, record))
    return sorted(jobs, key=lambda job: (job.get("created_unix", 0), job["id"]), reverse=True)


def retain_history(stack, record):
    # Admission records survive the display limit while their IDs can still execute.
    finished = [job for job in unified_history(stack, record) if job["status"] in {"success", "failed"}]
    cutoff = time.time() - HISTORY_SECONDS
    replay_cutoff = max(request_cutoff(stack), int(time.time() * 1000) - REQUEST_TTL_MS) if finished else -1
    cutoff_persisted = False
    for index, job in enumerate(finished):
        if index < HISTORY_LIMIT and job.get("finished_unix", 0) >= cutoff:
            continue
        if job["id"] == record.get("core_receipt", {}).get("id"):
            continue
        timestamp = request_timestamp(job["id"])
        if timestamp is not None:
            if timestamp > replay_cutoff:
                continue
            if not cutoff_persisted:
                persist_request_cutoff(stack, replay_cutoff)
                cutoff_persisted = True
        (unified_directory(stack) / (job["id"] + ".json")).unlink(missing_ok=True)


def recover_unified(adapter, *, startup=False):
    """Reconcile abandoned jobs while no deployment or legacy worker can act."""
    import manager as m
    from unified_core_manager import CoreManager, legacy_exclusion, load_record

    with m.deployment_lock(), legacy_exclusion():
        stack, _, _ = adapter.open_project(allow_core_pending=True)
        core = CoreManager(adapter)
        record = load_record(stack)
        if record["pending"] is not None:
            core.recover(stack, record)
        elif not startup and record.get("core_stopped") is None:
            core.guard(stack)
        settle_unified_jobs(stack)
        retain_history(stack, load_record(stack))


def queue_unified(adapter, stack, args):
    import manager as m
    from unified_core_manager import CoreManager, load_record

    fd, = m.inherited_lock()
    action, version = args["action"], args["version"]
    channel = args.get("channel", "stable")
    require(action in UNIFIED_ACTIONS and isinstance(version, str) and
            channel in ("stable", "testing"), "Invalid core action, version or channel")
    if action in ("prepare", "upgrade", "downgrade"):
        require(VERSION_RE.fullmatch(version), "Invalid core version")
    elif action == "rollback":
        require(not version or re.fullmatch(r"sha256:[a-f0-9]{64}", version), "Invalid rollback selection")
    else:
        require(not version, "Unexpected version")
    require(type(args["confirmed"]) is bool and (action == "prepare" or args["confirmed"]) and
            (action != "stop" or args.get("confirm_disconnect") is True), "Missing core confirmation")
    request_id = args.get("request_id")
    confirmation = {"confirmed": args["confirmed"], "confirm_disconnect": args.get("confirm_disconnect") is True}
    if "request_id" in args:
        checked_job_id(request_id)
        try:
            _, previous = read_unified_job(stack, request_id)
        except FileNotFoundError:
            pass
        else:
            require((previous["action"], previous["version"], previous.get("channel")) ==
                    (action, version, channel) and previous.get("confirmation", confirmation) == confirmation,
                    "Core request ID already used")
            previous = job_with_receipt(previous, load_record(stack))
            return {"job_id": request_id, "status": previous["status"], "action": action}
        timestamp = request_timestamp(request_id)
        now = int(time.time() * 1000)
        require(timestamp is not None and timestamp <= now + REQUEST_FUTURE_MS,
                "Invalid core request timestamp")
        require(missing_unified_job(stack, request_id)["request_state"] != "closed",
                "Expired core request ID")
    CoreManager(adapter).guard(stack)
    record = load_record(stack)
    require(record["pending"] is None, "Pending stack transaction")
    settle_unified_jobs(stack)
    directory = ensure_unified_directory(stack)
    stopped = record.get("core_stopped") is not None
    require(not stopped or action == "start", "Xray is intentionally stopped")
    retain_history(stack, record)
    if request_id is not None:
        require(sum(request_timestamp(path.stem) is not None for path in directory.glob("*.json"))
                < REQUEST_LIMIT, "Core request capacity reached")
        # Validation and guards may take time. Check again at admission.
        require(missing_unified_job(stack, request_id)["request_state"] != "closed",
                "Expired core request ID")
    job_id = request_id or str(uuid.uuid4())
    job = {"id": job_id, "status": "pending", "action": action,
           "version": version, "channel": channel, "request_id": request_id, "created_unix": int(time.time())}
    if request_id is not None:
        job["confirmation"] = confirmation
    path = directory / (job_id + ".json")
    update(path, job)
    try:
        adapter.core_worker = subprocess.Popen(
            [sys.executable, __file__, "--unified-worker", str(stack.path), job_id, str(fd), str(m.LOCK)],
            cwd=m.ROOT, pass_fds=(fd,), start_new_session=True,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        update(path, dict(job, status="failed", error="Core worker did not start", finished_unix=int(time.time())))
        raise
    return {"job_id": job_id, "status": "pending", "action": action}


def run_unified(env, job_id, fd, lock_path):
    import manager as m
    from unified_core_manager import CoreManager, legacy_exclusion, load_record
    from unified_xray_adapter import Adapter

    m.require_root()
    lock = os.fstat(fd)
    expected = lock_path.lstat()
    require((lock.st_dev, lock.st_ino) == (expected.st_dev, expected.st_ino),
            "Deployment lock descriptor mismatch")
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    m.HUB_DEPLOY_ROOT = lock_path.parent
    token = m.LOCK_FD.set(fd)
    try:
        adapter = Adapter(env)
        stack, _, _ = adapter.open_project(allow_core_pending=True)
        job = unified_job_status(stack, job_id)["job"]
        require(job["status"] == "pending", "Job already attempted")
        path = unified_directory(stack) / (job_id + ".json")
        source = load_record(stack)["current"]
        image = source["config"]["RO_XRAY_IMAGE"]
        job.update(status="running", started_unix=int(time.time()), previous_image=image,
                   previous_image_id=source["images"]["xray"])
        update(path, job)
        try:
            with legacy_exclusion():
                core = CoreManager(adapter)
                record = load_record(stack)
                require(record["pending"] is None, "Pending stack transaction")
                core.execute(stack, record, job)
            job.update(status="success")
        except Exception as exc:
            record = load_record(stack)
            pending = record["pending"]
            if pending and pending.get("id") == job_id:
                # The watchdog will finish recovery and write the terminal receipt.
                return 1
            receipt = record.get("core_receipt", {})
            status = receipt["status"] if receipt.get("id") == job_id else "failed"
            safe_reasons = {"Current Xray is unavailable", "No previous verified core",
                            "Selected version does not match the upgrade or downgrade action",
                            "Candidate image identity or stack material mismatch",
                            "Xray maintenance HOLD is active",
                            "requested version is not a published GitHub release in the selected channel",
                            "official OCI image unavailable for release tag",
                            "official image version does not match selected release",
                            "unexpected image platform or digest"}
            if status == "failed":
                reason = str(exc) if str(exc) in safe_reasons else "Core operation failed before verification"
                job.update(error=reason)
            job.update(status=status)
        job = job_with_receipt(job, load_record(stack))
        job.setdefault("finished_unix", int(time.time()))
        update(path, job)
        return 0 if job["status"] == "success" else 1
    finally:
        m.LOCK_FD.reset(token)
        os.close(fd)


if __name__ == "__main__":
    try:
        if len(sys.argv) == 6 and sys.argv[1] == "--unified-worker":
            sys.exit(run_unified(Path(sys.argv[2]), sys.argv[3], int(sys.argv[4]), Path(sys.argv[5])))
        sys.exit(run_job(sys.argv[1]))
    except Exception as exc:
        print("CORE JOB ERROR:", str(exc), file=sys.stderr)
        sys.exit(1)
