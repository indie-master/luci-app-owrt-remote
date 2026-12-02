#!/usr/bin/env python3
"""Official XTLS artifact preparation for the HUB and standalone C2 regression fixtures."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from collections import OrderedDict
import ctypes
from dataclasses import dataclass
import fcntl
import hashlib
import hmac
import http.client
import io
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from xray_releases import ASSET_BASE, DIGEST, TAG_RELEASE, release_catalog, release_for_tag, version_key

MIB = 1024 * 1024
MAX_ARCHIVE = 48 * MIB
MAX_EXPANDED = 96 * MIB
MAX_CONFIG = MIB
RESERVE = 2 * MIB
MIPS_ABI_MASK = 0xfe20f620
FILES = {"xray", "geoip.dat", "geosite.dat"}
FLASH_TYPES = {"ubifs", "jffs2", "ext4", "ext3", "ext2", "f2fs", "btrfs"}
REDIRECT_HOSTS = {"release-assets.githubusercontent.com", "objects.githubusercontent.com"}
TRUSTED_UID = 0
UPDATE_DIR = Path("/etc/router-orchestrator/upgrade")


class GateError(RuntimeError):
    pass


def require(ok, reason):
    if not ok:
        raise GateError(reason)


@contextmanager
def input_file(path, *, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == TRUSTED_UID and not info.st_mode & 0o022,
                "unsafe input file")
        if private:
            require(info.st_nlink == 1 and not info.st_mode & 0o077, "unsafe staged file")
        yield stream


def identity(path):
    """Reject symlink components and directories writable by other users."""
    require(path.is_absolute() and ".." not in path.parts, "unsafe path")
    for parent in reversed(path.parents):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0
                and (not info.st_mode & 0o022 or parent == Path("/tmp") and info.st_mode & stat.S_ISVTX),
                "unsafe directory")
    info = path.lstat()
    require(not stat.S_ISLNK(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
            "unsafe path")
    return info


def process_stat(proc):
    return (proc / "stat").read_text().rsplit(")", 1)[1].split()


def check_agent_locks(runtime):
    for fd, name in ((7, "boot-trial.lock"), (8, "client.lock")):
        info = identity(UPDATE_DIR / name)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and os.path.samestat(info, os.fstat(fd)), "agent update lock missing")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    # Both the parent ID and the lock records use the mounted procfs view.
    parent = process_stat(Path("/proc/self"))[1]
    birth = process_stat(Path("/proc") / parent)[19]
    for name in ("bootstrap-lock", "transport-lock"):
        owner = runtime / name / "owner"
        identity(owner)
        with input_file(owner) as stream:
            require(stream.read(128).split() == [parent.encode(), birth.encode()],
                    "agent bootstrap or transport lock missing")


@dataclass(frozen=True)
class Elf:
    bits: int
    endian: str
    machine: int
    flags: int
    float_abi: str
    static: bool


def elf_identity(stream):
    stream.seek(0)
    header = stream.read(64)
    require(len(header) == 64 and header[:4] == b"\x7fELF" and header[4] in (1, 2)
            and header[5] in (1, 2) and header[6] == 1, "unknown ELF identification")
    wide = header[4] == 2
    order = "<" if header[5] == 1 else ">"
    fields = struct.unpack_from(order + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH"), header, 16)
    kind, machine, version, _, offset, _, flags, size, entry_size, entries, *_ = fields
    expected_header, expected_entry = (64, 56) if wide else (52, 32)
    stream.seek(0, os.SEEK_END)
    total = stream.tell()
    require(kind in (2, 3) and version == 1 and size == expected_header
            and entry_size == expected_entry and 0 < entries <= 128 and offset >= size
            and offset + entry_size * entries <= total, "invalid ELF program table")
    stream.seek(offset)
    table = stream.read(entry_size * entries)
    require(len(table) == entry_size * entries, "truncated ELF program table")
    float_abi = "unknown"
    if machine == 40:
        float_abi = {0x200: "soft", 0x400: "hard"}.get(flags & 0x600, "unknown")
    elif machine == 243:
        float_abi = {0: "soft", 2: "single", 4: "double", 6: "quad"}[flags & 6]
    segments = [table[i:i + entry_size] for i in range(0, len(table), entry_size)]
    segment_types = {struct.unpack_from(order + "I", entry)[0] for entry in segments}
    if machine == 8:
        abi_segments = [entry for entry in segments if struct.unpack_from(order + "I", entry)[0] == 0x70000003]
        require(len(abi_segments) <= 1, "ambiguous MIPS ABI flags")
        if abi_segments:
            entry = abi_segments[0]
            start = struct.unpack_from(order + ("Q" if wide else "I"), entry, 8 if wide else 4)[0]
            length = struct.unpack_from(order + ("Q" if wide else "I"), entry, 32 if wide else 16)[0]
            require(length == 24 and start + length <= total, "invalid MIPS ABI flags")
            stream.seek(start)
            abi = stream.read(length)
            require(len(abi) == length and abi[:2] == b"\0\0", "unknown MIPS ABI flags")
            revision = {0x50000000: 1, 0x70000000: 2}.get(flags & 0xf0000000)
            expected_registers = {1: 1, 3: 0}.get(abi[7])
            if (not wide and (abi[2], abi[3], abi[4], abi[5], abi[6])
                    == (32, revision, 1, expected_registers, 0) and abi[8:16] == bytes(8)):
                float_abi = "soft" if abi[7] == 3 else "hard-double"
    require(1 in segment_types, "ELF has no loadable program segment")
    return Elf(64 if wide else 32, "little" if order == "<" else "big",
               machine, flags, float_abi, not segment_types.intersection({2, 3}))


# Asset names are selection rules only. The selected tag must actually list
# the asset, and its ELF and native test still need to pass.
def platform_asset(elf, firmware, cpu, *, mips_fpu=False, x86_sse2=False, arm_features=frozenset()):
    platform = (elf.machine, elf.bits, elf.endian)
    if platform in {(62, 64, "little"), (3, 32, "little")}:
        if (platform[0] == 62 and firmware == "x86_64" and cpu == "x86_64" and elf.flags == 0):
            return "64"
        if (platform[0] == 3 and firmware == "i386_pentium4"
                and cpu == "i686" and elf.flags == 0 and x86_sse2):
            return "32"
    if (platform == (183, 64, "little") and cpu == "aarch64" and elf.flags == 0
            and re.fullmatch(r"aarch64_[a-z0-9_-]+", firmware)):
        return "arm64-v8a"
    if (platform == (40, 32, "little") and elf.flags & 0xff000000 == 0x05000000
            and elf.float_abi in {"soft", "hard"}):
        if (cpu == "armv7l" and arm_features & {"vfpv3", "vfpv3d16", "vfpv4"}
                and re.fullmatch(r"arm_cortex-a(?:5|7|8|9|15|17)(?:_[a-z0-9_-]+)?", firmware)):
            return "arm32-v7a"
        if cpu == "armv6l" and "vfp" in arm_features and firmware in {"arm_arm1176jzf-s_vfp", "arm_arm1176jzf-s"}:
            return "arm32-v6"
        if cpu == "armv5tel" and elf.float_abi == "soft" and firmware in {"arm_arm926ej-s", "arm_xscale"}:
            return "arm32-v5"
    if (elf.machine == 8 and elf.bits == 32 and cpu == "mips"
            and elf.flags & MIPS_ABI_MASK in {0x50001000, 0x70001000}
            and (elf.float_abi == "soft" or elf.float_abi == "hard-double" and mips_fpu)):
        little = elf.endian == "little"
        if re.fullmatch(("mipsel" if little else "mips") + r"_(?:24kc|74kc|4kec)", firmware):
            return ("mips32le" if little else "mips32") + ("-softfloat" if elf.float_abi == "soft" else "")
    if (platform == (243, 64, "little") and cpu == "riscv64"
            and firmware == "riscv64_riscv64" and elf.flags in {4, 5}):
        return "riscv64"
    raise GateError("unsupported or ambiguous router CPU/ELF/ABI")


def check_candidate(user, candidate):
    require(candidate.static and (candidate.bits, candidate.endian, candidate.machine)
            == (user.bits, user.endian, user.machine), "candidate ELF platform mismatch")
    if user.machine == 8:
        require(candidate.flags & MIPS_ABI_MASK in {0x50001000, 0x70001000}
                and candidate.flags & MIPS_ABI_MASK <= user.flags & MIPS_ABI_MASK
                and candidate.float_abi == user.float_abi, "candidate MIPS ABI mismatch")
    elif user.machine == 40:
        require(candidate.flags & 0xff000000 == 0x05000000
                and candidate.float_abi == user.float_abi, "candidate ARM EABI/float mismatch")
    elif user.machine == 243:
        require(candidate.flags in {4, 5} and candidate.flags <= user.flags, "candidate RISC-V float/ABI mismatch")
    else:
        require(candidate.flags == 0, "unexpected ELF ABI flags")


class AssetRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 2

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urllib.parse.urlsplit(newurl)
        require(url.scheme == "https" and url.netloc in REDIRECT_HOSTS and not url.fragment,
                "unexpected release asset redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(meta, target, maximum):
    size, url = meta["size"], meta["url"]
    require(0 < size <= maximum and url.startswith(ASSET_BASE), "release download exceeds limits")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), AssetRedirect())
    deadline = time.monotonic() + 45
    digest = hashlib.sha256()
    with opener.open(url, timeout=8) as response:
        require(response.status == 200 and response.headers.get("Content-Encoding", "identity") == "identity",
                "release download unavailable")
        remaining = size
        while remaining:
            require(time.monotonic() < deadline, "release download timed out")
            data = response.read1(min(65536, remaining))
            require(data, "incomplete release download")
            target.write(data)
            digest.update(data)
            remaining -= len(data)
        require(not response.read(1), "release size mismatch")
    return digest.hexdigest()


def release_archive(release, asset):
    name = "Xray-linux-" + asset + ".zip"
    assets = release["assets"]
    archive = assets.get(name)
    require(archive and archive["size"] <= MAX_ARCHIVE, "official archive missing or oversized")
    checksum = archive.get("digest")
    checksum_source = TAG_RELEASE + release["version"]
    if checksum is not None:
        require(isinstance(checksum, str) and DIGEST.fullmatch(checksum), "invalid official SHA256")
    else:
        sidecar = assets.get(name + ".dgst")
        require(sidecar, "official SHA256 unavailable")
        content = io.BytesIO()
        download(sidecar, content, 8192)
        checksum_source = sidecar["url"]
        prefix = rb"SHA(?:2-|-)?256"
        label = re.escape(name.encode("ascii"))
        pattern = rb"(?im)^" + prefix + rb"(?:[ \t]+Digest|\(" + label + rb"\))?[:=][ \t]*([0-9a-f]{64})[ \t]*\r?$"
        matches = re.findall(pattern, content.getvalue())
        require(len(matches) == 1, "missing or ambiguous SHA256 in official digest")
        checksum = "sha256:" + matches[0].decode("ascii").lower()
    return archive, checksum[7:], checksum_source


def archive_members(archive):
    files = {}
    expanded = 0
    for member in archive.infolist():
        name = member.orig_filename
        require(len(files) < 32 and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name)
                and name not in files and name == member.filename, "unsafe archive member name")
        mode = stat.S_IFMT(member.external_attr >> 16)
        require(mode in {0, stat.S_IFREG} and not member.flag_bits & 1
                and member.compress_type in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED},
                "unsafe archive member type")
        files[name] = member
        expanded += member.file_size
        require(expanded <= MAX_EXPANDED, "archive expansion exceeds limit")
    require("xray" in files and all(files[name].file_size > 0 for name in FILES & files.keys()),
            "archive has no valid candidate")
    return files


def extract(archive, members, destination):
    manifest = {}
    for name in sorted(FILES & members.keys()):
        member = members[name]
        digest = hashlib.sha256()
        with archive.open(member) as source, (destination / name).open("xb") as target:
            remaining = member.file_size
            while remaining:
                data = source.read(min(65536, remaining))
                require(data, "incomplete archive member")
                target.write(data)
                digest.update(data)
                remaining -= len(data)
            require(not source.read(1), "archive member size mismatch")
            os.fchmod(target.fileno(), 0o700 if name == "xray" else 0o600)
            os.fsync(target.fileno())
        manifest[name] = {"size": member.file_size, "sha256": digest.hexdigest()}
    return manifest


def mount_type(path):
    matches = []
    for row in Path("/proc/self/mountinfo").read_text().splitlines():
        left, right = row.split(" - ", 1)
        mount = re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), left.split()[4])
        if path == Path(mount) or Path(mount) in path.parents:
            matches.append((len(mount), right.split()[0]))
    require(matches, "filesystem type unavailable")
    longest = max(length for length, _ in matches)
    types = {kind for length, kind in matches if length == longest}
    require(len(types) == 1, "filesystem type ambiguous")
    return types.pop()


def available(path, *, executable=False):
    usage = os.statvfs(path)
    require(usage.f_frsize > 0 and not usage.f_flag & os.ST_RDONLY, "storage is unavailable")
    require(not executable or not usage.f_flag & os.ST_NOEXEC, "scratch filesystem disallows candidate execution")
    return usage.f_bavail * usage.f_frsize


def preflight(runtime, flash, active_size, download_size, expanded=0, executable_size=0, *, retained=False):
    require(mount_type(runtime) == "tmpfs" and mount_type(flash) in FLASH_TYPES,
            "expected tmpfs scratch and supported persistent flash")
    mem = re.search(r"(?m)^MemAvailable:\s+([0-9]+) kB$", Path("/proc/meminfo").read_text())
    require(mem, "available RAM unknown")
    # MemAvailable is sampled again after download. The existing tmpfs
    # archive is already charged at that point. Reserve for the test root,
    # executable mappings and Go runtime as well as a future rollback copy.
    scratch_need = (expanded if expanded else download_size) + MAX_CONFIG + RESERVE
    ram_need = scratch_need + 2 * executable_size + 16 * MIB
    flash_need = active_size + RESERVE + (0 if retained else expanded)
    require(available(runtime, executable=True) >= scratch_need, "insufficient tmpfs")
    require(int(mem[1]) * 1024 >= ram_need, "insufficient available RAM")
    require(available(flash) >= flash_need, "insufficient flash including rollback reserve")


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def copy_verified(source, destination, metadata):
    digest = hashlib.sha256()
    remaining = metadata["size"]
    with input_file(source, private=True) as inp, destination.open("xb") as out:
        require(os.fstat(inp.fileno()).st_size == remaining, "staged size mismatch")
        while remaining:
            block = inp.read(min(remaining, 65536))
            require(block, "truncated staged file")
            remaining -= len(block)
            digest.update(block)
            out.write(block)
        require(not inp.read(1) and hmac.compare_digest(digest.hexdigest(), metadata["sha256"]),
                "staged checksum mismatch")


def sandbox_test(root, args, timeout, *, version=False):
    libc = ctypes.CDLL(None, use_errno=True)
    root_path = os.fsencode(root)

    def isolate():
        if libc.unshare(0x40000000) != 0:  # CLONE_NEWNET
            raise OSError(ctypes.get_errno(), "cannot isolate candidate network")
        os.chroot(root_path)
        os.chdir("/")
        os.setgroups([])
        os.setgid(65534)
        os.setuid(65534)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_FSIZE, (MIB, MIB))

    with tempfile.TemporaryFile(dir=root.parent) as output:
        try:
            result = subprocess.run(["/xray", *args], preexec_fn=isolate, start_new_session=True,
                                    stdin=subprocess.DEVNULL, stdout=output if version else subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=timeout,
                                    env={"XRAY_LOCATION_ASSET": "/", "GOMAXPROCS": "2",
                                         "GOMEMLIMIT": "16MiB"})
        except subprocess.SubprocessError:
            raise GateError("isolated candidate execution unavailable or timed out") from None
        require(result.returncode == 0, "candidate version command failed" if version
                else "candidate rejected active config")
        output.seek(0)
        return output.readline(4096)


def validate_payload(payload, document, context, user, config_bytes):
    with tempfile.TemporaryDirectory(prefix=".test-", dir=context.runtime) as temp:
        root = Path(temp) / "root"
        root.mkdir(mode=0o755)
        root.chmod(0o755)
        for name, metadata in document["files"].items():
            copy_verified(payload / name, root / name, metadata)
            (root / name).chmod(0o555 if name == "xray" else 0o444)
        with (root / "xray").open("rb") as stream:
            check_candidate(user, elf_identity(stream))
        (root / "config.json").write_bytes(config_bytes)
        (root / "config.json").chmod(0o444)
        line = sandbox_test(root, ["version"], 12, version=True)
        fields = line.split()
        require(fields[:2] == [b"Xray", document["version"][1:].encode("ascii")],
                "candidate version mismatch")
        sandbox_test(root, ["run", "-test", "-config", "/config.json"], 35)


def active_snapshot(context):
    active = identity(context.active)
    config = identity(context.config)
    proc = Path("/proc") / str(context.pid)
    running = (proc / "exe").stat()
    require(stat.S_ISREG(active.st_mode) and (running.st_dev, running.st_ino) ==
            (active.st_dev, active.st_ino) and 0 < active.st_size <= MAX_EXPANDED,
            "active binary identity mismatch")
    cmd = (proc / "cmdline").read_bytes().split(b"\0")
    require(cmd[1:] in ([b"run", b"-config", os.fsencode(context.config), b""],
                        [b"-config", os.fsencode(context.config), b""]), "active config identity mismatch")
    birth = process_stat(proc)[19]
    with input_file(context.config) as stream:
        require(os.path.samestat(os.fstat(stream.fileno()), config), "active config changed")
        data = stream.read(MAX_CONFIG + 1)
    require(process_stat(proc)[19] == birth, "active process changed")
    require(0 < len(data) <= MAX_CONFIG, "active config size outside limits")
    return (active, birth, data)


def catalog_for_asset(asset, *, entries=None):
    catalog = release_catalog(include_assets=True) if entries is None else entries
    result = []
    for release in catalog:
        entry = dict(release)
        entry["channel"] = "testing" if entry["testing"] else "stable"
        name = f"Xray-linux-{asset}.zip"
        archive = entry["assets"].get(name)
        entry["router_asset"] = name if archive else None
        entry["router_asset_status"] = (
            "architecture-unverified" if asset is None else
            "asset-missing" if not archive else
            "asset-oversized" if archive["size"] > MAX_ARCHIVE else
            "checksum-missing" if archive["digest"] is None and name + ".dgst" not in entry["assets"] else
            "checksum-invalid" if archive["digest"] is not None and
            (not isinstance(archive["digest"], str) or not DIGEST.fullmatch(archive["digest"])) else
            "validation-required"
        )
        result.append(entry)
    return result


class HubArtifactCache:
    """Cache two executables and extract one archive at a time. Bound open transfers separately."""
    def __init__(self, scratch):
        self.scratch = scratch
        self.lock = threading.Lock()
        self.transfers = threading.BoundedSemaphore(10)
        self.entries = OrderedDict()

    @contextmanager
    def operation(self, *, timeout=0):
        require(self.lock.acquire(timeout=timeout), "artifact preparation busy")
        try:
            yield
        finally:
            self.lock.release()

    def manifest(self, user, asset, version, channel, *, pinned=None, archive_pin=None):
        version_key(version)
        if pinned is not None and archive_pin is None:
            for key, (_, manifest) in self.entries.items():
                if key[:3] == (version, channel, asset) and manifest["xray"]["sha256"] == pinned:
                    return self.cached_manifest(user, key)
        release = release_for_tag(version)
        require(release["testing"] is (channel == "testing"), "release channel mismatch")
        archive, digest, source = release_archive(release, asset)
        require(archive_pin is None or digest == archive_pin, "pinned archive digest changed")
        key = (version, channel, asset, digest)
        if key not in self.entries:
            if len(self.entries) == 2:
                _, (expired, _) = self.entries.popitem(last=False)
                expired.cleanup()
            work = tempfile.TemporaryDirectory(prefix="router-core-", dir=self.scratch)
            try:
                with verified_archive(archive, digest, work.name) as (zipped, members):
                    require(members["xray"].file_size <= 32 * MIB, "router executable exceeds transfer limit")
                    files = extract(zipped, {"xray": members["xray"]}, Path(work.name))
                with (Path(work.name) / "xray").open("rb") as stream:
                    candidate = elf_identity(stream)
                check_candidate(user, candidate)
                metadata = files["xray"]
                manifest = {"schema": 1, "version": version, "channel": channel, "architecture": asset,
                            "archive_sha256": digest, "archive_size": archive["size"],
                            "checksum_source": source, "source": archive["url"], "xray": metadata}
                self.entries[key] = (work, manifest)
            except BaseException:
                work.cleanup()
                raise
        manifest = self.cached_manifest(user, key)
        require(manifest["archive_size"] == archive["size"], "official archive size changed")
        require(pinned is None or manifest["xray"]["sha256"] == pinned, "pinned executable digest changed")
        return manifest

    def cached_manifest(self, user, key):
        work, manifest = self.entries[key]
        with (Path(work.name) / "xray").open("rb") as stream:
            check_candidate(user, elf_identity(stream))
        self.entries.move_to_end(key)
        return manifest

    @contextmanager
    def transfer(self, user, asset, version, channel, archive_digest, binary_digest):
        require(self.transfers.acquire(timeout=20), "artifact transfer busy")
        try:
            with self.operation(timeout=20):
                stream, size = self.artifact(user, asset, version, channel, archive_digest, binary_digest,
                                             reload=True)
            # An open file on Linux remains readable even if its cache directory is evicted.
            with stream:
                yield stream, size
        finally:
            self.transfers.release()

    def artifact(self, user, asset, version, channel, archive_digest, binary_digest, *, reload=False):
        key = (version, channel, asset, archive_digest)
        if reload and key not in self.entries:
            self.manifest(user, asset, version, channel, pinned=binary_digest, archive_pin=archive_digest)
        require(key in self.entries, "artifact unavailable; request manifest")
        work, manifest = self.entries[key]
        require(hmac.compare_digest(manifest["xray"]["sha256"], binary_digest), "artifact digest mismatch")
        stream = (Path(work.name) / "xray").open("rb")
        try:
            check_candidate(user, elf_identity(stream))
            stream.seek(0)
            return stream, manifest["xray"]["size"]
        except BaseException:
            stream.close()
            raise


def hub_platform(inventory, features):
    elf = inventory["userspace_elf"]
    user = Elf(elf["class"], elf["endian"], elf["machine"], elf["flags"], elf["float_abi"], False)
    release = re.fullmatch(r"([0-9]+)\.([0-9]+)(?:\.[0-9]+)?", inventory["openwrt_release"])
    require(release and tuple(map(int, release.groups())) >= (23, 5), "unsupported OpenWrt release")
    asset = platform_asset(user, inventory["openwrt_arch"], inventory["machine"],
                           mips_fpu="mips-fpu" in features, x86_sse2="sse2" in features,
                           arm_features=frozenset(features))
    return user, asset


def selection():
    with Path("/bin/sh").open("rb") as stream:
        user = elf_identity(stream)
    firmware = Path("/etc/openwrt_release").read_text()
    arches = re.findall(r"(?m)^DISTRIB_ARCH='([a-z0-9_-]+)'$", firmware)
    releases = re.findall(r"(?m)^DISTRIB_RELEASE='([0-9]+)\.([0-9]+)(?:\.[0-9]+)?'$", firmware)
    require(len(arches) == len(releases) == 1 and tuple(map(int, releases[0])) >= (23, 5),
            "unsupported or unknown OpenWrt release")
    mips_fpu = False
    x86_sse2 = False
    arm_features = frozenset()
    if user.machine == 8 and user.float_abi == "hard-double":
        models = re.findall(r"(?im)^cpu model[ \t]*:([^\n]+)", Path("/proc/cpuinfo").read_text())
        mips_fpu = bool(models) and all(re.search(r"(?i)\bFPU V[0-9]", model) for model in models)
    if user.machine == 3:
        features = re.findall(r"(?m)^flags[ \t]*:([^\n]+)", Path("/proc/cpuinfo").read_text())
        x86_sse2 = bool(features) and all("sse2" in flags.split() for flags in features)
    if user.machine == 40:
        features = re.findall(r"(?m)^Features[ \t]*:([^\n]+)", Path("/proc/cpuinfo").read_text())
        if features:
            arm_features = frozenset.intersection(*(frozenset(row.split()) for row in features))
    return user, platform_asset(user, arches[0], os.uname().machine,
                                mips_fpu=mips_fpu, x86_sse2=x86_sse2, arm_features=arm_features)


def load_candidate(destination, version, channel, asset):
    require(stat.S_IMODE(identity(destination).st_mode) == 0o700, "unsafe candidate directory")
    with input_file(destination / "manifest.json", private=True) as stream:
        content = stream.read(8193)
    require(len(content) <= 8192, "manifest size exceeds limit")
    doc = json.loads(content)
    require(isinstance(doc, dict) and doc.get("schema") == 1 and doc.get("version") == version
            and doc.get("channel") == channel and doc.get("architecture") == asset
            and doc.get("source") == ASSET_BASE + version + "/Xray-linux-" + asset + ".zip"
            and doc.get("checksum_source") in (TAG_RELEASE + version, doc["source"] + ".dgst")
            and isinstance(doc.get("archive_sha256"), str) and DIGEST.fullmatch("sha256:" + doc["archive_sha256"])
            and type(doc.get("archive_size")) is int and 0 < doc["archive_size"] <= MAX_ARCHIVE
            and doc.get("validation") == {"elf_abi": True, "version": True, "config_test": True},
            "invalid candidate manifest")
    files = doc.get("files")
    require(isinstance(files, dict) and "xray" in files and files.keys() <= FILES,
            "invalid candidate manifest files")
    for entry in files.values():
        require(isinstance(entry, dict) and type(entry.get("size")) is int and 0 < entry["size"] <= MAX_EXPANDED
                and isinstance(entry.get("sha256"), str) and DIGEST.fullmatch("sha256:" + entry["sha256"]),
                "invalid candidate file metadata")
    require(sum(entry["size"] for entry in files.values()) <= MAX_EXPANDED, "invalid candidate total size")
    return doc


def verify_retained(destination, doc):
    for name, metadata in doc["files"].items():
        with input_file(destination / name, private=True) as stream:
            require(os.fstat(stream.fileno()).st_size == metadata["size"], "staged file integrity check failed")
            digest = hashlib.sha256()
            for block in iter(lambda: stream.read(65536), b""):
                digest.update(block)
            require(hmac.compare_digest(digest.hexdigest(), metadata["sha256"]), "staged file integrity check failed")


@contextmanager
def verified_archive(archive, digest, scratch):
    with tempfile.TemporaryFile(dir=scratch) as package:
        require(hmac.compare_digest(download(archive, package, MAX_ARCHIVE), digest),
                "official archive SHA256 mismatch")
        package.seek(0)
        # Limit central-directory allocation before ZipFile reads it, and
        # reject ZIP64 and archive comments in this release format.
        require(archive["size"] >= 22, "invalid ZIP length")
        package.seek(-22, os.SEEK_END)
        end = struct.unpack("<4s4H2IH", package.read(22))
        sig, disk, directory_disk, disk_count, count, size, offset, comment = end
        require(sig == b"PK\x05\x06" and disk == directory_disk == comment == 0
                and 0 < disk_count == count <= 32 and size <= 64 * 1024
                and offset + size == archive["size"] - 22, "invalid ZIP central directory")
        with zipfile.ZipFile(package) as zipped:
            yield zipped, archive_members(zipped)


def prepare(context, user, asset, destination, active):
    release = release_for_tag(context.version)
    require(release["testing"] is (context.channel == "testing"), "release is in a different channel")
    archive, digest, checksum_source = release_archive(release, asset)
    if os.path.lexists(destination):
        doc = load_candidate(destination, context.version, context.channel, asset)
        require(doc["archive_sha256"] == digest and doc["archive_size"] == archive["size"],
                "official release differs from retained candidate")
        return validate_retained(context, user, destination, doc, active)
    preflight(context.runtime, destination.parent, active[0].st_size, archive["size"])
    with verified_archive(archive, digest, context.runtime) as (zipped, members):
        expanded = sum(members[name].file_size for name in FILES & members.keys())
        preflight(context.runtime, destination.parent, active[0].st_size, 0, expanded, members["xray"].file_size)
        with tempfile.TemporaryDirectory(prefix=".prepare-", dir=destination.parent) as work:
            payload = Path(work) / "candidate"
            payload.mkdir(mode=0o700)
            files = extract(zipped, members, payload)
            doc = {"schema": 1, "version": context.version, "channel": context.channel,
                   "architecture": asset, "source": archive["url"], "archive_sha256": digest,
                   "checksum_source": checksum_source,
                   "archive_size": archive["size"], "files": files,
                   "validation": {"elf_abi": True, "version": True, "config_test": True}}
            validate_payload(payload, doc, context, user, active[2])
            require(active_snapshot(context) == active, "active instance changed during preparation")
            check_agent_locks(context.runtime)
            with (payload / "manifest.json").open("x") as stream:
                json.dump(doc, stream, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
            sync_dir(payload)
            require(not os.path.lexists(destination), "candidate already exists")
            payload.rename(destination)
            sync_dir(destination.parent)
            return doc


def validate_retained(context, user, destination, doc, active):
    expanded = sum(entry["size"] for entry in doc["files"].values())
    preflight(context.runtime, destination.parent, active[0].st_size, 0, expanded,
              doc["files"]["xray"]["size"], retained=True)
    validate_payload(destination, doc, context, user, active[2])
    require(active_snapshot(context) == active, "active instance changed during validation")
    check_agent_locks(context.runtime)
    return doc


def run(context):
    require(os.geteuid() == 0, "OpenWrt root required")
    if context.action == "catalog":
        try:
            _, asset = selection()
        except (GateError, OSError):
            asset = None
        return catalog_for_asset(asset)
    user, asset = selection()
    version_key(context.version)
    check_agent_locks(context.runtime)
    require(context.cache.name == "xray-cache", "persistent bootstrap cache unavailable")
    store = context.cache.parent / "xray-candidates"
    identity(context.cache.parent)
    if store.exists() or os.path.lexists(store):
        require(stat.S_IMODE(identity(store).st_mode) == 0o700, "unsafe staging directory")
    destination = store / (context.version + "-" + asset)
    if context.action == "status":
        if not os.path.lexists(destination):
            return {"status": "absent", "version": context.version, "architecture": asset}
        doc = load_candidate(destination, context.version, context.channel, asset)
        verify_retained(destination, doc)
        return doc
    identity(context.runtime)
    active = active_snapshot(context)
    if context.action == "validate":
        doc = load_candidate(destination, context.version, context.channel, asset)
        return validate_retained(context, user, destination, doc, active)
    preflight(context.runtime, context.cache.parent, active[0].st_size, 0)
    store.mkdir(mode=0o700, exist_ok=True)
    sync_dir(store.parent)
    return prepare(context, user, asset, destination, active)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("catalog", "prepare", "validate", "status"))
    parser.add_argument("--version")
    parser.add_argument("--channel", choices=("stable", "testing"), default="stable")
    parser.add_argument("--runtime", type=Path)
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--active", type=Path)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--pid", type=int)
    context = parser.parse_args()
    if context.action != "catalog" and not all((context.version, context.runtime, context.cache,
                                                 context.active, context.config)):
        parser.error("a pinned version and the agent's local context are required")
    if context.action in {"prepare", "validate"} and (context.pid is None or context.pid <= 1):
        parser.error("a running agent Xray instance is required")
    os.umask(0o077)

    def interrupted(_signum, _frame):
        raise GateError("preparation interrupted")

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    signal.signal(signal.SIGALRM, interrupted)
    signal.alarm(55)
    try:
        print(json.dumps(run(context), sort_keys=True))
    except (urllib.error.URLError, http.client.HTTPException):
        parser.exit(2, "XRAY PREPARE: BLOCKED — official release network request failed\n")
    except (GateError, RuntimeError) as exc:
        parser.exit(2, f"XRAY PREPARE: BLOCKED — {exc}\n")
    except (OSError, ValueError, zipfile.BadZipFile, EOFError, IndexError, struct.error):
        parser.exit(2, "XRAY PREPARE: BLOCKED — invalid data, I/O failure, or timeout\n")


if __name__ == "__main__":
    main()
