"""Import an existing nginx/Certbot TLS pair into an isolated immutable slot.

Only literal paths from nginx's tested configuration or standard Certbot
lineages are candidates. Browser requests supply a hostname, never a path.
Managed ACME uses a separately configured project-owned Certbot lineage.
No external certificate or existing slot is overwritten.
"""
from __future__ import annotations
import hashlib
import os
import re
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import tempfile

from secure_certificate_inventory import inspect_pair, MOUNTED_TLS, CONTAINER_TLS
from secure_ingress import domain
from secure_publication_transaction import atomic, sync_directory
from transport_profiles import ProfileError

SOURCE_ROOTS = (Path("/etc/nginx"), Path("/etc/letsencrypt"), Path("/opt/ssl-renewal"))
CERTBOT = Path("/etc/letsencrypt/live")
MAX_PEM = 1024 * 1024
MANAGED_SLOT = re.compile(r"managed-import-([0-9a-f]{64})")


def verify_managed_slot(directory, reader_gid):
    """A stack API provisioned slot can change only by selecting a new digest."""
    directory = Path(directory)
    match = MANAGED_SLOT.fullmatch(directory.name)
    if not match or directory.is_symlink() or not directory.is_dir():
        raise ProfileError("invalid managed certificate slot")
    info = directory.stat()
    if (info.st_uid != os.geteuid() or info.st_gid != reader_gid or info.st_mode & 0o777 != 0o710
            or {entry.name for entry in directory.iterdir()} != {"fullchain.pem", "privkey.pem"}):
        raise ProfileError("invalid managed certificate slot permissions")
    certificate, private = directory / "fullchain.pem", directory / "privkey.pem"
    for path, mode in ((certificate, 0o644), (private, 0o640)):
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                or info.st_mode & 0o777 != mode or (path == private and info.st_gid != reader_gid)):
            raise ProfileError("invalid managed certificate file")
    data = read_pem(certificate, [directory]) + b"\0" + read_pem(private, [directory])
    if hashlib.sha256(data).hexdigest() != match[1]:
        raise ProfileError("managed certificate slot digest mismatch")



def nginx_pairs(raw):
    """Conservatively recognize adjacent literal certificate/key directives."""
    pending = None
    pairs = []
    for line in raw.decode("utf-8", errors="strict").splitlines():
        if line.lstrip().startswith("# configuration file ") or "{" in line or "}" in line:
            pending = None
        stripped = line.strip()
        if not stripped.startswith(("ssl_certificate ", "ssl_certificate_key ")):
            continue
        try:
            words = shlex.split(stripped, comments=True)
        except ValueError:
            pending = None
            continue
        if len(words) != 2 or not words[1].endswith(";"):
            pending = None
            continue
        path = words[1][:-1]
        if not path.startswith("/") or "$" in path or any(c in path for c in "\r\n\0"):
            pending = None
            continue
        if words[0] == "ssl_certificate":
            pending = Path(path)
        elif pending is not None:
            pairs.append((pending, Path(path)))
            pending = None
        if len(pairs) > 128:
            raise ProfileError("nginx certificate inventory exceeds limit")
    return pairs


def discover_pairs():
    try:
        checked = subprocess.run(["/usr/sbin/nginx", "-T"], capture_output=True,
                                 timeout=15, check=True)
    except (OSError, subprocess.SubprocessError):
        # Host nginx is optional in the supported deployment modes.
        pairs = []
    else:
        if not checked.stdout or len(checked.stdout) > 16 * 1024 * 1024:
            raise ProfileError("nginx inventory exceeds limit")
        pairs = nginx_pairs(checked.stdout)
    if CERTBOT.is_dir():
        for entry in sorted(CERTBOT.iterdir()):
            if entry.is_dir() and not entry.is_symlink():
                pairs.append((entry / "fullchain.pem", entry / "privkey.pem"))
            if len(pairs) > 256:
                raise ProfileError("certificate inventory exceeds limit")
    return pairs


def read_pem(path, roots):
    resolved = Path(path).resolve(strict=True)
    if not any(resolved.is_relative_to(Path(r).resolve()) for r in roots):
        raise ProfileError("source outside approved certificate roots")
    # Every resolved ancestor must be trusted against non-root replacement.
    for parent in (resolved.parent, *resolved.parent.parents):
        info = parent.stat()
        if info.st_uid != os.geteuid() or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX):
            raise ProfileError("untrusted certificate source directory")
    fd = os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o022 or not 0 < info.st_size <= MAX_PEM):
            raise ProfileError("unsafe certificate source file")
        data = stream.read(MAX_PEM + 1)
        if not 0 < len(data) <= MAX_PEM:
            raise ProfileError("certificate source exceeds limit")
        return data


def import_certificate(hostname, *, root=MOUNTED_TLS, pairs=None, roots=SOURCE_ROOTS, reader_gid=None):
    name = domain(hostname)
    root = Path(root)
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ProfileError("unsafe dedicated TLS mount")
    for certificate, key in (discover_pairs() if pairs is None else pairs):
        try:
            cert_bytes = read_pem(certificate, roots)
            key_bytes = read_pem(key, roots)
        except (OSError, ProfileError):
            continue
        # Immutable slots avoid replacing a pair used by an existing profile.
        slot = ("import-" if reader_gid is None else "managed-import-") + hashlib.sha256(cert_bytes + b"\0" + key_bytes).hexdigest()
        destination = root / slot
        if (reader_gid is not None and not destination.exists()
                and sum(1 for entry in root.iterdir() if MANAGED_SLOT.fullmatch(entry.name)) >= 32):
            raise ProfileError("managed certificate slots reached capacity")
        # Keep an interrupted import outside the live mount and its release scan.
        stage_parent = root if reader_gid is None else root.parent
        temp = Path(tempfile.mkdtemp(prefix=".ro-tls-", dir=stage_parent))
        try:
            atomic(temp / "fullchain.pem", cert_bytes, 0o644)
            owner = None if reader_gid is None else (os.geteuid(), reader_gid)
            atomic(temp / "privkey.pem", key_bytes, 0o600 if owner is None else 0o640, owner)
            if owner is not None:
                os.chown(temp, *owner)
                temp.chmod(0o710)
            try:
                inspect_pair(name, temp/"fullchain.pem", temp/"privkey.pem", roots=[temp])
            except ProfileError:
                continue
            try:
                os.rename(temp, destination)
            except OSError:
                # Existing slot must be identical. Never overwrite or follow
                # a symlink placed at the content-addressed destination.
                if not destination.is_dir() or destination.is_symlink():
                    raise
                existing = destination.lstat()
                if (existing.st_uid != os.geteuid() or existing.st_mode & 0o067
                        or (reader_gid is not None and
                            (existing.st_gid != reader_gid or (destination/"privkey.pem").stat().st_gid != reader_gid))):
                    raise ProfileError("unsafe existing TLS slot")
                if (read_pem(destination/"fullchain.pem",[root]) != cert_bytes
                        or read_pem(destination/"privkey.pem",[root]) != key_bytes):
                    raise ProfileError("existing TLS slot integrity mismatch")
            if reader_gid is not None:
                verify_managed_slot(destination, reader_gid)
            sync_directory(root)
            return {"server_name":name,
                    "certificate_file":str(CONTAINER_TLS/slot/"fullchain.pem"),
                    "key_file":str(CONTAINER_TLS/slot/"privkey.pem"),
                    "imported":True,"applied":False}
        finally:
            if temp.exists():
                shutil.rmtree(temp)
    raise ProfileError("no valid existing certificate found in approved source directories")

def issue_acme(stack, hostname):
    """Issue or renew a dedicated DNS-01 lineage without touching system Certbot."""
    from stack_runtime import protected

    name = domain(hostname)
    email = stack.config.get("RO_ACME_EMAIL", "")
    credentials = stack.config.get("RO_ACME_DNS_CLOUDFLARE_INI", "")
    if not credentials or not re.fullmatch(r"[A-Za-z0-9_.+-]{1,64}@[A-Za-z0-9.-]{1,253}", email):
        raise ProfileError("managed ACME requires explicit email and DNS-01 configuration")
    ini = protected(Path(credentials))
    if not ini.is_file() or ini.stat().st_mode & 0o077:
        raise ProfileError("ACME credentials file must be root-private")
    home = stack.transport_store / "acme"
    for folder in (home, home / "config", home / "work", home / "logs"):
        folder.mkdir(mode=0o700, exist_ok=True)
        if not protected(folder).is_dir() or folder.stat().st_mode & 0o077:
            raise ProfileError("ACME state directories must be root-private")
    config = home / "config"
    command = [
        "/usr/bin/certbot", "certonly", "--config", "/dev/null",
        "--config-dir", str(config), "--work-dir", str(home / "work"), "--logs-dir", str(home / "logs"),
        "--server", "https://acme-v02.api.letsencrypt.org/directory",
        "--non-interactive", "--agree-tos", "--email", email, "--keep-until-expiring",
        "--dns-cloudflare", "--dns-cloudflare-credentials", str(ini),
        "--dns-cloudflare-propagation-seconds", "30", "--cert-name", name, "-d", name,
    ]
    stack.guard()
    try:
        subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       env={"PATH": "/usr/bin:/bin", "HOME": str(home), "LC_ALL": "C"},
                       timeout=120, check=True)
    except (OSError, subprocess.SubprocessError):
        raise ProfileError("managed ACME issuance or renewal failed") from None
    stack.guard()
    return config, config / "live" / name


def managed_acme(stack, hostname, *, reader_gid):
    """Issue/renew a dedicated DNS-01 lineage and snapshot it for review."""
    config, lineage = issue_acme(stack, hostname)
    return import_certificate(hostname, root=Path(stack.config["RO_TLS_DIR"]), reader_gid=reader_gid,
                              pairs=[(lineage / "fullchain.pem", lineage / "privkey.pem")], roots=[config])
