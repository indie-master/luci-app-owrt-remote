#!/usr/bin/env python3
"""Check repository or distribution bytes without printing matched values."""
import argparse
import bz2
import gzip
import hashlib
import io
import ipaddress
import json
import lzma
import tempfile
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import zipfile

# Public fixed KATs in GnuTLS lib/crypto-selftests-pk.c at
# 2f04c14daa086889b4e85f7056c39d23766ddaa1 and tag 3.8.9
# (source blob 9d6aca4b490a83841e178d0072de7d1c161429d8).
# Exact PEM SHA256 only; every other PEM still blocks.
PUBLIC_SELF_TESTS = {
    "5a09eb5df3674472eda0077d83cbccef72692c3d052ab393368ac57295439c58",
    "fed7079dd4491609e4c996e232f366ac434fa4cc9df19df363391d079d470964",
    "7c4c63ee462e0e700cd9e29c8e0f730b3f1b484c4abdd83f1e69fcd477c061fa",
    "91ea1699ff6b1a34b4a1d500a9c75a808441e47b9ea68da6fb0195e01ce1dc61",
    "a4d138d7ef9748464117b44fb9c0a4b5b85a1599a127d02690abaa96d03c16e6",
    "d039c8119a029ab9f9c83c04d67002d887b6bc6026c4264402ab27cdf24cf138",
    "ef237ea8db4f2ae9ee100e8ced96d29b5dceb0e6a948443e6b8a00b1791f9ec9",
    "fa0b06a72461ec0a963dcfccb8d5b61bd88a6074fc7271573bff68ab86b8c1af",
}
PEM = re.compile(b"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----\\s+[A-Za-z0-9+/=\\r\\n]+-----END \\1-----")
SECRET_PATTERNS = {
    "private-key-material": rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----\s+[A-Za-z0-9+/=\r\n]{48,}",
    "provider-credential": rb"\b(?:gh[pousr]_[A-Za-z0-9]{28,}|github_pat_[A-Za-z0-9_]{55,}|AKIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{18,})\b",
    "literal-credential": rb"""(?im)^\s*["']?(?:hub_token|api_token|access_token|client_secret|ssh_password|password)["']?\s*[:=]\s*["']([a-z0-9._+/=-]{24,})["'](?:\s*[,#}]|\s*$)""",
    "ssh-key-material": rb"""(?m)^\s*(?:[a-z0-9._-]+\s+)?(?:ssh-(?:ed25519|rsa)|ecdsa-sha2-nistp(?:256|384|521))\s+AAAA[A-Za-z0-9+/]{58,}={0,3}(?:\s|$)""",
    "credential-in-endpoint": rb"https?://[^\s/@:<>$\"']{1,80}:[A-Za-z0-9_+/-]{12,}@[A-Za-z0-9.-]+",
}
ADDRESS = re.compile(
    rb"""(?im)\b(?:vps_host|public_url|hub_url|vpsHost)\b["']?\s*[:=]\s*["'](?:https?://)?([a-z0-9][a-z0-9.-]*\.[a-z0-9.-]+)(?=[:/"'])"""
)
DOC_SUFFIX = (".example", ".example.net", ".example.com", ".example.org", ".test", ".invalid", ".localhost")
LIM = 320 * 1024**2
TOTAL = 3 * 1024**3


class Gate:
    def __init__(self, deny=None):
        self.rules = {key: re.compile(value) for key, value in SECRET_PATTERNS.items()}
        self.deny = [word.casefold().encode() for group in (deny or {}).values() for word in group if word]
        self.hits = set()
        self.expanded = 0

    def types(self, raw):
        found = set()
        for kind, pattern in self.rules.items():
            body = raw
            if kind == "private-key-material" and b"PRIVATE KEY-----" in raw:
                body = PEM.sub(
                    lambda m: b"" if hashlib.sha256(m[0]).hexdigest() in PUBLIC_SELF_TESTS else m[0], raw
                )
            if pattern.search(body):
                found.add(kind)
        if self.deny:
            lower = raw.decode("utf-8", "replace").casefold().encode() if not raw.isascii() else raw.lower()
            if any(word in lower for word in self.deny):
                found.add("operator-inventory")
        for host in ADDRESS.findall(raw):
            host = host.decode("ascii").lower().rstrip(".")
            if host in {"example.com", "example.net", "example.org", "localhost"} or host.endswith(
                DOC_SUFFIX
            ):
                continue
            try:
                addr = ipaddress.ip_address(host)
                if not addr.is_global:
                    continue
            except ValueError:
                pass
            found.add("installation-endpoint")
        return found

    def scan(self, name, data, depth=0):
        self.expanded += len(data)
        if self.expanded > TOTAL or len(data) > LIM or depth > 7:
            raise ValueError("archive inspection limit exceeded")
        path_types = self.types(os.fsencode(name))
        display = "[redacted path]" if path_types else name
        for issue in path_types | self.types(data):
            self.hits.add((issue, display))
        if data.startswith(b"PK\x03\x04"):
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for item in archive.infolist():
                    if item.file_size > LIM or item.flag_bits & 1:
                        raise ValueError("oversized or encrypted ZIP entry")
                    if not item.is_dir():
                        self.scan(display + "!" + item.filename, archive.read(item), depth + 1)
        elif data.startswith(b"\x1f\x8b"):
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as zipped:
                body = zipped.read(LIM + 1)
            self.scan(display + "!gzip", body, depth + 1)
        elif data[257:262] == b"ustar":
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
                for item in archive:
                    if item.size > LIM:
                        raise ValueError("oversized TAR entry")
                    body = archive.extractfile(item).read() if item.isfile() else os.fsencode(item.linkname)
                    self.scan(display + "!" + item.name, body, depth + 1)
        elif data.startswith((b"\xfd7zXZ\x00", b"BZh")):
            opener = lzma.LZMAFile if data.startswith(b"\xfd") else bz2.BZ2File
            with opener(io.BytesIO(data)) as stream:
                self.scan(display + "!compressed", stream.read(LIM + 1), depth + 1)
        elif data.startswith(b"!<arch>\n"):
            offset = 8
            while offset < len(data):
                header = data[offset : offset + 60]
                if header[58:60] != b"`\n":
                    raise ValueError("invalid ar package")
                size = int(header[48:58].strip())
                offset += 60
                if size < 0 or offset + size > len(data):
                    raise ValueError("invalid ar entry")
                self.scan(
                    display + "!" + os.fsdecode(header[:16].strip()),
                    data[offset : offset + size],
                    depth + 1,
                )
                offset += size + size % 2
        elif data.startswith(b"\x28\xb5\x2f\xfd"):
            with tempfile.TemporaryFile() as packed:
                packed.write(data)
                packed.seek(0)
                with subprocess.Popen(
                    ["zstd", "-qdc"], stdin=packed, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
                ) as proc:
                    body = proc.stdout.read(LIM + 1)
                    if len(body) > LIM:
                        proc.kill()
                    if proc.wait() or len(body) > LIM:
                        raise ValueError("invalid or oversized zstd stream")
                self.scan(display + "!zstd", body, depth + 1)

    def file(self, path, label):
        if path.is_symlink():
            self.scan(label, os.fsencode(os.readlink(path)))
        elif not path.is_file() or path.stat().st_size > LIM:
            raise ValueError("unsupported or oversized file")
        else:
            self.scan(label, path.read_bytes())


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument(
        "--deny-file", type=Path, help="Local JSON mapping of categories to installation strings"
    )
    cli.add_argument("--source", action="store_true", help="Tracked source tree")
    cli.add_argument("paths", type=Path, nargs="*")
    args = cli.parse_args()
    if not (args.source or args.paths):
        cli.error("select source or a package")
    gate = Gate(json.loads(args.deny_file.read_text()) if args.deny_file else {})
    if args.source:
        for name in subprocess.check_output(["git", "ls-files", "-z"]).split(b"\0")[:-1]:
            path = Path(os.fsdecode(name))
            if path.exists() or path.is_symlink():
                gate.file(path, path.as_posix())
    for path in args.paths:
        if path.is_dir() and not path.is_symlink():
            for child in path.rglob("*"):
                if not child.is_dir() or child.is_symlink():
                    gate.file(child, str(child.relative_to(path)))
        else:
            gate.file(path, path.name)
    print(json.dumps({"findings": sorted(gate.hits)}, ensure_ascii=True))
    return bool(gate.hits)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, EOFError, ValueError, tarfile.TarError, zipfile.BadZipFile):
        sys.exit("Privacy Gate could not inspect all inputs")
