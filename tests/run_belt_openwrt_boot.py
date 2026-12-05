"""Run exact cache restoration on official signed OpenWrt userspace under QEMU user-mode."""
import gzip
import hashlib
import io
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
KEYRING = "fbae29d730f81c892f52e0ff00fe867444aeeae6"
USIGN = "c4c72b1b07945ee192361dc751291a7c98d6adcd"


def get(url):
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url, timeout=35) as response:
                return response.read(64 * 1024**2)
        except OSError:
            if attempt == 2:
                raise


def git_tree(repo, sha, dest):
    subprocess.run(["git", "init", "-q", dest], check=True)
    subprocess.run(["git", "-C", dest, "fetch", "-q", "--depth=1", "https://github.com/openwrt/" + repo, sha], check=True)
    subprocess.run(["git", "-C", dest, "checkout", "-q", "--detach", sha], check=True)


def extract(ipk, root):
    with tarfile.open(fileobj=io.BytesIO(ipk), mode="r:gz") as outer:
        inner = outer.extractfile("./data.tar.gz")
        with tarfile.open(fileobj=inner, mode="r:gz") as archive:
            # Only executable/library bytes needed by this test, never install
            # package scripts, uid bits, archive paths or special devices.
            for f in archive:
                name = f.name.removeprefix("./")
                if not re.fullmatch(r"(?:usr/)?(?:lib|s?bin)/[A-Za-z0-9._+-]+", name):
                    continue
                out = root / name
                out.parent.mkdir(parents=True, exist_ok=True)
                if f.isfile():
                    out.write_bytes(archive.extractfile(f).read())
                    out.chmod(f.mode & 0o755)
                elif f.issym() and re.fullmatch(r"(?:\.\./lib/|/lib/)?[A-Za-z0-9._+-]+", f.linkname):
                    out.unlink(missing_ok=True)
                    out.symlink_to(os.path.basename(f.linkname))


def device(tmp, version, arch, target, emulator):
    root = tmp / f"{version}-{arch}"
    root.mkdir()
    packages = {}
    base = f"https://downloads.openwrt.org/releases/{version}"
    for feed in [f"{base}/targets/{target}/packages", f"{base}/packages/{arch}/base"]:
        index = gzip.decompress(get(feed + "/Packages.gz"))
        (tmp / "Packages").write_bytes(index)
        (tmp / "Packages.sig").write_bytes(get(feed + "/Packages.sig"))
        subprocess.run([tmp / "verify", "-V", "-P", tmp / "keyring/usign", "-m", tmp / "Packages"], check=True)
        for block in index.decode().split("\n\n"):
            fields = dict(line.split(": ", 1) for line in block.splitlines() if ": " in line and not line.startswith(" "))
            name = fields.get("Package", "")
            if re.fullmatch(r"busybox|libc|libgcc1|uci|lib(?:uci|ubox|ubus|json-c|blobmsg-json)[0-9-]*", name):
                packages[name] = feed, fields
    # OpenWrt's ipkg-make-index.sh deliberately omits libc and kernel.
    # The target ImageBuilder ships these essential packages in its archive.
    target_url = f"{base}/targets/{target}"
    sums = get(target_url + "/sha256sums")
    (tmp / "sha256sums").write_bytes(sums)
    (tmp / "sha256sums.asc").write_bytes(get(target_url + "/sha256sums.asc"))
    subprocess.run(["gpg", "--homedir", tmp / "gpg", "--batch", "--verify",
                    tmp / "sha256sums.asc", tmp / "sha256sums"], check=True)
    name = "openwrt-imagebuilder-" + version + "-" + target.replace("/", "-") + ".Linux-x86_64.tar."
    digest, filename = next((h, f.lstrip("*")) for h, f in
                            (l.split() for l in sums.decode().splitlines()) if f.lstrip("*").startswith(name))
    artifact = tmp / filename
    with urllib.request.urlopen(target_url + "/" + filename, timeout=60) as response, artifact.open("wb") as stream:
        shutil.copyfileobj(response, stream)
    with artifact.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError("ImageBuilder digest mismatch")
    member, = [m for m in subprocess.check_output(["tar", "-tf", artifact], text=True).splitlines()
               if re.fullmatch(r"[^/]+/packages/libc_[^/]+\.ipk", m)]
    extract(subprocess.check_output(["tar", "-xOf", artifact, member]), root)
    artifact.unlink()
    for name in ("busybox", "uci"):
        if name not in packages:
            raise ValueError(f"{arch}: missing required package {name}")
    for feed, fields in packages.values():
        ipk = get(feed + "/" + fields["Filename"])
        if hashlib.sha256(ipk).hexdigest() != fields["SHA256sum"]:
            raise ValueError("Unsigned OpenWrt package bytes")
        extract(ipk, root)
    # Headers and configuration files supplied by the isolated fixture; all
    # shell applets, libc, UCI and Xray execute with the requested firmware ABI.
    for folder in ("etc/config", "etc/owrt-remote", "tmp/owrt-xray", "overlay/owrt-remote/xray-cache", "proc"):
        (root / folder).mkdir(parents=True, exist_ok=True)
    (root / "etc/openwrt_release").write_text(f"DISTRIB_ARCH='{arch}'\nDISTRIB_RELEASE='{version}'\n")
    (root / "etc/config/owrtremote").write_text("config owrtremote 'main'\n option xray_bin '/tmp/owrt-xray/xray'\n")
    def run(*args, capture=False):
        return subprocess.run(["proot", "-r", root, "-b", "/proc", "-b", "/dev", "-w", "/", "-q", emulator,
                               *args], env={**os.environ, "PATH": "/bin:/sbin:/usr/bin:/usr/sbin:" + os.environ["PATH"]},
                              check=True, timeout=120, stdout=subprocess.PIPE if capture else None)

    applets = "ash sh cat awk cut cp chmod date df dirname echo gzip grep head ln mkdir mktemp mv readlink rm rmdir sha256sum sleep sync tr wc".split()
    for name in applets:
        path = root / "bin" / name
        if not path.exists() and not path.is_symlink() and "/" not in name:
            path.symlink_to("busybox")
    uci = run("/sbin/uci", "-q", "get", "owrtremote.main.xray_bin", capture=True)
    assert uci.stdout.strip() == b"/tmp/owrt-xray/xray"
    tag = "v26.10.21"
    asset = f"openwrt-xray_26.10.21-1_{arch}.ipk"
    catalog = ROOT / "files/etc/owrt-remote/xray-trusted-catalog"
    subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", catalog.with_name("xray-update-public-key.pem"),
                    "-rawin", "-in", catalog, "-sigfile", str(catalog) + ".sig"], check=True)
    digest, = [line.split()[2] for line in catalog.read_text().splitlines() if line.startswith(f"{tag} {asset} ")]
    package = get(f"https://github.com/yichya/openwrt-xray/releases/download/{tag}/{asset}")
    assert hashlib.sha256(package).hexdigest() == digest
    extract(package, root)
    (root / "usr/bin/xray").rename(root / "tmp/owrt-xray/xray")
    binary = root / "tmp/owrt-xray/xray"
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    builder = runpy.run_path(str(ROOT / "scripts/prepare-belt-v126-agent.py"))
    src = builder["agent_source"]((ROOT / "files/usr/sbin/owrt-remote").read_text()).split('cmd="${1:-help}"')[0]
    # proot uses a host-backed directory in place of flash. The native test
    # exercises mount selection separately, here use only that mount seam.
    (root / "belt").write_text(src + '\nxray_cache_dir() { echo /overlay/owrt-remote/xray-cache; }\n'
                              'case "$1" in seal) belt_boot_prepare fresh "$2";; restore) belt_boot_ready restore;; esac\n')
    run("/bin/ash", "/belt", "seal", digest)
    for _ in range(2):
        shutil.rmtree(root / "tmp")
        (root / "tmp").mkdir()
        run("/bin/ash", "/belt", "restore")
        assert hashlib.sha256(binary.read_bytes()).hexdigest() == digest
        run("/tmp/owrt-xray/xray", "version")
    print(f"PASS OpenWrt {version} {arch} Xray {digest} two empty tmpfs starts", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        tmp = Path(work)
        git_tree("keyring", KEYRING, tmp / "keyring")
        (tmp / "gpg").mkdir(mode=0o700)
        subprocess.run(["gpg", "--homedir", tmp / "gpg", "--batch", "--import",
                        *sorted((tmp / "keyring/gpg").glob("*.asc"))], check=True)
        git_tree("usign", USIGN, tmp / "usign")
        subprocess.run(["gcc", "-O2", "-o", tmp / "verify",
                        *sorted((tmp / "usign").glob("*.c"))], check=True)
        for version in ("23.05.6", "24.10.5"):
            for arch, target, emulator in [("aarch64_cortex-a53", "mediatek/filogic", "qemu-aarch64-static"),
                                            ("mipsel_24kc", "ramips/mt7621", "qemu-mipsel-static")]:
                device(tmp, version, arch, target, shutil.which(emulator))
