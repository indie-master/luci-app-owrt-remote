"""Run exact cache restoration on official signed OpenWrt userspace under QEMU user-mode."""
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
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
KEYRING = "fbae29d730f81c892f52e0ff00fe867444aeeae6"


def get(url):
    mirrors = [url]
    if url.startswith("https://downloads.openwrt.org/releases/"):
        mirrors.append(url.replace("downloads.openwrt.org", "archive.openwrt.org", 1))
    for attempt in range(5):
        try:
            with urllib.request.urlopen(mirrors[attempt % len(mirrors)], timeout=45) as response:
                return response.read(64 * 1024**2)
        except OSError:
            if attempt == 4:
                raise
            time.sleep(2 ** attempt)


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


def device(tmp, version, arch, target):
    root = tmp / f"{version}-{arch}"
    root.mkdir()
    target_url = f"https://downloads.openwrt.org/releases/{version}/targets/{target}"
    sums = get(target_url + "/sha256sums")
    (tmp / "sha256sums").write_bytes(sums)
    (tmp / "sha256sums.asc").write_bytes(get(target_url + "/sha256sums.asc"))
    subprocess.run(["gpg", "--homedir", tmp / "gpg", "--batch", "--verify",
                    tmp / "sha256sums.asc", tmp / "sha256sums"], check=True)
    board = "glinet_gl-mt6000" if arch == "aarch64_cortex-a53" else "netis_n6"
    filename = f"openwrt-{version}-{target.replace('/', '-')}-{board}-squashfs-sysupgrade.bin"
    digest, = [h for h, f in (l.split() for l in sums.decode().splitlines()) if f.lstrip("*") == filename]
    image = get(target_url + "/" + filename)
    if hashlib.sha256(image).hexdigest() != digest:
        raise ValueError("Signed firmware digest mismatch")
    with tarfile.open(fileobj=io.BytesIO(image), mode="r:*") as archive:
        fs, = [m for m in archive if m.isfile() and re.fullmatch(r"sysupgrade-[^/]+/root", m.name)]
        (tmp / "root.squashfs").write_bytes(archive.extractfile(fs).read())
    subprocess.run(["unsquashfs", "-no-progress", "-no-xattrs", "-f", "-d", root, tmp / "root.squashfs",
                    "bin", "sbin", "lib", "usr/bin", "usr/sbin", "usr/lib", "etc/openwrt_release"], check=True)
    info = (root / "etc/openwrt_release").read_text()
    if f"DISTRIB_ARCH='{arch}'" not in info or f"DISTRIB_RELEASE='{version}'" not in info:
        raise ValueError("Firmware identity mismatch")
    (root / "var").symlink_to("tmp")
    (root / "etc/mtab").symlink_to("/proc/mounts")
    # Give the extracted firmware a private UCI configuration and empty tmpfs.
    for folder in ("etc/config", "etc/owrt-remote", "tmp/owrt-xray", "overlay/owrt-remote/xray-cache", "proc", "dev"):
        (root / folder).mkdir(parents=True, exist_ok=True)
    (root / "etc/config/owrtremote").write_text("config owrtremote 'main'\n option xray_bin '/tmp/owrt-xray/xray'\n")
    def run(*args, capture=False):
        # Private mounts disappear when this individual invocation exits. The
        # real firmware loader and registered static QEMU execute child tools,
        # including 32-bit MIPS UCI. No ptrace syscall translation is involved.
        shell = 'mount --bind "$1" "$1" && mount --bind "$1/tmp" "$1/tmp" && mount -t proc -o ro,nosuid,nodev,noexec proc "$1/proc" && mount --bind /dev "$1/dev" && exec chroot "$@"'
        return subprocess.run(["unshare", "--mount", "--propagation", "private", "sh", "-ec", shell,
                               "firmware", root, *args], env={**os.environ, "PATH": "/bin:/sbin:/usr/bin:/usr/sbin"},
                              check=True, timeout=180, stdout=subprocess.PIPE if capture else None)

    uci = run("/sbin/uci", "get", "owrtremote.main.xray_bin", capture=True)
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
                              'case "$1" in seal) belt_boot_prepare fresh "$2";; restore) belt_boot_ready restore;; recovery) belt_recovery_core;; esac\n')
    run("/bin/ash", "/belt", "seal", digest)
    for _ in range(2):
        shutil.rmtree(root / "tmp")
        (root / "tmp").mkdir()
        run("/bin/ash", "/belt", "restore")
        assert hashlib.sha256(binary.read_bytes()).hexdigest() == digest
        run("/tmp/owrt-xray/xray", "version")
    # Historical offline recovery has no Router Orchestrator identity record, no old agent,
    # no live procd process. Use only its one independently reviewed cache.
    (root / "etc/owrt-remote/belt-xray-boot.identity").unlink()
    binary.unlink()
    run("/bin/ash", "/belt", "recovery")
    assert hashlib.sha256(binary.read_bytes()).hexdigest() == digest
    if arch == "aarch64_cortex-a53":
        # Reproduce the already-deployed sequence 3 offline rescue. Device
        # and backup identities stay authoritative; do not start a service.
        assert digest == "2cf594abb603c59a4bcf664bdf87b9638bf50a966578eba1e8143a547b8da179"
        backup = root / "etc/owrt-remote/belt-fork-3-backup"
        backup.mkdir()
        (backup / "xray-binary.sha256").write_text(digest + "\n")
        stamp = hashlib.sha256((backup / "xray-binary.sha256").read_bytes()).hexdigest()
        (backup / "runtime.sha256").write_text(stamp + "  xray-binary.sha256\n")
        version_dir = root / "usr/share/owrt-remote"
        version_dir.mkdir(parents=True, exist_ok=True)
        (version_dir / "belt-agent-build").write_text("3 990ed6897bdaf0c3208c37b746b048e16ff39f87\n")
        (root / "etc/xray").mkdir(exist_ok=True)
        (root / "etc/xray/owrt-remote-client.json").write_text('{"outbounds":[{"protocol":"freedom"}]}')
        with (root / "etc/config/owrtremote").open("a") as f:
            f.write(" option enabled '1'\n")
        shutil.copyfile(ROOT / "tools/recover_belt_xray.sh", root / "rescue.sh")
        binary.unlink()
        run("/bin/ash", "/rescue.sh", "--check")
        assert not binary.exists()
    print(f"PASS OpenWrt {version} {arch} Xray {digest} two empty tmpfs starts", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=os.environ.get("BELT_FIRMWARE_TMP")) as work:
        tmp = Path(work)
        git_tree("keyring", KEYRING, tmp / "keyring")
        (tmp / "gpg").mkdir(mode=0o700)
        subprocess.run(["gpg", "--homedir", tmp / "gpg", "--batch", "--import",
                        *sorted((tmp / "keyring/gpg").glob("*.asc"))], check=True)
        # Exact ARM userspace reported on both failing devices.
        device(tmp, "24.10.4", "aarch64_cortex-a53", "mediatek/filogic")
        for version in ("23.05.6", "24.10.5"):
            for arch, target in [("mipsel_24kc", "ramips/mt7621"), ("aarch64_cortex-a53", "mediatek/filogic")]:
                device(tmp, version, arch, target)
