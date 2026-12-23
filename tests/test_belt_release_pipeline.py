"""Router Orchestrator catalog, upstream intake, package identity and host inspection."""
import importlib.util
import json
import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tarfile
import unittest
import zipfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "docker/hub"))
from belt_release import ASSETS, COMPATIBILITY, file_info, fingerprint, verify, verify_asset
import belt_fleet_update


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


pipeline = module("belt_candidate", "scripts/belt-release.py")
sync = module("belt_sync", "scripts/belt-upstream-sync.py")
host = module("belt_host", "tools/belt_host_preflight.py")


class BeltReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.private = self.root / "private"
        self.key = self.root / "public"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", self.private], check=True)
        subprocess.run(["openssl", "pkey", "-in", self.private, "-pubout", "-out", self.key], check=True)
        self.data = json.loads((ROOT / "deploy/belt/release-input.json").read_text())
        self.data.update(schema=1, revision="a" * 40, docker_image_id="sha256:" + "a" * 64,
                         compatibility=COMPATIBILITY, assets={})
        for name in ASSETS:
            asset = self.root / name
            asset.write_text(name)
            self.data["assets"][name] = file_info(asset)

    def verify(self, **kwargs):
        path = self.root / "catalog"
        raw = json.dumps(self.data).encode()
        path.write_bytes(raw)
        pipeline.builder.sign(self.private, path)
        return verify(raw, (self.root / "catalog.sig").read_bytes(), self.key, **kwargs)

    def test_signature_asset_tamper_and_replay(self):
        key = fingerprint(self.key)
        sequence = self.data["sequence"]
        self.assertEqual(self.verify(expected_key=key)["sequence"], sequence)
        with self.assertRaisesRegex(ValueError, "signing key"):
            self.verify()
        with self.assertRaisesRegex(ValueError, "rolled back"):
            self.verify(expected_key=key, minimum=sequence + 1)
        with self.assertRaisesRegex(ValueError, "reused"):
            self.verify(expected_key=key, minimum=sequence, previous_digest="b" * 64)
        payload = self.root / "belt-agent.tar.gz"
        payload.write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "differs"):
            verify_asset(self.data, payload)

    def test_incompatible_protocol(self):
        self.data["compatibility"] = {**COMPATIBILITY, "hub_protocol": 2}
        with self.assertRaisesRegex(ValueError, "Incompatible"):
            self.verify(expected_key=fingerprint(self.key))

    def test_belt_one_consumes_signed_sequence_two(self):
        self.check_existing_hub("74ceaa7c0d77e28fcc783d75806bef4777add87e", 1)

    def test_belt_two_consumes_signed_sequence_three(self):
        self.check_existing_hub("e2efaf4a615efd52bb788a7c5ef3d9b97ef21deb", 2)

    def check_existing_hub(self, baseline, previous):
        self.data["sequence"] = previous + 1
        original = self.root / "belt_one.py"
        original.write_bytes(subprocess.check_output(
            ["git", "show", f"{baseline}:docker/hub/belt_fleet_update.py"], cwd=ROOT))
        old_release = self.root / "old_release.py"
        old_release.write_bytes(subprocess.check_output(
            ["git", "show", f"{baseline}:docker/hub/belt_release.py"], cwd=ROOT))
        with patch.dict(sys.modules, belt_release=module("old_release", old_release)):
            old = module("belt_one", original)
        state = self.root / "state"
        catalog = state / "belt-release"
        catalog.mkdir(parents=True)
        (state / "belt-agent-public-key.pem").write_bytes(self.key.read_bytes())
        (state / "belt-hub-release.json").write_text(json.dumps({"sequence": previous, "sha256": "b" * 64}))
        bundle = self.root / "bundle"
        pipeline.builder.prepare_bundle(bundle, previous + 1, self.data["revision"])
        for name in ("local.manifest", "router-update.manifest"):
            pipeline.builder.sign(self.private, bundle / name)
        package = catalog / "belt-agent.tar.gz"
        pipeline.archive(bundle, package)
        self.data["assets"][package.name] = file_info(package)
        raw = catalog / "belt-release.json"
        raw.write_text(json.dumps(self.data))
        pipeline.builder.sign(self.private, raw)
        with patch.object(old, "verify", lambda *args, **kw: verify(
                *args, expected_key=fingerprint(self.key), **kw)):
            offer, payload = old.offer(state, with_agent=True)
            self.assertEqual(offer["sequence"], previous + 1)
            self.assertEqual(payload, package.read_bytes())
            _, check = old.prepare_script({"id": "test", "vless_uuid": "luci", "ssh_vless_uuid": "ssh"},
                                          "abc-123", offer, payload)
            self.assertIn('sh ./install.sh check "$stage"', check)

    def test_repeatable_fork_bundle_and_context_failure(self):
        first, second = self.root / "first", self.root / "second"
        pipeline.builder.prepare_bundle(first, 1, self.data["revision"])
        pipeline.builder.prepare_bundle(second, 1, self.data["revision"])
        self.assertEqual(pipeline.inventory(first), pipeline.inventory(second))
        for source in (first, second):
            pipeline.archive(source, source.with_suffix(".tar.gz"))
        self.assertEqual(first.with_suffix(".tar.gz").read_bytes(), second.with_suffix(".tar.gz").read_bytes())
        self.assertIn(b"1 " + b"a" * 40, (first / "files/usr/share/owrt-remote/belt-agent-build").read_bytes())
        self.assertNotIn(b"raw.githubusercontent.com", (first / "files/usr/lib/owrt-remote/panel-update.sh").read_bytes())
        self.assertNotIn("Сообщество", (first / "files/www/cgi-bin/owrt-remote").read_text())
        with self.assertRaises(ValueError):
            pipeline.builder.agent_source("# Incoming incompatible script")

    def test_signed_recovery_and_downgrade_on_temporary_router(self):
        from tests import test_v126_router_patch as stock

        fixture = stock.V126RouterPatchTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        public = fixture.device / "etc/owrt-remote/belt-agent-public-key.pem"
        public.write_bytes(self.key.read_bytes())

        def use_release(sequence):
            fixture.stage = self.root / str(sequence)
            pipeline.builder.prepare_bundle(fixture.stage, sequence, "a" * 40)
            for name in ("local.manifest", "router-update.manifest"):
                pipeline.builder.sign(self.private, fixture.stage / name)

        use_release(2)
        result = fixture.action("install")
        self.assertEqual(result.returncode, 0, result.stderr)
        backup = fixture.device / "etc/owrt-remote/belt-fork-2-backup"
        (backup / "complete").rename(backup / "pending")
        result = fixture.action("recover")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((fixture.device / "usr/sbin/owrt-remote").read_bytes(),
                         fixture.previous["usr/sbin/owrt-remote"])
        fixture.preserved()
        self.assertFalse((backup / "pending").exists())
        self.assertIn("2 ", (fixture.device / "etc/owrt-remote/belt-release-sequence").read_text())
        use_release(1)
        checked = fixture.action("check")
        self.assertNotEqual(checked.returncode, 0)
        self.assertIn(b"downgrade", checked.stderr)
        fixture.preserved()
        result = fixture.action("install")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"downgrade", result.stderr)
        fixture.preserved()

    def test_fleet_pin_is_required_and_package_is_verified_before_execution(self):
        args = ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
        with self.assertRaisesRegex(ValueError, "known_hosts"):
            belt_fleet_update.strict_ssh(args, self.root)
        (self.root / "belt-known_hosts").write_text("trusted fixture\n")
        pinned = belt_fleet_update.strict_ssh(args, self.root)
        self.assertIn("StrictHostKeyChecking=yes", pinned)
        self.assertNotIn("UserKnownHostsFile=/dev/null", pinned)
        agent = self.root / "agent"
        pipeline.builder.prepare_bundle(agent, 1, self.data["revision"])
        for name in ("local.manifest", "router-update.manifest"):
            pipeline.builder.sign(self.private, agent / name)
        archive = self.root / "bundle.tar.gz"
        pipeline.archive(agent, archive)
        _, script = belt_fleet_update.prepare_script({
            "id": "test", "vless_uuid": "fake-a", "ssh_vless_uuid": "fake-b"
        }, "123def-0", self.data, archive.read_bytes())
        self.assertLess(script.index("Insufficient Flash"), script.index('mkdir "$stage"'))
        self.assertLess(script.index("sha256sum -c"), script.index("tar -x"))
        self.assertLess(script.index("openssl pkeyutl -verify"), script.index("sh ./install.sh"))
        self.assertEqual(subprocess.run(["sh", "-n"], input=script, text=True).returncode, 0)

    def test_candidate_archive_checks_docker_configuration_and_zip_paths(self):
        revision = self.data["revision"]
        path = self.root / "hub.tar.gz"
        config = {"os": "linux", "architecture": "amd64", "config": {"User": "23088:23088", "Labels": {
            "org.opencontainers.image.revision": revision,
            "org.router-orchestrator.hub-source-sha256": file_info(ROOT / "vps/owrt-remote-hub.py")["sha256"],
        }}}

        def image():
            raw = json.dumps(config).encode()
            digest = hashlib.sha256(raw).hexdigest()
            cfg = "blobs/sha256/" + digest
            with tarfile.open(path, "w:gz") as archive:
                for name, blob in [(cfg, raw), ("manifest.json", json.dumps([{"Config": cfg}]).encode())]:
                    info = tarfile.TarInfo(name)
                    info.size = len(blob)
                    archive.addfile(info, io.BytesIO(blob))
            return "sha256:" + digest

        pipeline.verify_image_archive(path, revision, image())
        with self.assertRaisesRegex(ValueError, "image ID"):
            pipeline.verify_image_archive(path, revision, "sha256:" + "0" * 64)
        config["config"]["User"] = "0"
        with self.assertRaisesRegex(ValueError, "identify"):
            pipeline.verify_image_archive(path, revision, image())
        zipped = self.root / "invalid.zip"
        with zipfile.ZipFile(zipped, "w") as archive:
            archive.writestr("../outside", "injected")
        with self.assertRaisesRegex(ValueError, "archive member"):
            pipeline.extract_candidate(zipped, self.root / "output", {"candidate.json": 300})

    def test_restart_failure_keeps_pending_and_allows_signed_recovery_retry(self):
        from tests import test_v126_router_patch as stock

        fixture = stock.V126RouterPatchTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        (fixture.device / "etc/owrt-remote/belt-agent-public-key.pem").write_bytes(self.key.read_bytes())
        fixture.stage = self.root / "sequence"
        pipeline.builder.prepare_bundle(fixture.stage, 1, self.data["revision"])
        service = "etc/init.d/owrt-remote"
        old = fixture.device / service
        flag = fixture.device / "test-fail-restart"
        old.write_text(f'#!/bin/sh\n[ "$1" != restart ] || [ ! -e "{flag}" ]\n')
        new = fixture.stage / "files" / service
        new.write_text("#!/bin/sh\nexit 0\n")
        manifest = fixture.stage / "router-update.manifest"
        lines = manifest.read_text().splitlines()
        manifest.write_text("\n".join(f"{file_info(new)['sha256']} 0755 {service}" if line.endswith(" " + service)
                                      else line for line in lines) + "\n")
        outer = fixture.stage / "local.manifest"
        outer.write_text("\n".join(f"{file_info(manifest)['sha256']}  router-update.manifest" if line.endswith("  router-update.manifest")
                                   else line for line in outer.read_text().splitlines()) + "\n")
        for path in (manifest, outer):
            pipeline.builder.sign(self.private, path)
        installed = fixture.action("install")
        self.assertEqual(installed.returncode, 0, installed.stderr)
        flag.touch()
        failed = fixture.action("rollback")
        self.assertNotEqual(failed.returncode, 0)
        self.assertNotIn(b"V126_ROUTER_ROLLED_BACK", failed.stdout)
        pending = fixture.device / "etc/owrt-remote/belt-fork-1-backup/pending"
        self.assertTrue(pending.exists())
        flag.unlink()
        recovered = fixture.action("recover")
        self.assertEqual(recovered.returncode, 0, recovered.stderr)
        self.assertFalse(pending.exists())
        installed = fixture.action("install")
        self.assertEqual(installed.returncode, 0, installed.stderr)

    def test_dead_installer_is_recovered_by_the_independent_watcher(self):
        from tests import test_v126_router_patch as stock

        fixture = stock.V126RouterPatchTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        key = fixture.device / "etc/owrt-remote/belt-agent-public-key.pem"
        key.write_bytes(self.key.read_bytes())
        stage = self.root / "watch-stage"
        fixture.stage = stage
        pipeline.builder.prepare_bundle(stage, 3, self.data["revision"])
        for name in ("local.manifest", "router-update.manifest"):
            pipeline.builder.sign(self.private, stage / name)
        agent = fixture.device / "usr/sbin/owrt-remote"
        old = agent.read_bytes()
        installed = fixture.action("install")
        self.assertEqual(installed.returncode, 0, installed.stderr)
        backup = key.parent / "belt-fork-3-backup"
        (backup / "complete").unlink()
        (backup / "pending").touch()
        marker = key.parent / "belt-pending-stage"
        marker.write_text(str(stage) + "\n")
        lock = fixture.device / "tmp/owrt-remote-panel-update/lock"
        lock.mkdir()
        helper = (stage / "recovery.sh").read_text().replace(
            "/etc/owrt-remote/belt-pending-stage", str(marker)).replace(
            "/tmp/owrt-remote-panel-update/lock", str(lock))
        # Use the signed recovery installer in the same isolated router root.
        with subprocess.Popen(["sleep", "60"]) as parent:
            (lock / "pid").write_text(str(parent.pid) + "\n")
            started = Path(f"/proc/{parent.pid}/stat").read_text().split()[21]
            command = helper + '\nstart() { sh "$STAGE/install.sh" recover "$STAGE"; }\nwatch_installer "$@"'
            with subprocess.Popen(["sh", "-ec", command, "watch", str(parent.pid), str(stage), started],
                                  env={**fixture.env, "STAGE": str(stage)}, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as watcher:
                parent.kill()
                parent.wait()
                _, error = watcher.communicate(timeout=20)
                self.assertEqual(watcher.returncode, 0, error)
        self.assertEqual(agent.read_bytes(), old)
        self.assertFalse((backup / "pending").exists())
        self.assertFalse(lock.exists())
        self.assertEqual(fixture.action("install").returncode, 0)

    @unittest.skipUnless(os.environ.get("BELT_AGENT_TEST_UCI"), "requires the OpenWrt UCI CLI")
    def test_runtime_rollback_commits_scoped_token_into_restored_uci(self):
        config, xray, backup = self.root / "etc/config", self.root / "etc/xray", self.root / "backup"
        for folder in (config, xray, backup):
            folder.mkdir(parents=True)
        old = "config remote 'main'\n option hub_token 'old-token'\n option vps_host 'working.example'\n"
        (backup / "owrtremote").write_text(old)
        (config / "owrtremote").write_text(old.replace("old-token", "scoped-token").replace("working", "wrong"))
        (backup / "client.json").write_text('{"label":"preserved JSON"}\n')
        (backup / "client.path").write_text(str(xray / "client.json") + "\n")
        (xray / "client.json").write_text("{}\n")
        (backup / "runtime.sha256").write_text("".join(
            f"{file_info(backup / name)['sha256']}  {name}\n"
            for name in ("owrtremote", "client.json", "client.path")))
        uci = Path(os.environ["BELT_AGENT_TEST_UCI"]).resolve()
        env = {**os.environ, "PATH": str(uci.parent) + os.pathsep + os.environ["PATH"],
               "FIXTURE_UCI": str(config), "FIXTURE_BACKUP": str(backup)}
        pilot = (ROOT / "scripts/belt-agent/pilot.sh").read_text().replace("/etc/", str(self.root / "etc") + "/")
        check = """set -eu
backup="$FIXTURE_BACKUP"
safe() { [ ! -L "$1" ]; }
digest() { sha256sum "$1" | awk '{print $1}'; }
""" + pilot + """
pilot_uci() { uci -c "$FIXTURE_UCI" -q get "owrtremote.main.$1"; }
pilot_restore || exit 99
"""
        result = subprocess.run(["sh"], input=check, env=env, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        for option, expected in (("hub_token", "scoped-token"), ("vps_host", "working.example")):
            self.assertEqual(subprocess.check_output(
                [uci, "-c", config, "-q", "get", "owrtremote.main." + option], text=True).strip(), expected)
        self.assertEqual((xray / "client.json").read_bytes(), (backup / "client.json").read_bytes())
        (backup / "client.json").write_text("corrupted")
        result = subprocess.run(["sh"], input=check, env=env, text=True, capture_output=True)
        self.assertEqual(result.returncode, 99)
        self.assertEqual((xray / "client.json").read_text(), '{"label":"preserved JSON"}\n')

    @unittest.skipUnless(os.environ.get("BELT_AGENT01_CHECKOUT"), "requires the reviewed AGENT-01 checkout")
    def test_signed_candidate_from_v119_and_the_reviewed_pilot(self):
        from tests import test_v126_router_patch as stock

        checkout = Path(os.environ["BELT_AGENT01_CHECKOUT"])
        pilot_bundle = self.root / "agent01"
        subprocess.run(["python3", checkout / "scripts/prepare-belt-v126-agent.py", "--key", self.private,
                        "--output", pilot_bundle], check=True)
        old = subprocess.check_output(["git", "show", f"{pipeline.builder.BELT_BASE}:files/usr/sbin/owrt-remote"], cwd=ROOT)
        for previous in ("v119", "agent01", "unmarked", "partial", "complete"):
            with self.subTest(previous=previous):
                fixture = stock.V126RouterPatchTests()
                fixture.setUp()
                self.addCleanup(fixture.doCleanups)
                (fixture.device / "etc/owrt-remote/belt-agent-public-key.pem").write_bytes(self.key.read_bytes())
                agent = fixture.device / "usr/sbin/owrt-remote"
                agent.write_bytes(old)
                (fixture.device / "usr/share/owrt-remote/panel-version").write_text("119 1\n")
                with fixture.config.open("ab") as config:
                    config.write(b" option hub_token 'fixture-individual-token'\n")
                config_before = fixture.config.read_bytes()
                log = fixture.device / "etc/owrt-remote/logs/archive"
                log.parent.mkdir()
                log.write_bytes(b"existing log archive")
                if previous == "agent01":
                    fixture.stage = pilot_bundle
                    result = fixture.action("install")
                    self.assertEqual(result.returncode, 0, result.stderr)
                log_service = fixture.device / "etc/init.d/owrt-remote-logs"
                log_helper = fixture.device / "usr/lib/owrt-remote/logs.sh"
                if previous in ("unmarked", "partial", "complete"):
                    agent.write_bytes(subprocess.check_output(
                        ["git", "show", "8975bf62f7dde46980c5bfea1642e6238d916ded:files/usr/sbin/owrt-remote"], cwd=ROOT))
                    self.assertEqual(file_info(agent)["sha256"], "8aef149674645cc3bb24dae8b9d0a3ccb59ea065906616dba8f64398e390f8d2")
                    (fixture.device / "usr/share/owrt-remote/panel-version").unlink()
                    if previous != "unmarked":
                        log_helper.write_bytes(b"old helper")
                    if previous == "complete":
                        log_service.write_bytes(b"old service")
                saved = {p: p.read_bytes() if p.exists() else None for p in (log_helper, log_service)}
                previous_agent = agent.read_bytes()

                fixture.stage = self.root / ("candidate-" + previous)
                sequence = self.data["sequence"]
                pipeline.builder.prepare_bundle(fixture.stage, sequence, self.data["revision"])
                for name in ("local.manifest", "router-update.manifest"):
                    pipeline.builder.sign(self.private, fixture.stage / name)
                result = fixture.action("install")
                self.assertEqual(result.returncode, 0, result.stderr)
                build = fixture.device / "usr/share/owrt-remote/belt-agent-build"
                self.assertEqual(build.read_text().split(), [str(sequence), self.data["revision"]])
                for p in saved:
                    self.assertTrue(p.stat().st_mode & 0o111)
                result = fixture.action("rollback")
                self.assertEqual(result.returncode, 0, result.stderr)
                for p, contents in saved.items():
                    self.assertEqual(p.read_bytes() if p.exists() else None, contents)
                self.assertEqual(agent.read_bytes(), previous_agent)
                self.assertFalse(build.exists())
                fixture.preserved()
                self.assertEqual(fixture.config.read_bytes(), config_before)
                self.assertEqual(log.read_bytes(), b"existing log archive")


class SecurityGateTests(unittest.TestCase):
    def test_local_zip_requires_exact_artifact_id_and_digest(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            zipped = root / "original.zip"
            with zipfile.ZipFile(zipped, "w") as archive:
                archive.writestr("candidate.json", "{}")
            revision = "a" * 40
            entry = {"id": 42, "expired": False, "name": f"router-orchestrator-candidate-{revision}",
                     "size_in_bytes": zipped.stat().st_size, "digest": "sha256:" + file_info(zipped)["sha256"]}
            allowed = {"candidate.json": 100}
            with patch.object(pipeline, "github", return_value={"artifacts": [entry]}):
                with self.assertRaisesRegex(ValueError, "artifact ID"):
                    pipeline.download_candidate("1", revision, root, allowed, zipped)
                (root / "candidate.zip").unlink()
                with self.assertRaisesRegex(ValueError, "Artifact ID"):
                    pipeline.download_candidate("1", revision, root, allowed, zipped, 43)
                wrong = root / "wrong"
                wrong.mkdir()
                tampered = wrong / "changed.zip"
                tampered.write_bytes(b"x" + zipped.read_bytes()[1:])
                with self.assertRaisesRegex(ValueError, "digest"):
                    pipeline.download_candidate("1", revision, wrong, allowed, tampered, 42)
                result = pipeline.download_candidate("1", revision, root, allowed, zipped, 42)
                self.assertEqual((result / "candidate.json").read_text(), "{}")
                delayed = root / "delayed"
                delayed.mkdir()
                listing = pipeline.github("ignored")
                with patch.object(pipeline, "github", side_effect=[{"artifacts": []}, listing]), patch("time.sleep"):
                    found = pipeline.download_candidate("1", revision, delayed, allowed, zipped, 42)
                self.assertEqual((found / "candidate.json").read_text(), "{}")

    def test_security_gate_rejects_findings_and_incomplete_scan(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            image_id, revision = "sha256:" + "a" * 64, "b" * 40
            (root / "candidate.json").write_text(json.dumps({"docker_image_id": image_id, "revision": revision}))
            (root / "sbom.cdx.json").write_text(json.dumps({"bomFormat": "CycloneDX", "components": [{"name": "openssh-client"}]}))
            packages = [{"Name": name, "Version": version} for name, version in (
                ("openssh-client", "1:9.6p1-3ubuntu13.18"), ("libc6", "2.39-0ubuntu8.13"),
                ("libc-bin", "2.39-0ubuntu8.13"), ("login", "1:4.13+dfsg1-4ubuntu3.4"),
                ("passwd", "1:4.13+dfsg1-4ubuntu3.4"))]
            os_target = {"Class": "os-pkgs", "Type": "ubuntu", "Packages": packages}
            python_target = {"Class": "lang-pkgs", "Type": "python-pkg", "Packages": [{"Name": "certifi"}]}
            report = {"Metadata": {"ImageID": image_id, "OS": {"Family": "ubuntu", "Name": "24.04"},
                                  "ImageConfig": {"architecture": "amd64", "config": {
                                      "Labels": {"org.opencontainers.image.revision": revision}}}},
                      "Results": [os_target, python_target]}
            (root / "runtime.txt").write_text(f"image-id {image_id}\nopenssh-client\t1:9.6p1-3ubuntu13.18\n"
                                              "libc6\t2.39-0ubuntu8.13\nlibc-bin\t2.39-0ubuntu8.13\n"
                                              "login\t1:4.13+dfsg1-4ubuntu3.4\npasswd\t1:4.13+dfsg1-4ubuntu3.4\n")
            path = root / "trivy.json"
            path.write_text(json.dumps(report))
            pipeline.security_gate(root)
            runtime = root / "runtime.txt"
            current = runtime.read_text()
            runtime.write_text(current.replace("1:4.13+dfsg1-4ubuntu3.4", "1:4.13+dfsg1-4ubuntu3.2"))
            with self.assertRaises(subprocess.CalledProcessError):
                pipeline.security_gate(root)
            runtime.write_text(current)
            passwd = packages.pop()
            path.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "required security packages"):
                pipeline.security_gate(root)
            packages.append(passwd)
            for severity, advisory in (("CRITICAL", "other"), ("HIGH", "untracked"), ("LOW", "CVE-2026-60002"),
                                       ("HIGH", "CVE-2026-136270"), ("LOW", "CVE-2026-150246")):
                os_target["Vulnerabilities"] = [{"VulnerabilityID": advisory, "PkgName": "openssh-client", "Severity": severity}]
                path.write_text(json.dumps(report))
                with self.assertRaisesRegex(ValueError, "Release blocked"):
                    pipeline.security_gate(root)
            native_revision = subprocess.check_output(["git","rev-parse","HEAD"], cwd=ROOT, text=True).strip()
            labels = {"org.opencontainers.image.revision": native_revision}
            (root/"docker-inspect.json").write_text(json.dumps([{"Id": image_id, "Architecture": "arm64",
                "Os": "linux", "Config": {"Labels": labels}}]))
            with self.assertRaisesRegex(ValueError, "Incomplete Trivy"):
                pipeline.security_gate(root, "arm64")
            config = report["Metadata"]["ImageConfig"]
            config["architecture"] = "arm64"
            config["config"]["Labels"] = labels
            path.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "Release blocked"):
                pipeline.security_gate(root, "arm64")
            del os_target["Vulnerabilities"]
            path.write_text(json.dumps(report))
            pipeline.security_gate(root, "arm64")
            report["Results"].pop()
            path.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "Incomplete Trivy"):
                pipeline.security_gate(root)


class SyncAndHostTests(unittest.TestCase):
    def test_same_release_downgrade_and_changed_ref(self):
        known = json.loads((ROOT / "deploy/belt/upstream-lock.json").read_text())
        self.assertEqual(sync.classify(known, known), "unchanged")
        self.assertEqual(sync.classify(dict(known, tag="v127-r1"), known), "new")
        with self.assertRaisesRegex(ValueError, "downgrade"):
            sync.classify(dict(known, tag="v125-r2"), known)
        with self.assertRaisesRegex(ValueError, "changed"):
            sync.classify(dict(known, commit="9" * 40), known)

    def test_synthetic_source_delta_and_conflict(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            sync.git("init", "-q", cwd=path)
            def commit(text):
                (path / "source").write_text(text)
                sync.git("add", "source", cwd=path)
                sync.git("-c", "user.name=Test", "-c", "user.email=test@example.test",
                         "commit", "-qm", "snapshot", cwd=path)
                return sync.git("rev-parse", "HEAD", cwd=path).decode().strip()
            base = commit("old upstream\n")
            newer = commit("new upstream\n")
            delta = sync.git("diff", "--binary", base, newer, cwd=path)
            sync.git("checkout", "-q", "--detach", base, cwd=path)
            sync.apply_delta(path, delta)
            self.assertEqual((path / "source").read_text(), "new upstream\n")
            sync.git("reset", "--hard", base, cwd=path)
            commit("fork changed same line\n")
            with self.assertRaisesRegex(ValueError, "conflict"):
                sync.apply_delta(path, delta)

    def test_versions_preserve_default_python_floor(self):
        self.assertFalse(host.version_ok("3.8.10", "3.10"))
        self.assertTrue(host.version_ok("3.10.12", "3.10"))
        self.assertTrue(host.version_ok("containerd github.com/containerd/containerd v2.1.5", "1.6"))
        self.assertTrue(host.version_ok("OpenSSH_8.2p1 Ubuntu", "8.2"))
        self.assertFalse(host.version_ok("OpenSSL 1.1.1f", "3.0"))
