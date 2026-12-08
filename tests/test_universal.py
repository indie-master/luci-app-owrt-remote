"""Isolation, monotonic release trust, release inventory and safe retention."""

import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import secrets
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tools"), str(ROOT / "docker/hub")]
import belt_release
import belt_fleet_update
import privacy_gate
import belt_mobile
import fetch_belt_release
import ro_retention
import ro_trust
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

release = runpy.run_path(str(ROOT / "scripts/belt-release.py"))


class EncryptedSigningTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.passphrase = secrets.token_urlsafe(24)
        self.private, self.public = self.generate()

    def generate(self, name="signer", encrypted=True, secret=None, signer=None):
        signer = signer or Ed25519PrivateKey.generate()
        private, public = (self.root / (name + suffix) for suffix in (".key", ".pub"))
        protection = (serialization.BestAvailableEncryption((secret or self.passphrase).encode())
                      if encrypted else serialization.NoEncryption())
        with os.fdopen(os.open(private, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
            stream.write(signer.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, protection))
        public.write_bytes(signer.public_key().public_bytes(serialization.Encoding.PEM,
                                                           serialization.PublicFormat.SubjectPublicKeyInfo))
        return private, public

    def test_refuse_wrong_password_cancel_and_no_terminal(self):
        for error in (EOFError, KeyboardInterrupt):
            with self.subTest(error=error), patch.object(ro_trust.getpass, "getpass", side_effect=error):
                with self.assertRaisesRegex(ro_trust.SigningKeyError, "unlock cancelled"):
                    ro_trust.key(self.private, True)
        with patch.object(ro_trust.getpass, "getpass", return_value=secrets.token_urlsafe(24)) as prompt:
            with self.assertRaisesRegex(ro_trust.SigningKeyError, "Wrong passphrase"):
                ro_trust.key(self.private, True)
            prompt.assert_called_once()

        # A detached process has no controlling terminal. Keep its input pipe
        # open to check that getpass fails before ever reading from it.
        with subprocess.Popen(
            [sys.executable, "-c", "import ro_trust,sys; from pathlib import Path; "
             "ro_trust.key(Path(sys.argv[1]), True)", self.private],
            cwd=ROOT / "tools", stdin=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True,
        ) as process:
            try:
                self.assertNotEqual(process.wait(timeout=10), 0)
                self.assertIn(b"requires an interactive terminal", process.stderr.read())
            finally:
                if process.poll() is None:
                    process.kill()

    def test_key_protection_before_prompt_and_key_type_after_unlock(self):
        link = self.root / "link.key"
        link.symlink_to(self.private)
        with patch.object(ro_trust.getpass, "getpass") as prompt:
            with self.assertRaisesRegex(ro_trust.SigningKeyError, "Protect"):
                ro_trust.key(link, True)
            self.private.chmod(0o644)
            with self.assertRaisesRegex(ro_trust.SigningKeyError, "Protect"):
                ro_trust.key(self.private, True)
            prompt.assert_not_called()
        other, _ = self.generate("x25519", signer=X25519PrivateKey.generate())
        with patch.object(ro_trust.getpass, "getpass", return_value=self.passphrase):
            with self.assertRaisesRegex(ro_trust.SigningKeyError, "Expected Ed25519"):
                ro_trust.key(other, True)

    def test_sign_catalogue_and_agent_with_one_unlock(self):
        sign = release["sign_candidate"]
        private, public = self.generate("plain", encrypted=False)
        for path, pub, prompts in ((self.private, self.public, 1), (private, public, 0)):
            with self.subTest(encrypted=bool(prompts)):
                data = json.loads((ROOT / "deploy/belt/release-input.json").read_text())
                data.update(schema=1, revision="a" * 40, docker_image_id="sha256:" + "b" * 64,
                            compatibility=belt_release.COMPATIBILITY)

                def candidate(_run, revision, root, *_args):
                    artifact = root / "candidate"
                    artifact.mkdir()
                    (artifact / "belt-hub.tar.gz").write_bytes(b"synthetic hub")
                    release["builder"].prepare_bundle(artifact / "agent", data["sequence"], revision)
                    return artifact, data.copy()

                pin = belt_release.fingerprint(pub)
                pin_file = self.root / "pin"
                pin_file.write_text(pin)
                store = self.root / ("trust-" + str(prompts))
                ro_trust.operate(argparse.Namespace(store=store, action="init", public=pub, pin_file=pin_file))
                destination = self.root / ("signed-" + str(prompts))
                original_pem = path.read_bytes()
                with patch.dict(sign.__globals__, verify_candidate=candidate), \
                        patch.dict(os.environ, RO_TRUST_DIR=str(store)), \
                        patch.object(ro_trust.getpass, "getpass", return_value=self.passphrase) as prompt:
                    sign("1", data["revision"], path, destination)
                    self.assertEqual(prompt.call_count, prompts)
                    self.assertTrue(path.read_bytes() == original_pem)
                    raw = (destination / "belt-release.json").read_bytes()
                    sig = (destination / "belt-release.json.sig").read_bytes()
                    self.assertEqual(belt_release.verify(raw, sig, pub)["sequence"], data["sequence"])
                    with self.assertRaisesRegex(ValueError, "rolled back or reused"):
                        belt_release.verify(raw, sig, pub, minimum=data["sequence"] + 1)
                    wrong_output = self.root / "wrong-key-output"
                    with self.assertRaisesRegex(ValueError, "differs from the enrolled"):
                        sign("1", data["revision"], private if prompts else self.private, wrong_output)
                    self.assertFalse(wrong_output.exists())

                with tarfile.open(destination / "belt-agent.tar.gz") as bundle:
                    for name in ("local.manifest", "router-update.manifest", "mobile.sh"):
                        payload = self.root / name
                        signature = self.root / (name + ".sig")
                        payload.write_bytes(bundle.extractfile(name).read())
                        signature.write_bytes(bundle.extractfile(name + ".sig").read())
                        subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pub, "-rawin",
                                        "-in", payload, "-sigfile", signature], capture_output=True, check=True)

    def test_rotation_unlocks_each_key_once_and_cancel_does_not_publish(self):
        next_passphrase = secrets.token_urlsafe(24)
        new_private, new_public = self.generate("next", secret=next_passphrase)
        store = self.root / "trust"
        pin_file = self.root / "pin"
        pin_file.write_text(belt_release.fingerprint(self.public))
        ro_trust.operate(argparse.Namespace(store=store, action="init", public=self.public, pin_file=pin_file))
        args = argparse.Namespace(store=store, action="authorize", public=new_public, since=7,
                                  proof=self.root / "proof.json", old_key=self.private, new_key=new_private)
        original_policy = (store / "epochs.json").read_bytes()
        with patch.object(ro_trust.getpass, "getpass", side_effect=(self.passphrase, EOFError)):
            with self.assertRaisesRegex(ro_trust.SigningKeyError, "unlock cancelled"):
                ro_trust.operate(args)
        self.assertFalse(args.proof.exists())
        self.assertEqual((store / "epochs.json").read_bytes(), original_policy)
        with patch.object(ro_trust.getpass, "getpass", side_effect=(self.passphrase, next_passphrase)) as prompt:
            ro_trust.operate(args)
            self.assertEqual(prompt.call_count, 2)
        with patch.object(ro_trust.getpass, "getpass") as prompt:
            args.action = "activate"
            ro_trust.operate(args)
            prompt.assert_not_called()
        with patch.dict(os.environ, RO_TRUST_DIR=str(store)):
            self.assertEqual(belt_release.trust_pin(6), pin_file.read_text())
            self.assertEqual(belt_release.trust_pin(7), belt_release.fingerprint(new_public))


class UniversalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def signer(self, name):
        private = self.root / (name + ".key")
        public = self.root / (name + ".pub")
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", private], check=True)
        subprocess.run(["openssl", "pkey", "-in", private, "-pubout", "-out", public], check=True)
        pinfile = self.root / (name + ".pin")
        pinfile.write_text(belt_release.fingerprint(public))
        return private, public, pinfile

    def test_isolated_roots_rotation_and_release_replay(self):
        a, b = [self.signer(s) for s in ("first", "second")]

        def operation(store, action, **kw):
            ro_trust.operate(argparse.Namespace(store=store, action=action, **kw))

        stores = [self.root / "first", self.root / "second"]
        for store, (_, pub, pin) in zip(stores, (a, b)):
            operation(store, "init", public=pub, pin_file=pin)
        proof = self.root / "rotation.json"
        opts = dict(public=b[1], since=7, proof=proof)
        operation(stores[0], "authorize", **opts, old_key=a[0], new_key=b[0])
        with self.assertRaises(ValueError):
            operation(stores[1], "activate", **opts)
        raw = proof.read_bytes()
        bad = json.loads(raw)
        bad["new_signature"] = bad["old_signature"]
        proof.write_text(json.dumps(bad))
        with self.assertRaises(InvalidSignature):
            operation(stores[0], "activate", **opts)
        proof.write_bytes(raw)
        operation(stores[0], "activate", **opts)
        with self.assertRaises(ValueError):
            operation(stores[0], "activate", **opts)
        with patch.dict(os.environ, RO_TRUST_DIR=str(stores[0])):
            self.assertEqual(belt_release.trust_pin(6), a[2].read_text())
            self.assertEqual(belt_release.trust_pin(7), b[2].read_text())
            row = {"id": "fixture", "vless_uuid": "first", "ssh_vless_uuid": "second"}
            self.assertIn(a[2].read_text(), belt_fleet_update.audit_script(row, sequence=6))
            self.assertIn(b[2].read_text(), belt_fleet_update.audit_script(row, sequence=7))
            self.assertNotIn(b[2].read_text(), belt_fleet_update.audit_script(row, sequence=6))
            data = json.loads((ROOT / "deploy/belt/release-input.json").read_text())
            data.update(
                schema=1,
                revision="a" * 40,
                docker_image_id="sha256:" + "b" * 64,
                compatibility=belt_release.COMPATIBILITY,
                assets={n: {"size": 1, "sha256": "c" * 64} for n in belt_release.ASSETS},
            )
            for seq, signer in ((6, a), (7, b)):
                data["sequence"] = seq
                payload = json.dumps(data).encode()
                sig = ro_trust.key(signer[0], True).sign(payload)
                self.assertEqual(belt_release.verify(payload, sig, signer[1])["sequence"], seq)
                other = b if signer == a else a
                with self.assertRaises(ValueError):
                    belt_release.verify(payload, ro_trust.key(other[0], True).sign(payload), other[1])
                with self.assertRaises(ValueError):
                    belt_release.verify(payload, sig, signer[1], minimum=seq + 1)

    def test_offline_specialisation_matches_reviewed_signed_inventory(self):
        pin = self.signer("site")[2].read_text()
        agent = self.root / "ci"
        expected = self.root / "reference"
        builder = release["builder"]
        builder.prepare_bundle(agent, 6, "a" * 40)
        builder.prepare_bundle(expected, 6, "a" * 40, signing_pin=pin)
        release["bind_signing_key"](agent, pin)
        self.assertEqual(release["inventory"](agent), release["inventory"](expected))

    def test_privacy_nested_zip_and_redacted_output(self):
        mark = "site" + "-private.example.net"
        inner = io.BytesIO()
        with tarfile.open(fileobj=inner, mode="w:gz") as archive:
            part = tarfile.TarInfo(mark)
            body = ("gh" + "p_" + "q" * 34).encode()
            part.size = len(body)
            archive.addfile(part, io.BytesIO(body))
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, "w") as archive:
            archive.writestr("payload.tar.gz", inner.getvalue())
        gate = privacy_gate.Gate({"site": [mark]})
        gate.scan("package.zip", packed.getvalue())
        self.assertTrue({"operator-inventory", "provider-credential"} <= {k for k, p in gate.hits})
        self.assertNotIn(mark, str(gate.hits))
        self.assertNotIn(body.decode(), str(gate.hits))

    def test_catalogue_missing_active_pointer_fails_closed(self):
        cache = self.root / "belt-release-cache"
        cache.mkdir()
        (self.root / "belt-release-current").write_text("6")
        source = self.root / "incoming"
        source.mkdir()
        (source / "belt-release.json").write_text("{}")
        (source / "belt-release.json.sig").write_bytes(b"fixture")
        with patch.object(fetch_belt_release, "verify", return_value={"sequence": 5}):
            with self.assertRaisesRegex(ValueError, "Active catalogue is missing"):
                fetch_belt_release.discover(self.root, self.root / "public.pem", source)
        self.assertEqual((self.root / "belt-release-current").read_text(), "6")
        self.assertEqual(belt_release.release_tag(5), "belt-5")
        self.assertEqual(belt_release.release_tag(6), "router-orchestrator-6")

    def test_partial_download_retry(self):
        payload = self.root / "download.zip"
        payload.write_bytes(b"original")
        digest = hashlib.sha256(payload.read_bytes()).hexdigest()
        cache = self.root / "release-downloads"
        cache.mkdir()
        (cache / (digest + ".partial")).write_bytes(b"interrupted")
        ro_retention.retain_download(self.root, payload)
        ro_retention.retain_download(self.root, payload)
        self.assertEqual((cache / (digest + ".zip")).read_bytes(), payload.read_bytes())
        self.assertFalse((cache / (digest + ".partial")).exists())

    def test_modes_exclude_competing_trials_and_preserve_own_progress(self):
        row = {"id": "example", "vless_uuid": "test"}
        with sqlite3.connect(":memory:") as conn:
            conn.execute("create table belt_agent_trials (router_id text, task text)")
            conn.execute("create table router_xray_commands (router_id text, status text)")
            modes, reasons = belt_mobile.install_options(conn, row, {"example"})
            self.assertEqual(modes, ["fresh"])
            self.assertEqual(set(reasons), {"migration", "recovery"})
            modes, reasons = belt_mobile.install_options(conn, row, set())
            self.assertEqual(modes, ["migration"])
            self.assertIn("recovery", reasons)
            conn.execute("insert into belt_agent_trials values ('example','other-task')")
            modes, reasons = belt_mobile.install_options(conn, row, set())
            self.assertFalse(modes)
            self.assertIn("migration", reasons)
            conn.execute(belt_mobile.SCHEMA)
            conn.execute(
                "insert into belt_mobile_enroll(router,mode,binding,build,expires,phase,session) "
                "values('example','migration','','',4102444800,'trial','fixture')"
            )
            conn.execute("update belt_agent_trials set task='mobile-fixture'")
            self.assertEqual(belt_mobile.install_options(conn, row, set())[0], ["migration"])

    def test_only_owned_expired_image_stages_are_removed(self):
        old = self.root / "ro-verify-interrupted"
        old.mkdir(mode=0o700)
        content = b"complete reviewed archive"
        marker = {
            "purpose": "verify-hub-image",
            "directory": old.name,
            "asset": {"size": len(content), "sha256": hashlib.sha256(content).hexdigest()},
        }
        (old / ".ro-stage.json").write_text(json.dumps(marker))
        (old / "belt-hub.tar.gz").write_bytes(content[:5])
        foreign = self.root / "ro-verify-unmanaged"
        foreign.mkdir(mode=0o700)
        (foreign / "hub.db").touch()
        for path in [*old.iterdir(), old]:
            os.utime(path, (1, 1))
        with patch.object(ro_retention, "container_references", return_value=(set(), set())), patch.object(
            ro_retention, "docker", return_value=""
        ):
            with patch.object(ro_retention, "container_references", return_value=(set(), {old})):
                mounted_plan = ro_retention.plan(self.root, 1, 1)
                self.assertFalse(mounted_plan["staging_directories"])
                self.assertFalse(mounted_plan["files"])
            review = ro_retention.plan(self.root, 1, 1)
            self.assertEqual([x[0] for x in review["staging_directories"]], [old.name])
            digest = hashlib.sha256(json.dumps(review, sort_keys=True).encode()).hexdigest()
            ro_retention.apply_policy(argparse.Namespace(keep=1, days=1, confirm_plan=digest), self.root)
            self.assertFalse(old.exists())
            self.assertTrue((foreign / "hub.db").is_file())

    def test_retention_protects_active_and_stopped_references(self):
        known = ["sha256:" + str(i) * 64 for i in range(1, 5)]
        for i, image in enumerate(known):
            path = self.root / f"v126-checkpoint.test{i}"
            path.mkdir()
            (path / "phase").write_text("committed")
            (path / "upgrade.json").write_text(
                json.dumps(dict.fromkeys(("candidate", "previous", "rollback"), image))
            )
            os.utime(path / "upgrade.json", (i + 1, i + 1))
            (path / "state.tar").write_bytes(b"fixture")
            (path / "archives.json").write_text(
                json.dumps({"state.tar": hashlib.sha256(b"fixture").hexdigest()})
            )

        def docker(*args):
            if args[:2] == ("image", "ls"):
                return "\n".join(known)
            return json.dumps([{"Size": 17}])

        with patch.object(
            ro_retention, "container_references", return_value=(set(known[1:3]), set())
        ), patch.object(ro_retention, "docker", side_effect=docker):
            plan = ro_retention.plan(self.root, 1, 1)
            self.assertEqual([x[0] for x in plan["files"]], ["v126-checkpoint.test0/state.tar"])
            self.assertEqual(plan["images"], [(known[0], 17)])
            self.assertTrue((self.root / plan["files"][0][0]).exists())
            target = self.root / "v126-checkpoint.test0" / "state.tar"
            target.unlink()
            target.symlink_to(self.root / "unrelated")
            with self.assertRaises(ValueError):
                ro_retention.plan(self.root, 1, 1)
