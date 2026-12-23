"""Rehearse the operator transaction with real tar/SQLite and a local Docker stub."""
import argparse
import base64
import io
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import tempfile
import tarfile
from types import SimpleNamespace
import unittest
import uuid
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("belt_upgrade", Path(__file__).parents[1] / "tools/upgrade_belt_hub.py")
belt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(belt)
REVISION = "a" * 40
PREVIOUS = "sha256:" + "1" * 64
CANDIDATE = "sha256:" + "2" * 64
BRIDGE = "sha256:" + "3" * 64


class BeltUpgradeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = self.root / "data"
        self.state.mkdir()
        (self.state / "agent.token").write_text("fixture-private-value\n")
        (self.state / ".xray-maintenance-hold").touch()
        self.config = self.root / ".env"
        self.config.write_text("RO_HUB_IMAGE=" + belt.OLD_TAG + "\nRO_PORT=8088\n")
        compose_file = self.root / "docker-compose.yml"
        compose_file.touch()
        compose_sha = belt.contents_hash(compose_file)
        snapshot = {"files": {str(compose_file): compose_sha}, "peers": ["unchanged"]}
        source = self.root / "candidate"
        (source / "vps").mkdir(parents=True)
        (source / "vps/owrt-remote-hub.py").touch()
        with sqlite3.connect(self.state / "hub.db") as db:
            db.executescript("""
                create table routers(id text primary key, vless_uuid text, ssh_vless_uuid text,
                                     ssh_entry_port integer, deleted_at integer, last_seen integer,
                                     heartbeat_requires_identity integer);
                create table router_logs(content blob);
                insert into router_logs values (x'6c6f6773');
            """)
            for number in range(1, 7):
                db.execute("insert into routers values (?,?,?,?,0,?,0)",
                           (f"old-{number}", str(uuid.UUID(int=number)), str(uuid.UUID(int=10+number)),
                            19100+number, 1 if number < 6 else None))
        self.addCleanup(patch.stopall)
        self.real_run = belt.run
        self.running = True
        self.image = PREVIOUS
        self.live_tag = belt.OLD_TAG
        self.reject = None
        self.actions = []
        self.rehearsed = []
        patch.multiple(belt, ROOT=self.root, SOURCE=source, run=self.run_fake,
                       invariants=lambda: snapshot, compose_snapshot=lambda: (compose_file, compose_sha, None),
                       wait_health=self.health_fake).start()
        self.args = argparse.Namespace(revision=REVISION, accept_read_only_logs=True, bridge_image=belt.BRIDGE_TAG)

    def run_fake(self, *args, show=False):
        if args[0] == "git":
            return REVISION + "\n" if "rev-parse" in args else ""
        if args[:2] == ("docker", "inspect"):
            return json.dumps([{"State": {"Running": self.running}, "Id": self.image, "Image": self.image,
                "Config": {"Image": self.live_tag, "Labels": {"com.docker.compose.config-hash": "live-config"},
                    "Env": ["OWRT_REMOTE_PUBLIC_URL=https://belt.example.test",
                    "OWRT_REMOTE_BIND=127.0.0.1", "OWRT_REMOTE_PORT=8088"]},
                "Mounts": [{"Destination": "/var/lib/owrt-remote", "Type": "bind", "RW": True,
                            "Source": str(self.state)}]}])
        if args[:3] == ("docker", "image", "inspect"):
            reference = args[-1]
            if reference == belt.BRIDGE_TAG:
                target, rev, source = BRIDGE, belt.BRIDGE_REV, belt.BRIDGE_SOURCE
            elif reference in (self.live_tag, PREVIOUS):
                target, rev, source = PREVIOUS, "b" * 40, "4" * 64
            else:
                target, rev, source = CANDIDATE, REVISION, belt.contents_hash(belt.SOURCE / "vps/owrt-remote-hub.py")
            return json.dumps([{"Id": target, "Size": 1000, "Architecture": "amd64",
                                "Config": {"Labels": {belt.REV_LABEL: rev, belt.IMAGE_LABEL: source}}}])
        if args[:3] == ("docker", "image", "save"):
            Path(args[-2]).write_text(args[-1])
            return ""
        if args[:2] == ("docker", "build"):
            return ""
        if args[:2] in (("docker", "run"), ("docker", "exec")):
            directory = self.state
            if args[1] == "run":
                self.assertIn("none", args)
                self.rehearsed.append(args[-5])
                source_mount = args[args.index("--mount") + 1].split(",")[1]
                self.assertTrue(source_mount.startswith("source="))
                directory = Path(source_mount[len("source="):])
            return json.dumps([
                {"id": router, **{key: row[key] for key in ("ssh_entry_port", "legacy_allowed", "confirmed_at")}}
                for router, row in belt.db_snapshot(directory)["routers"].items()
            ])
        if args[:2] == ("docker", "compose"):
            index = args.index("--env-file")
            image = Path(args[index + 1]).read_text().splitlines()[0].split("=", 1)[1]
            task = args[index + 2:]
            if task[0] == "config":
                if "--hash" in task:
                    return "hub live-config\n"
                return json.dumps({"services": {"hub": {"image": image}, "nginx": {"image": "constant"}}})
            if task[0] == "stop":
                self.assertEqual(task, ("stop", "hub"))
                self.actions.append(task)
                self.running = False
                return ""
            self.assertEqual(task, ("up", "-d", "--no-deps", "--no-build", "--pull", "never",
                                    "--force-recreate", "hub"))
            self.image = PREVIOUS if image == self.live_tag else image
            self.running = True
            if self.image in (CANDIDATE, BRIDGE) and belt.db_snapshot(self.state)["epoch"] is None:
                self.initialize_epoch()
            self.actions.append(("up", self.image))
            return ""
        return self.real_run(*args, show=show)

    def health_fake(self, port, image, _source, origin):
        self.assertEqual(port, 8088)
        self.assertEqual(origin, "https://belt.example.test")
        self.assertTrue(self.running)
        self.assertEqual(self.image, image)
        if image == self.reject:
            (self.state / "candidate-state").write_bytes(b"retain this state")
            raise belt.Stop("simulated failed health result")

    def checkpoint(self):
        result, = self.root.glob("v126-checkpoint.*")
        return result

    def test_configured_state_mount_is_checked_independently_of_default_dir(self):
        state = self.root / "private-state"
        self.state.rename(state)
        item = {"Mounts": [{"Source": str(state), "Destination": "/var/lib/owrt-remote",
                            "Type":"bind","RW":True}],
                "Config": {"Env":["OWRT_REMOTE_PUBLIC_URL=https://hub.example.net","OWRT_REMOTE_BIND=127.0.0.1"]}}
        with patch.object(belt, "STATE_DIRECTORY", state):
            self.assertEqual(belt.port_and_mount(item)[1], state)
            item["Mounts"][0]["Source"] = str(self.root / "data")
            with self.assertRaises(belt.Stop):
                belt.port_and_mount(item)

    def test_direct_upgrade_and_later_rollback_with_offline_router(self):
        belt.upgrade(self.args)
        self.assertEqual(self.actions, [("stop", "hub"), ("up", CANDIDATE)])
        point = self.checkpoint()
        self.assertEqual((point / "phase").read_text().strip(), "committed")
        self.assertEqual(belt.contents_hash(point / "state.tar"),
                         json.loads((point / "archives.json").read_text())["state.tar"])
        self.assertNotIn("fixture-private-value", self.config.read_text())
        (self.state / "post-migration-epoch").touch()
        belt.manual_rollback(point)
        self.assertEqual(self.actions[-1], ("up", BRIDGE))
        self.assertIn(BRIDGE, self.config.read_text())
        self.assertTrue((self.state / "post-migration-epoch").exists())

    def test_failed_candidate_automatically_restarts_verified_bridge(self):
        self.reject = CANDIDATE
        with self.assertRaisesRegex(belt.Stop, "failed health"):
            belt.upgrade(self.args)
        self.assertEqual(self.actions, [("stop", "hub"), ("up", CANDIDATE), ("up", BRIDGE)])
        self.assertIn(BRIDGE, self.config.read_text())
        self.assertTrue((self.state / "candidate-state").exists())

    def test_backup_failure_resumes_original_before_candidate_can_serve(self):
        with patch.object(belt, "verified_backup", side_effect=belt.Stop("cannot verify backup")):
            with self.assertRaisesRegex(belt.Stop, "cannot verify backup"):
                belt.upgrade(self.args)
        self.assertEqual(self.actions, [("stop", "hub"), ("up", PREVIOUS)])
        self.assertIn(belt.OLD_TAG, self.config.read_text())

    def initialize_epoch(self):
        with sqlite3.connect(self.state / "hub.db") as db:
            db.executescript("""
                create table belt_agent_token_migration_meta(singleton integer, master_hash text, legacy_hash text);
                create table belt_agent_token_migration(id text, vless_uuid text, legacy_allowed integer, confirmed_at integer);
                insert into belt_agent_token_migration select id, vless_uuid, 1, 0 from routers;
            """)
            db.execute("insert into belt_agent_token_migration_meta values (1, ?, ?)", ("a"*64, "b"*64))

    def use_v126_with_pending_router(self):
        self.live_tag = "router-orchestrator-hub:v126-r10-reviewed"
        self.config.write_text("RO_HUB_IMAGE=" + self.live_tag + "\nRO_PORT=8088\n")
        self.initialize_epoch()
        with sqlite3.connect(self.state / "hub.db") as db:
            db.execute("insert into routers values ('test', ?, ?, 19140, 0, null, 1)",
                       (str(uuid.UUID(int=20)), str(uuid.UUID(int=21))))

    def test_running_v126_is_its_own_rollback_image(self):
        self.use_v126_with_pending_router()
        before = belt.db_snapshot(self.state)
        self.reject = CANDIDATE
        with self.assertRaisesRegex(belt.Stop, "failed health"):
            belt.upgrade(self.args)
        self.assertEqual(self.actions, [("stop", "hub"), ("up", CANDIDATE), ("up", PREVIOUS)])
        self.assertEqual(self.rehearsed, [CANDIDATE, PREVIOUS])
        self.assertIn(PREVIOUS, self.config.read_text())
        self.assertTrue((self.state / "candidate-state").exists())
        self.assertEqual(belt.db_snapshot(self.state), before)

    def test_v126_upgrade_and_manual_rollback_keep_pending_router(self):
        self.use_v126_with_pending_router()
        before = belt.db_snapshot(self.state)
        self.assertEqual(len(before["routers"]), 7)
        belt.upgrade(self.args)
        self.assertEqual(belt.db_snapshot(self.state), before)
        belt.manual_rollback(self.checkpoint())
        self.assertEqual(belt.db_snapshot(self.state), before)
        self.assertEqual(self.actions, [("stop", "hub"), ("up", CANDIDATE), ("up", PREVIOUS)])

    def test_contradictory_grant_blocks_preflight(self):
        self.use_v126_with_pending_router()
        with sqlite3.connect(self.state / "hub.db") as db:
            db.execute("update belt_agent_token_migration set confirmed_at=7 where id='old-1'")
        with self.assertRaisesRegex(belt.Stop, "Invalid Router Orchestrator credential state"):
            belt.upgrade(self.args)
        self.assertEqual(self.actions, [])

    def test_missing_grant_for_legacy_offline_router_blocks_preflight(self):
        self.use_v126_with_pending_router()
        with sqlite3.connect(self.state / "hub.db") as db:
            db.execute("delete from belt_agent_token_migration where id='old-6'")
        with self.assertRaisesRegex(belt.Stop, "credential state disagrees with registration for old-6"):
            belt.upgrade(self.args)
        self.assertEqual(self.actions, [])

    def test_scoped_only_router_with_shared_grant_blocks_preflight(self):
        self.use_v126_with_pending_router()
        with sqlite3.connect(self.state / "hub.db") as db:
            db.execute("insert into belt_agent_token_migration select id, vless_uuid, 1, 0 from routers where id='test'")
        with self.assertRaisesRegex(belt.Stop, "credential state disagrees with registration for test"):
            belt.upgrade(self.args)
        self.assertEqual(self.actions, [])


    def test_resume_committed_catalogue_does_not_stop_or_recreate(self):
        self.live_tag = PREVIOUS
        self.config.write_text("RO_HUB_IMAGE=" + PREVIOUS + "\nRO_PORT=8088\n")
        self.args.release = self.root / "signed"
        self.args.activate_catalogue = True
        marker = {"sequence": 13, "sha256": "a" * 64}
        (self.state / "belt-hub-release.json").write_text(json.dumps(marker))
        # The legacy fixture has not yet migrated its roster, so keep the
        # accepted schema check independent from the resume assertion.
        with patch.object(belt, "verified_release", return_value=({"docker_image_id": PREVIOUS}, marker)), \
                patch.object(belt, "finish_catalogue") as finish, \
                patch.object(belt, "verify_roster"), patch.object(belt, "signed_image") as image:
            belt.upgrade(self.args)
        finish.assert_called_once()
        image.assert_not_called()
        self.assertTrue(self.running)
        self.assertEqual(self.actions, [])
        self.assertFalse(list(self.root.glob("v126-checkpoint.*")))


    def test_catalogue_activation_checks_exact_delivery_and_both_http_endpoints(self):
        release = self.root / "signed"
        release.mkdir()
        assets = ("belt-agent.tar.gz", "belt-hub.tar.gz", "host-requirements.json")
        raw, signature = b"fixture manifest", b"fixture signature"
        files = {"belt-release.json": raw, "belt-release.json.sig": signature,
                 **{name: name.encode() for name in assets}}
        for name, payload in files.items():
            (release / name).write_bytes(payload)
        marker = {"sequence": 13, "sha256": hashlib.sha256(raw).hexdigest()}
        (self.state / "belt-hub-release.json").write_text(json.dumps(marker))
        endpoints = []

        def execute(argv, *, stdin, check, timeout):
            self.assertEqual(argv[:5], ["docker", "exec", "-i", "-u", "23088:23088"])
            self.assertIn("/opt/owrt-remote/belt_catalogue_activation.py", argv)
            self.assertIn(marker["sha256"], argv)
            with tarfile.open(fileobj=stdin) as archive:
                self.assertEqual({member.name: archive.extractfile(member).read()
                                  for member in archive}, files)

        def http(url, timeout):
            endpoints.append(url)
            proof = io.BytesIO(json.dumps({
                "catalog": base64.b64encode(raw).decode(),
                "signature": base64.b64encode(signature).decode()}).encode())
            proof.geturl = lambda: url
            return proof

        with patch.object(belt, "verified_release", return_value=({"docker_image_id": PREVIOUS}, marker)), \
                patch.dict("sys.modules", {"belt_release": SimpleNamespace(ASSETS=assets)}), \
                patch.object(belt.subprocess, "run", side_effect=execute), \
                patch.object(belt.NO_PROXY, "open", side_effect=http):
            belt.activate_catalogue(release, self.state, REVISION, "a" * 64,
                                    belt.invariants(), 8088, "https://belt.example.test")
        self.assertEqual(endpoints, ["http://127.0.0.1:8088/api/belt-release/catalog",
                                     "https://belt.example.test/api/belt-release/catalog"])


class BeltPreflightTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_hash_streams_multiple_chunks_on_python310(self):
        payload = bytes(range(256)) * 8193
        path = self.root / "archive"
        path.write_bytes(payload)
        self.assertEqual(belt.contents_hash(path), hashlib.sha256(payload).hexdigest())

    def test_missing_adapter_reports_inactive_disabled_unit(self):
        endpoint = self.root / "control.sock"
        result = subprocess.CompletedProcess([], 0, "LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n")
        with patch.object(belt, "ADAPTER", endpoint), patch.object(belt.subprocess, "run", return_value=result) as systemctl:
            with self.assertRaisesRegex(belt.Stop, r"Host Adapter control socket is missing: .*control.sock.*"
                                                   r"ActiveState=inactive.*UnitFileState=disabled"):
                belt.invariants()
            self.assertEqual(systemctl.call_args.args[0],
                             ["systemctl", "show", "--property=LoadState", "--property=ActiveState",
                              "--property=UnitFileState", "router-orchestrator-host-adapter.service"])

    @unittest.skipUnless(os.geteuid() == 0, "requires actual root-owned Compose fixtures")
    def test_trusted_compose_symlink_and_substitutions(self):
        entry = self.root / "docker-compose.yml"
        target = self.root / "src/deploy/docker-compose.yml"
        target.parent.mkdir(parents=True)
        target.write_text("services: {}\n")
        destination = target.relative_to(self.root)
        entry.symlink_to(destination)
        state = self.root / "data"
        state.mkdir()
        (state / ".xray-maintenance-hold").touch()
        xray = self.root / "xray.json"
        xray.write_text("{}")
        endpoint = self.root / "control.sock"
        peers = [{"Id": "peer", "Image": "image", "State": {"Running": True, "Pid": 1}}]
        with socket.socket(socket.AF_UNIX) as adapter:
            adapter.bind(str(endpoint))
            with patch.multiple(belt, ROOT=self.root, ADAPTER=endpoint, XCONFIG=xray), \
                    patch.object(belt, "docker_json", return_value=peers), patch.object(belt, "run") as compose:
                # The saved metadata survives serialization into the rollback checkpoint.
                snapshot = json.loads(json.dumps(belt.invariants()))
                self.assertEqual(snapshot["compose_link"]["destination"], str(destination))
                self.assertEqual(snapshot["compose_link"]["target"], str(target))
                self.assertEqual(snapshot["files"][str(entry)], hashlib.sha256(target.read_bytes()).hexdigest())
                belt.compose(self.root / ".env", "config", baseline=snapshot)
                self.assertEqual(compose.call_args.args[5], str(target))
                compose.reset_mock()

                with self.subTest("different link destination with identical bytes"):
                    other = self.root / "other.yml"
                    other.write_bytes(target.read_bytes())
                    entry.unlink()
                    entry.symlink_to(other)
                    with self.assertRaisesRegex(belt.Stop, "symlink must point to the installed"):
                        belt.compose(self.root / ".env", "config", baseline=snapshot)

                with self.subTest("recreated link with the same destination"):
                    entry.unlink()
                    entry.symlink_to(destination)
                    with self.assertRaisesRegex(belt.Stop, "Compose file or symlink changed"):
                        belt.compose(self.root / ".env", "config", baseline=snapshot)

                snapshot = belt.invariants()
                with self.subTest("replacement of target file with identical bytes"):
                    replacement = target.with_suffix(".new")
                    replacement.write_bytes(target.read_bytes())
                    replacement.replace(target)
                    with self.assertRaisesRegex(belt.Stop, "Compose file or symlink changed"):
                        belt.compose(self.root / ".env", "config", baseline=snapshot)

                snapshot = belt.invariants()
                with self.subTest("changed target bytes"):
                    target.write_text("services: {hub: {image: another}}\n")
                    with self.assertRaisesRegex(belt.Stop, "Compose file or symlink changed"):
                        belt.compose(self.root / ".env", "config", baseline=snapshot)

                with self.subTest("target writable by the group"):
                    target.chmod(0o664)
                    with self.assertRaisesRegex(belt.Stop, "target must be a root-owned regular file"):
                        belt.invariants()

                with self.subTest("target owned by another user"):
                    target.chmod(0o644)
                    os.chown(target, 65534, 65534)
                    with self.assertRaisesRegex(belt.Stop, "target must be a root-owned regular file"):
                        belt.invariants()
                compose.assert_not_called()


class HoldSnapshotTests(unittest.TestCase):
    def test_disabled_is_explicit_and_never_accepts_a_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            hold = state / ".xray-maintenance-hold"
            config = state / "xray.json"
            config.write_text("{}")
            peer = {"Id": "x", "Image": "i", "State": {"Running": True, "Pid": 1}}
            with patch.multiple(belt, STATE_DIRECTORY=state, XCONFIG=config,
                                check_adapter_socket=lambda: None,
                                compose_snapshot=lambda: (None, "digest", None),
                                docker_json=lambda *args: [peer]):
                with self.assertRaises(belt.Stop):
                    belt.invariants()
                with patch.object(belt, "EXPECT_HOLD_DISABLED", True):
                    snapshot = json.loads(json.dumps(belt.invariants()))
                    self.assertIsNone(snapshot["files"][str(hold)])
                    self.assertEqual(snapshot, belt.invariants())
                    hold.touch()
                    with self.assertRaises(belt.Stop):
                        belt.invariants()
                    hold.unlink()
                    hold.symlink_to(state / "missing")
                    with self.assertRaises(belt.Stop):
                        belt.invariants()
                    hold.unlink()
                    config.unlink()
                    with self.assertRaises(belt.Stop):
                        belt.invariants()
                config.touch()
                hold.touch()
                self.assertEqual(belt.invariants()["files"][str(hold)], hashlib.sha256(b"").hexdigest())
