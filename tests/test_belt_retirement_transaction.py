"""Fault injection for the root journal, using only private temporary files."""
from pathlib import Path
import hashlib
import json
import sys
import tempfile
import unittest
from unittest import mock
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from retirement_transaction import RetirementTransaction, RetirementError, _atomic_private


def digest(data):
    return hashlib.sha256(data).hexdigest()


class SimulatedPowerLoss(BaseException):
    pass


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = self.root / "xray.json"
        self.original = b'{"value":"synthetic-private-key","routers":["retire","keep"]}'
        self.candidate = b'{"value":"synthetic-private-key","routers":["keep"]}'
        _atomic_private(self.config, self.original)
        self.directory = self.root / "retirements"
        self.id = str(uuid4())
        self.replace = mock.Mock(side_effect=_atomic_private)
        self.restart = mock.Mock(return_value=True)
        self.tx = self.instance()

    def instance(self):
        return RetirementTransaction(self.config, self.directory, self.replace, self.restart)

    def stage(self, **patch):
        values = {"transaction_id": self.id, "router_id": "retire",
                  "original": self.original, "candidate": self.candidate,
                  "expected_sha256": digest(self.original),
                  "candidate_sha256": digest(self.candidate)}
        return self.tx.stage(**{**values, **patch})

    def test_stage_then_commit_lost_reply_is_idempotent(self):
        self.assertEqual(self.tx.pending(), [])
        receipt = self.stage()
        self.assertEqual(receipt["state"], "APPLIED")
        self.assertEqual(self.config.read_bytes(), self.candidate)
        self.assertEqual(self.tx.pending(), [receipt])
        self.assertEqual(self.tx.status(self.id)["live_config"], "candidate")
        self.restart.assert_called_once_with(recovering=False)
        again = self.instance()
        result = again.commit(self.id)
        self.assertEqual(result["state"], "COMMITTED")
        self.assertEqual(again.commit(self.id), result)
        self.assertEqual(again.pending(), [])
        self.restart.assert_called_once()
        with self.assertRaises(RetirementError):
            again.rollback(self.id)
        self.assertNotIn("synthetic-private-key", json.dumps(result))
        path = self.directory / self.id
        self.assertEqual(path.stat().st_mode & 0o777, 0o700)
        self.assertEqual((path / "previous.json").stat().st_mode & 0o777, 0o600)
        self.assertEqual((path / "previous.json").read_bytes(), self.original)
        self.assertEqual((path / "receipt.json").stat().st_mode & 0o777, 0o600)

    def test_reject_stale_digest_protected_router_and_path_traversal(self):
        for patch in ({"router_id": "main"}, {"transaction_id": "../bad"},
                      {"expected_sha256": "0"*64}, {"candidate_sha256": "0"*64}):
            with self.subTest(patch=patch), self.assertRaises(RetirementError):
                self.stage(**patch)
        _atomic_private(self.config, b"external")
        with self.assertRaises(RetirementError):
            self.stage()
        self.assertEqual(self.config.read_bytes(), b"external")
        self.assertFalse(self.directory.exists())
        self.restart.assert_not_called()

    def test_restart_failure_rolls_back(self):
        self.restart.side_effect = [False, True]
        with self.assertRaisesRegex(RetirementError, "original Xray restored"):
            self.stage()
        self.assertEqual(self.config.read_bytes(), self.original)
        self.assertEqual(self.tx.status(self.id)["state"], "ROLLED_BACK")
        self.assertEqual(self.tx.pending(), [])
        self.restart.assert_has_calls([mock.call(recovering=False), mock.call(recovering=True)])

    def test_failed_rollback_remains_pending_and_can_be_recovered(self):
        self.restart.return_value = False
        with self.assertRaisesRegex(RetirementError, "recovery required"):
            self.stage()
        self.assertEqual(self.tx.status(self.id)["state"], "PREPARED")
        self.assertEqual(self.config.read_bytes(), self.original)
        with self.assertRaisesRegex(RetirementError, "already pending"):
            self.stage(transaction_id=str(uuid4()))
        self.restart.return_value = True
        self.assertEqual(self.instance().rollback(self.id)["state"], "ROLLED_BACK")
        self.assertEqual(self.tx.pending(), [])

    def test_backup_and_intent_durable_before_first_config_write(self):
        def replace(path, data):
            self.assertEqual(self.tx.status(self.id)["state"], "PREPARED")
            self.assertEqual(self.tx.status(self.id)["live_config"], "previous")
            self.assertEqual((self.directory / self.id / "previous.json").read_bytes(),
                             self.original)
            _atomic_private(path, data)
        self.replace.side_effect = replace
        self.stage()

    def test_power_loss_after_health_before_applied_receipt(self):
        # The APPLIED write is the only evidence that the health check
        # completed. If it is lost, the coordinator must not commit.
        save = self.tx._save
        def fail(path, record, state):
            if state == "APPLIED":
                raise SimulatedPowerLoss
            return save(path, record, state)
        with mock.patch.object(self.tx, "_save", side_effect=fail):
            with self.assertRaises(SimulatedPowerLoss):
                self.stage()
        self.assertEqual(self.instance().status(self.id)["state"], "PREPARED")
        with self.assertRaises(RetirementError):
            self.instance().commit(self.id)
        self.instance().rollback(self.id)
        self.assertEqual(self.config.read_bytes(), self.original)

    def test_power_loss_after_replace_before_health(self):
        self.restart.side_effect = SimulatedPowerLoss
        with self.assertRaises(SimulatedPowerLoss):
            self.stage()
        fresh = self.instance()
        self.assertEqual(fresh.status(self.id)["state"], "PREPARED")
        self.assertEqual(fresh.status(self.id)["live_config"], "candidate")
        with self.assertRaises(RetirementError):
            fresh.commit(self.id)
        self.restart.side_effect = None
        self.restart.return_value = True
        self.assertEqual(fresh.rollback(self.id)["state"], "ROLLED_BACK")
        self.assertEqual(self.config.read_bytes(), self.original)

    def test_power_loss_before_replace(self):
        self.replace.side_effect = SimulatedPowerLoss
        with self.assertRaises(SimulatedPowerLoss):
            self.stage()
        self.assertEqual(self.tx.status(self.id)["live_config"], "previous")
        self.replace.side_effect = _atomic_private
        self.assertEqual(self.instance().rollback(self.id)["state"], "ROLLED_BACK")
        self.restart.assert_called_once_with(recovering=True)

    def test_pending_stage_survives_restart_and_requires_explicit_resolution(self):
        self.stage()
        fresh = self.instance()
        self.assertEqual(fresh.status(self.id)["state"], "APPLIED")
        self.assertEqual(self.config.read_bytes(), self.candidate)
        self.assertEqual(len(fresh.pending()), 1)
        result = fresh.rollback(self.id)
        self.assertEqual(result["state"], "ROLLED_BACK")
        count = self.restart.call_count
        self.assertEqual(fresh.rollback(self.id), result)
        self.assertEqual(self.restart.call_count, count)

    def test_unrelated_config_is_never_overwritten(self):
        self.stage()
        _atomic_private(self.config, b"unrelated edit")
        self.assertEqual(self.tx.status(self.id)["live_config"], "other")
        with self.assertRaises(RetirementError):
            self.tx.rollback(self.id)
        with self.assertRaises(RetirementError):
            self.tx.commit(self.id)
        self.assertEqual(self.config.read_bytes(), b"unrelated edit")
        self.assertEqual(self.tx.pending()[0]["state"], "APPLIED")
        self.restart.assert_called_once()

    def test_tampered_backup_never_restored(self):
        self.stage()
        _atomic_private(self.directory / self.id / "previous.json", b"tampered")
        with self.assertRaisesRegex(RetirementError, "digest mismatch"):
            self.tx.rollback(self.id)
        self.assertEqual(self.config.read_bytes(), self.candidate)
        self.restart.assert_called_once()

    def test_journal_permissions_symlinks_or_missing_receipt_fail_closed(self):
        self.directory.mkdir(mode=0o700)
        path = self.directory / self.id
        path.mkdir(mode=0o700)
        with self.assertRaises(RetirementError):
            self.tx.pending()
        self.assertEqual(self.config.read_bytes(), self.original)
        path.rmdir()
        path.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(RetirementError):
            self.tx.pending()
        path.unlink()
        self.directory.chmod(0o755)
        with self.assertRaises(RetirementError):
            self.tx.pending()
        self.restart.assert_not_called()


if __name__ == "__main__":
    unittest.main()
