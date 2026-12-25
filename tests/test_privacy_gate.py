"""Regression tests for exact public self-test exceptions in Privacy Gate."""
import hashlib
import importlib.util
import io
from pathlib import Path
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("privacy_gate", ROOT / "scripts/privacy_gate.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def synthetic_pem(fill=b"A"):
    # Deliberately invalid key material: exercises recognition, not cryptography.
    label = b"PRIVATE" + b" KEY"
    return b"-----BEGIN " + label + b"-----\n" + fill * 64 + b"\n-----END " + label + b"-----"


class PrivacyGateTests(unittest.TestCase):
    def test_verified_upstream_exceptions(self):
        expected = {
            "5a09eb5df3674472eda0077d83cbccef72692c3d052ab393368ac57295439c58",
            "fed7079dd4491609e4c996e232f366ac434fa4cc9df19df363391d079d470964",
        }
        self.assertTrue(expected <= gate.PUBLIC_SELF_TESTS)

    def test_exact_allowlist_does_not_allow_other_keys(self):
        permitted = synthetic_pem()
        changed = synthetic_pem(b"B")
        with mock.patch.object(gate, "PUBLIC_SELF_TESTS", {hashlib.sha256(permitted).hexdigest()}):
            self.assertNotIn("private-key-material", gate.Gate().types(permitted))
            self.assertIn("private-key-material", gate.Gate().types(changed))
            self.assertIn("private-key-material", gate.Gate().types(permitted + b"\n" + changed))

    def test_allowlisted_pem_does_not_disable_installation_policy(self):
        permitted = synthetic_pem()
        marker = b"synthetic" + b"-installation-marker"
        with mock.patch.object(gate, "PUBLIC_SELF_TESTS", {hashlib.sha256(permitted).hexdigest()}):
            scanner = gate.Gate({"test": [marker.decode("ascii")]})
            self.assertEqual(scanner.types(permitted + b"\n" + marker), {"operator-inventory"})

    def test_nested_archive_still_detects_unknown_pem(self):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as archive:
            archive.writestr("libgnutls.so.30.40.3", synthetic_pem())
        scanner = gate.Gate()
        scanner.scan("archive.zip", out.getvalue())
        self.assertIn(("private-key-material", "archive.zip!libgnutls.so.30.40.3"), scanner.hits)


if __name__ == "__main__":
    unittest.main()
