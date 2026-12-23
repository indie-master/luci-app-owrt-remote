"""Check private logging, compact output and honest status on errors."""
import importlib.util
import io
from pathlib import Path
import sys
import tempfile
import unittest

source = Path(__file__).resolve().parents[1] / "tools/ro-deploy-release.py"
spec = importlib.util.spec_from_file_location("ro_deploy_release", source)
deploy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deploy)


class ReportTests(unittest.TestCase):
    def test_success_and_missing_acceptance(self):
        for code, verified, expected in ((0, True, 0), (0, False, 1), (7, False, 7)):
            with self.subTest(code=code, verified=verified), tempfile.TemporaryDirectory() as directory:
                output = io.StringIO()
                message = "Catalogue 13 verified through local and public HUB. Agents unchanged." if verified else "catalogue incomplete"
                cmd = [sys.executable, "-c", f"print('technical detail'); print({message!r}); raise SystemExit({code})"]
                self.assertEqual(deploy.report(cmd, output=output, log_directory=directory), expected)
                self.assertEqual("HUB / каталог   PASS" in output.getvalue(), expected == 0)
                self.assertNotIn("technical detail", output.getvalue())
                log, = Path(directory).iterdir()
                self.assertIn("technical detail", log.read_text())
                self.assertEqual(log.stat().st_mode & 0o777, 0o600)
