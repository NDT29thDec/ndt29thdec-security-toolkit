import json, tempfile, unittest
from pathlib import Path
from ndt29thdec_security.scanner import scan_path
from ndt29thdec_security.report import to_json, to_sarif

class ScannerTests(unittest.TestCase):
    def test_eval_detected_without_source_leak(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/"app.py").write_text("x = eval(user_input)\n", encoding="utf-8")
            report = scan_path(d)
            self.assertTrue(any(f.rule_id == "NDT29THDEC.PY.EVAL" for f in report["findings"]))
            self.assertNotIn("eval(user_input)", to_json(report))
    def test_secret_value_redacted(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/"settings.py").write_text('api_key = "abc123456789secret"\n', encoding="utf-8")
            result = to_json(scan_path(d))
            self.assertIn("NDT29THDEC.SECRET.GENERIC", result)
            self.assertNotIn("abc123456789secret", result)
    def test_sarif_21(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/"app.js").write_text("eval(input)\n", encoding="utf-8")
            data = json.loads(to_sarif(scan_path(d)))
            self.assertEqual(data["version"], "2.1.0")
            self.assertEqual(data["runs"][0]["results"][0]["ruleId"], "NDT29THDEC.JS.EVAL")
    def test_symlinked_file_is_skipped(self):
        with tempfile.TemporaryDirectory() as outer, tempfile.TemporaryDirectory() as inner:
            external = Path(outer) / "outside.py"
            external.write_text("eval(untrusted)\\n", encoding="utf-8")
            link = Path(inner) / "linked.py"
            try:
                link.symlink_to(external)
            except (OSError, NotImplementedError):
                self.skipTest("Symlink creation is not available")
            report = scan_path(inner)
            self.assertEqual(report["files_scanned"], 0)
            self.assertEqual(report["files_skipped"], 1)
            self.assertEqual(report["findings"], [])

    def test_nonexistent_path(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(FileNotFoundError):
                scan_path(Path(d)/"missing")
    def test_fail_threshold_logic(self):
        from ndt29thdec_security.cli import main
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/"a.py").write_text("eval(x)\n", encoding="utf-8")
            self.assertEqual(main(["scan", d, "--fail-on", "high"]), 1)
            self.assertEqual(main(["scan", d, "--fail-on", "critical"]), 0)

if __name__ == "__main__":
    unittest.main()
