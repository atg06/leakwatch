import tempfile
import unittest
from pathlib import Path

from leakwatch import scan_path, scan_text
from leakwatch.cli import main


class ScanTextTests(unittest.TestCase):
    def test_aws_key(self):
        f = scan_text("key = AKIAIOSFODNN7EXAMPLQ")
        self.assertEqual(f[0].rule, "aws-access-key")
        self.assertNotIn("IOSFODNN7EXAMPLQ", f[0].preview)

    def test_github_token(self):
        f = scan_text("t=ghp_" + "a1B2c3D4" * 5)
        self.assertTrue(any(x.rule == "github-token" for x in f))

    def test_private_key(self):
        f = scan_text("-----BEGIN RSA PRIVATE KEY-----")
        self.assertEqual(f[0].rule, "private-key")

    def test_generic_secret(self):
        f = scan_text('db_password = "k9X2mQ7vLp4RtZ8w"')
        self.assertEqual(f[0].rule, "generic-secret")

    def test_generic_secret_quoted_key(self):
        # JSON / YAML style: the key itself is quoted.
        f = scan_text('{"api_key": "k9X2mQ7vLp4RtZ8w"}')
        self.assertEqual([x.rule for x in f], ["generic-secret"])

    def test_multiple_findings_on_one_line(self):
        f = scan_text('{"password": "k9X2mQ7vLp4RtZ8w", "token": "Zq8Lm3Pw7Rt2Xv9K"}')
        self.assertEqual(len(f), 2)
        f = scan_text("a=AKIAIOSFODNN7EXAMPLQ b=AKIAIOSFODNN7EXAMPLR")
        self.assertEqual(len(f), 2)

    def test_specific_token_not_reported_twice(self):
        f = scan_text('GITHUB_TOKEN = "ghp_' + "a1B2c3D4" * 5 + '"')
        self.assertEqual([x.rule for x in f], ["github-token"])

    def test_encrypted_private_key(self):
        f = scan_text("-----BEGIN ENCRYPTED PRIVATE KEY-----")
        self.assertEqual(f[0].rule, "private-key")

    def test_placeholder_ignored(self):
        self.assertEqual(scan_text('api_key = "your_api_key_here"'), [])

    def test_inline_ignore(self):
        self.assertEqual(scan_text("k = AKIAIOSFODNN7EXAMPLQ  # leakwatch:ignore"), [])

    def test_clean_text(self):
        self.assertEqual(scan_text("print('hello world')"), [])


class ScanPathTests(unittest.TestCase):
    def test_directory_and_ignore_file(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "a.py").write_text('token = "k9X2mQ7vLp4RtZ8wQa"\n')
            (root / "skip.txt").write_text("AKIAIOSFODNN7EXAMPLQ\n")
            (root / ".leakwatchignore").write_text("skip.txt\n")
            (root / "bin.dat").write_bytes(b"\x00\x01AKIAIOSFODNN7EXAMPLQ")
            findings = scan_path(root)
            self.assertEqual(len(findings), 1)
            self.assertTrue(findings[0].path.endswith("a.py"))

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(main([d]), 0)
            (Path(d) / "x.env").write_text("AKIAIOSFODNN7EXAMPLQ\n")
            self.assertEqual(main([d]), 1)

    def test_cli_exclude(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "fixtures").mkdir()
            (Path(d) / "fixtures" / "keys.txt").write_text("AKIAIOSFODNN7EXAMPLQ\n")
            self.assertEqual(main([d]), 1)
            self.assertEqual(main([d, "--exclude", "fixtures/*"]), 0)
            self.assertEqual(main([d, "-e", "*.txt"]), 0)

    def test_cli_missing_path(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(main([str(Path(d) / "does-not-exist")]), 2)


if __name__ == "__main__":
    unittest.main()
