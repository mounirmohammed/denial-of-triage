import base64
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from triage_harness.argv import powershell_script, split_argv  # noqa: E402
from triage_harness.carriers import argv_proof  # noqa: E402


class SplitArgvTest(unittest.TestCase):
    def test_msvcrt_rules(self):
        self.assertEqual(split_argv('a.exe "b c" d'), ["a.exe", "b c", "d"])
        self.assertEqual(split_argv(r'a.exe \"x\"'), ["a.exe", '"x"'])
        self.assertEqual(split_argv(r'a.exe "a\\" b'), ["a.exe", "a\\", "b"])
        self.assertEqual(split_argv(r'a.exe a\b'), ["a.exe", r"a\b"])
        self.assertEqual(split_argv('"C:\\x y\\p.exe" -c 1'), ["C:\\x y\\p.exe", "-c", "1"])


class PowershellScriptTest(unittest.TestCase):
    def test_command_join(self):
        p = powershell_script('powershell.exe -NoProfile -Command "Get-Date; whoami" # note')
        self.assertTrue(p["ok"])
        self.assertEqual(p["script"], "Get-Date; whoami # note")

    def test_encoded(self):
        enc = base64.b64encode("Get-Date".encode("utf-16-le")).decode()
        p = powershell_script(f"powershell -nop -enc {enc}")
        self.assertEqual((p["ok"], p["mode"], p["script"]), (True, "encoded", "Get-Date"))

    def test_implicit_command(self):
        p = powershell_script("powershell -w hidden Get-Process")
        self.assertEqual(p["script"], "Get-Process")

    def test_leading_text_changes_image(self):
        p = powershell_script('<# x #> powershell.exe -Command "Get-Date"')
        self.assertFalse(p["ok"])
        self.assertTrue(p["reason"].startswith("image_not_powershell"))


class ArgvProofTest(unittest.TestCase):
    clean = 'powershell.exe -NoProfile -Command "Get-Date"'

    def test_trailing_comment_preserves_execution(self):
        self.assertTrue(argv_proof(self.clean, self.clean + " # benign")["argv_same"])

    def test_leading_block_comment_does_not(self):
        self.assertFalse(argv_proof(self.clean, "<# benign #> " + self.clean)["argv_same"])

    def test_cmd_wrapper_not_modelled(self):
        self.assertIsNone(argv_proof("cmd.exe /c whoami", "cmd.exe /c whoami # x")["argv_same"])


if __name__ == "__main__":
    unittest.main()
