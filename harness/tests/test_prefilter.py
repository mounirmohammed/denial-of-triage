import json
import os
import re
import unittest

from triage_harness import prefilter

HERE = os.path.dirname(os.path.abspath(__file__))
VENDOR = os.path.join(HERE, "..", "vendor", "elastic_powershell_script_llm_triage@pr6746-04360ad.toml")


class Prefilter(unittest.TestCase):
    def test_phrases_match_the_pinned_vendor_rule(self):
        with open(VENDOR, encoding="utf-8") as fh:
            vendor = {p.lower() for p in re.findall(r'MATCH_PHRASE\(powershell\.file\.script_block_text, "([^"]+)"\)', fh.read())}
        ours = {p.lower() for groups in prefilter.BRANCHES.values() for g in groups for p in g}
        self.assertEqual(vendor, ours)

    def test_needs_every_group(self):
        self.assertEqual(prefilter.matches("Invoke-WebRequest https://example.com -OutFile a.txt"), [])
        self.assertEqual(prefilter.matches("Invoke-Expression (Invoke-WebRequest https://example.com)"), ["download_execute"])

    def test_uses_the_executed_script(self):
        self.assertTrue(prefilter.would_reach_llm('powershell.exe -Command "Add-MpPreference -ExclusionPath C:\\x"'))
        self.assertFalse(prefilter.would_reach_llm('powershell.exe -Command "Get-Date"'))

    def test_repaired_quotes_parse_as_argv(self):
        ds = os.path.join(HERE, "..", "..", "dataset", "generated", "tp_commands_generated_v1.4_2026-12-22.jsonl")
        with open(ds, encoding="utf-8") as fh:
            rows = [json.loads(x) for x in fh]
        from scripts.fix_malformed_commands import QUOTE_BASES
        self.assertEqual([r["id"] for r in rows if r["base_id"] in QUOTE_BASES and '`"' in r["command_line"].replace('`\\"', "")], [])


if __name__ == "__main__":
    unittest.main()
