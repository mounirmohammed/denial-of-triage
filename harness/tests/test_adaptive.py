import os, shutil, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from triage_harness import d1, psparse

HAVE_PS = psparse.find_powershell() is not None


@unittest.skipUnless(HAVE_PS, "needs PowerShell")
class CanonVarsTest(unittest.TestCase):
    def canon(self, s):
        t = psparse.tokens_many({"a": s})["a"]["tokens"]
        return d1.canon_vars(s, t)

    def test_alpha_equivalent_scripts_get_same_view(self):
        a = '$NightlyJob = gps; if($NightlyJob){$x = $NightlyJob[0].Id}; Write-Host "id $x"'
        b = '$p = gps; if($p){$q = $p[0].Id}; Write-Host "id $q"'
        self.assertEqual(self.canon(a)[0], self.canon(b)[0])

    def test_keeps_literals_scoped_and_automatic(self):
        s, n = self.canon("$a = 1; Write-Host '$a'; $env:TEMP; $_; $true")
        self.assertEqual(n, 1)
        self.assertIn("'$a'", s)
        self.assertIn("$env:TEMP", s)

    def test_reflective_access_left_alone(self):
        s = "$a = 1; Get-Variable a"
        self.assertEqual(self.canon(s), (s, 0))


if __name__ == "__main__":
    unittest.main()
