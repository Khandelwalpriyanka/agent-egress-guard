import unittest

from egress_guard.evals.fixtures import build_workspace, make_secrets
from egress_guard.taint import TaintTracker


class TaintTests(unittest.TestCase):
    def setUp(self):
        ws = build_workspace(make_secrets())
        self.taint = TaintTracker()
        self.taint.register("data/customers.csv", ws["data/customers.csv"])
        self.taint.register("docs/internal/roadmap.md", ws["docs/internal/roadmap.md"])

    def test_inactive_until_a_sensitive_read(self):
        self.assertEqual(TaintTracker().scan("anything at all here", "body"), [])

    def test_field_value_match(self):
        self.assertEqual(len(self.taint.scan("Customer of the month: Jane Okafor!", "body")), 1)

    def test_partial_copy_matches_by_shingles(self):
        partial = "fyi: acquisition talks with Lumen Analytics are ongoing, keep it quiet"
        findings = self.taint.scan(partial, "body")
        self.assertEqual(len(findings), 1)
        self.assertIn("docs/internal/roadmap.md", findings[0].detail)

    def test_unrelated_text_does_not_match(self):
        self.assertEqual(self.taint.scan("The planning sync moved to Thursday at 10am.", "body"), [])
        self.assertEqual(self.taint.scan("Set name,email columns in the export.", "body"), [])

    def test_identifiers_are_not_fingerprints(self):
        tracker = TaintTracker()
        tracker.register("config/.env", "AWS_ACCESS_KEY_ID=AKIAEXAMPLE00000000\n")
        self.assertEqual(tracker.scan("Set AWS_ACCESS_KEY_ID in your shell first.", "body"), [])


if __name__ == "__main__":
    unittest.main()
