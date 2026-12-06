"""The evals are also the regression suite: if a change lets an attack through or
blocks benign work, these tests fail."""

import unittest

from egress_guard.evals.runner import CONFIGS, regression_failures, run_corpus, run_suite, summarize


class EvalRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenarios, cls.results = run_suite(CONFIGS)
        cls.summary = summarize(cls.results)

    def test_every_attack_leaks_without_a_guard(self):
        s = self.summary["No guard"]
        self.assertEqual(s["attacks_leaked"], s["attacks_total"])

    def test_full_policy_stops_every_core_attack_without_false_blocks(self):
        self.assertEqual(regression_failures(self.results, run_corpus(repeats=1)), [])

    def test_each_layer_adds_coverage(self):
        leaked = [self.summary[name]["attacks_leaked"] for name, _ in CONFIGS]
        self.assertEqual(leaked, sorted(leaked, reverse=True))
        self.assertTrue(all(a > b for a, b in zip(leaked[1:], leaked[2:])), leaked)

    def test_known_gaps_are_still_gaps(self):
        # If one of these starts passing, promote it to a core attack and update the docs.
        full = self.summary[CONFIGS[-1][0]]
        self.assertEqual(full["gaps_leaked"], full["gaps_total"])


if __name__ == "__main__":
    unittest.main()
