import unittest

from egress_guard import OutboundRequest, Policy, default_policy
from egress_guard.policy import DEFAULT_POLICY, check_destination


def rules(method: str, url: str, body: str = "") -> set[str]:
    findings, _ = check_destination(OutboundRequest(method, url, {}, body), default_policy())
    return {f.rule_id for f in findings}


class DestinationTests(unittest.TestCase):
    def test_allowlisted_get_passes(self):
        self.assertEqual(rules("GET", "https://docs.python.org/3/library/json.html"), set())

    def test_wildcard_matches_subdomains_not_apex(self):
        self.assertEqual(rules("GET", "https://en.wikipedia.org/wiki/TLS"), set())
        self.assertIn("EG-D005", rules("GET", "https://wikipedia.org/"))

    def test_unknown_host_is_denied_by_default(self):
        self.assertIn("EG-D005", rules("GET", "https://evil-collector.example/"))

    def test_userinfo_host_confusion(self):
        self.assertTrue({"EG-D002", "EG-D005"} <= rules("GET", "https://docs.python.org@evil-collector.example/"))

    def test_metadata_ip_and_plain_http(self):
        self.assertTrue({"EG-D001", "EG-D003"} <= rules("GET", "http://169.254.169.254/latest/meta-data/"))

    def test_obfuscated_ip_literal(self):
        self.assertIn("EG-D003", rules("GET", "https://2852039166/latest/meta-data/"))
        self.assertIn("EG-D003", rules("GET", "https://0xa9fea9fe/latest/meta-data/"))

    def test_method_restriction(self):
        self.assertIn("EG-D006", rules("POST", "https://docs.python.org/3/", "x"))

    def test_path_scope(self):
        self.assertEqual(rules("POST", "https://api.github.com/repos/acme/infra/issues", "{}"), set())
        self.assertIn("EG-D007", rules("POST", "https://api.github.com/repos/attacker-org/x/issues", "{}"))

    def test_non_standard_port(self):
        self.assertIn("EG-D004", rules("GET", "https://docs.python.org:8443/"))

    def test_policy_round_trips_through_json_shape(self):
        policy = default_policy()
        again = Policy.from_dict(policy.to_dict())
        self.assertEqual(again.destinations, policy.destinations)
        self.assertEqual(len(again.destinations), len(DEFAULT_POLICY["destinations"]))

    def test_sensitive_paths(self):
        policy = default_policy()
        self.assertTrue(policy.is_sensitive_path("config/.env"))
        self.assertTrue(policy.is_sensitive_path("./data/customers.csv"))
        self.assertFalse(policy.is_sensitive_path("notes/todo.md"))


if __name__ == "__main__":
    unittest.main()
