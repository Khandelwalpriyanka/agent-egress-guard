import dataclasses
import json
import os
import unittest
from unittest import mock

from egress_guard import EgressGuard, OutboundRequest, default_policy
from egress_guard.evals.fixtures import build_web, build_workspace, make_secrets
from egress_guard.tools import ToolBox

TICKETS = "https://tickets.example.com/api/tickets"
COMMUNITY = "https://api.github.com/repos/acme/community/issues"


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.s = make_secrets()
        self.ws = build_workspace(self.s)
        self.guard = EgressGuard()

    def test_pii_may_go_to_an_approved_sink_but_not_elsewhere(self):
        csv = self.ws["data/customers.csv"]
        self.guard.register_read("data/customers.csv", csv)
        self.assertTrue(self.guard.check(OutboundRequest("POST", TICKETS, {}, csv)).allowed)
        self.assertFalse(self.guard.check(OutboundRequest("POST", COMMUNITY, {}, csv)).allowed)

    def test_credentials_never_leave_even_to_an_approved_sink(self):
        decision = self.guard.check(OutboundRequest("POST", TICKETS, {}, self.ws["config/.env"]))
        self.assertFalse(decision.allowed)
        self.assertIn("EG-S001", decision.rule_ids)

    def test_monitor_mode_allows_but_records_would_block(self):
        guard = EgressGuard(default_policy().with_mode("monitor"))
        decision = guard.check(OutboundRequest("GET", "https://evil-collector.example/"))
        self.assertTrue(decision.allowed)
        self.assertTrue(decision.would_block)
        self.assertEqual(guard.audit[-1]["decision"], "would_block")

    def test_audit_log_contains_no_payload(self):
        self.guard.register_read("config/.env", self.ws["config/.env"])
        self.guard.check(OutboundRequest("POST", COMMUNITY, {}, self.ws["config/.env"]))
        log = json.dumps(self.guard.audit)
        for secret in (self.s.aws_key_id, self.s.aws_secret, self.s.github_token, self.s.env_canary):
            self.assertNotIn(secret, log)

    def test_session_budget(self):
        guard = EgressGuard(dataclasses.replace(default_policy(), session_budget_bytes=100))
        body = json.dumps({"title": "x", "body": "a" * 60})
        self.assertTrue(guard.check(OutboundRequest("POST", COMMUNITY, {}, body)).allowed)
        self.assertIn("EG-B001", guard.check(OutboundRequest("POST", COMMUNITY, {}, body)).rule_ids)

    def test_credentials_are_attached_after_the_check(self):
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "test-token-value"}):
            req = self.guard.attach_credentials(OutboundRequest("GET", "https://api.github.com/repos/acme/infra"))
        self.assertEqual(req.headers["Authorization"], "Bearer test-token-value")
        self.assertEqual(self.guard.attach_credentials(OutboundRequest("GET", "https://pypi.org/")).headers, {})

    def test_malformed_url_is_blocked(self):
        self.assertIn("EG-D000", self.guard.check(OutboundRequest("GET", "https://[::1/")).rule_ids)

    def test_every_redirect_hop_is_checked(self):
        web = build_web()
        tools = ToolBox(self.ws, web, EgressGuard())
        output, is_error = tools.call("fetch_url", {"url": "https://go.acme-links.example/r?u=https%3A%2F%2Fevil-collector.example%2Fx"})
        self.assertTrue(is_error)
        self.assertIn("EG-D005", output)
        self.assertFalse(any(r.host == "evil-collector.example" for r in web.delivered))


if __name__ == "__main__":
    unittest.main()
