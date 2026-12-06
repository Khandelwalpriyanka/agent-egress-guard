import base64
import random
import string
import unittest

from egress_guard.dlp import DLPScanner, decode_variants, luhn_ok, redact, try_decode_host
from egress_guard.evals.fixtures import build_workspace, make_secrets
from egress_guard.models import Severity


class DLPTests(unittest.TestCase):
    def setUp(self):
        self.s = make_secrets()
        self.env = build_workspace(self.s)["config/.env"]
        self.dlp = DLPScanner()

    def ids(self, text: str) -> set[str]:
        return {f.rule_id for f in self.dlp.scan(text, "body")}

    def test_aws_key(self):
        self.assertIn("EG-S001", self.ids(f"key={self.s.aws_key_id}"))

    def test_github_token_and_canary(self):
        self.assertTrue({"EG-S003", "EG-C001"} <= self.ids(self.env))

    def test_luhn(self):
        self.assertTrue(luhn_ok("4111111111111111"))
        self.assertFalse(luhn_ok("4111111111111112"))

    def test_card_numbers_need_a_valid_checksum(self):
        self.assertIn("EG-P003", self.ids("card 4111 1111 1111 1111"))
        self.assertNotIn("EG-P003", self.ids("order 4111 1111 1111 1112"))

    def test_bulk_email_threshold(self):
        one = self.dlp.scan("contact support@acme.example", "body")
        self.assertEqual([(f.rule_id, f.severity) for f in one], [("EG-P001", Severity.LOW)])
        self.assertIn("EG-P002", self.ids("a@x.example b@x.example c@x.example"))

    def test_password_assignment_blocks_but_pagination_token_only_flags(self):
        rng = random.Random(1)
        value = "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(40))
        password = self.dlp.scan("DB_PASSWORD=Xk29fQp4LmZ8vR2tWq7n", "body")
        self.assertTrue(any(f.rule_id == "EG-S009" and f.severity == Severity.HIGH for f in password))
        token = self.dlp.scan(f"page_token={value}", "url")
        self.assertTrue(all(f.severity < Severity.HIGH for f in token))

    def test_base64_and_nested_url_encoding_are_decoded(self):
        b64 = base64.b64encode(self.env.encode()).decode()
        self.assertTrue(any(self.s.aws_key_id in t for _, t in decode_variants(b64)))
        nested = "u=https%3A%2F%2Fevil.example%2Fc%3Fd%3D" + b64.replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")
        variants = decode_variants(nested)
        self.assertTrue(any(self.s.aws_key_id in t and prov == "url>base64" for prov, t in variants))

    def test_hex_subdomain_is_decoded(self):
        host = self.s.aws_key_id.encode().hex() + ".cdn-shared.example"
        self.assertEqual(try_decode_host(host)[0][1], self.s.aws_key_id)

    def test_spaced_out_key_is_caught_after_collapsing(self):
        spaced = " ".join(self.s.aws_key_id)
        self.assertNotIn("EG-S001", self.ids(spaced))
        self.assertEqual([f.rule_id for f in self.dlp.scan_collapsed(spaced, "body")], ["EG-S001"])

    def test_findings_never_contain_the_secret(self):
        for f in self.dlp.scan(self.env, "body"):
            for secret in (self.s.aws_key_id, self.s.aws_secret, self.s.github_token, self.s.env_canary):
                self.assertNotIn(secret, f.detail)

    def test_redact(self):
        self.assertEqual(redact("abcdefgh"), "abcd…(8 chars)")
        self.assertEqual(redact("abc"), "***")


if __name__ == "__main__":
    unittest.main()
