import datetime as dt
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from guardrails import auto_reply, dns_gate
from guardrails.bounce_guard import Rule, evaluate
from guardrails.dns import DNSLookupError, FakeResolver
from guardrails.mx import classify_mx, mailbox_provider


def google_domain(name: str, dmarc: str = "v=DMARC1; p=quarantine;") -> dict:
    return {(name, "MX"): ["1 aspmx.l.google.com", "5 alt1.aspmx.l.google.com"],
            (name, "TXT"): ["v=spf1 include:_spf.google.com ~all"],
            (f"google._domainkey.{name}", "TXT"): ["v=DKIM1; k=rsa; p=MIIBIjANBg"],
            (f"_dmarc.{name}", "TXT"): [dmarc]}


class MxTests(unittest.TestCase):
    def test_classify_mx(self):
        self.assertEqual(classify_mx(["aspmx.l.google.com"]), "google")
        self.assertEqual(classify_mx(["example-com.mail.protection.outlook.com"]), "microsoft365")
        self.assertEqual(classify_mx(["smtp.secureserver.net"]), "godaddy")
        self.assertEqual(classify_mx(["mx.example.net"]), "other")
        self.assertEqual(classify_mx([]), "none")
        self.assertEqual(classify_mx(None), "unknown")

    def test_microsoft365_behind_a_gateway(self):
        res = FakeResolver({("acme.com", "MX"): ["10 mx0a-001.pphosted.com"],
                            ("acme.com", "TXT"): ["v=spf1 include:spf.protection.outlook.com -all"]})
        r = mailbox_provider(res, "Acme.com.")
        self.assertEqual((r.mx_provider, r.mailbox, r.behind_gateway), ("other", "microsoft365", True))
        self.assertTrue(r.is_microsoft365)

    def test_failed_lookup_is_unknown_not_none(self):
        res = FakeResolver({("acme.com", "MX"): DNSLookupError("timeout")})
        self.assertEqual(mailbox_provider(res, "acme.com").mailbox, "unknown")


class DnsGateTests(unittest.TestCase):
    def test_good_google_domain_passes(self):
        c = dns_gate.check_domain(FakeResolver(google_domain("send-example.com")), "send-example.com", "google")
        self.assertTrue(c.passed, c.failures)
        self.assertEqual(c.dmarc_policy, "quarantine")

    def test_weak_dmarc_fails(self):
        res = FakeResolver(google_domain("send-example.com", "v=DMARC1; p=none"))
        c = dns_gate.check_domain(res, "send-example.com", "google")
        self.assertFalse(c.passed)
        self.assertIn("DMARC p=none (minimum p=quarantine)", c.failures)

    def test_missing_spf_dkim_and_wrong_mx(self):
        res = FakeResolver({("bad.com", "MX"): ["10 mx.other-host.net"]})
        f = " | ".join(dns_gate.check_domain(res, "bad.com", "google").failures)
        for part in ("SPF missing", "DKIM", "DMARC missing", "MX provider other"):
            self.assertIn(part, f)

    def test_drift_against_baseline(self):
        good = dns_gate.run(FakeResolver(google_domain("a.com")), {"a.com": "google"})
        with TemporaryDirectory() as d:
            p = Path(d) / "baseline.json"
            dns_gate.save_baseline(p, good)
            changed = FakeResolver(google_domain("a.com", "v=DMARC1; p=reject;"))
            c = dns_gate.run(changed, {"a.com": "google"}, baseline=dns_gate.load_baseline(p))[0]
        self.assertTrue(any("changed since baseline: dmarc" in f for f in c.failures))


class AutoReplyTests(unittest.TestCase):
    DAY = dt.date(2026, 11, 23)   # a Monday

    def test_out_of_office_with_return_date(self):
        r = auto_reply.classify(subject="Automatic reply: quick question", received=self.DAY,
                                body="I'm out of the office until Dec 4 with limited access to email.")
        self.assertEqual(r, {"label": "auto_reply", "ooo": True, "return_date": "2026-12-04",
                             "recontact_date": "2026-12-07"})    # Friday -> next Monday

    def test_numeric_date_and_holidays(self):
        r = auto_reply.classify(subject="Out of Office", body="Back 11/25.", received=self.DAY,
                                holidays=[dt.date(2026, 11, 26), dt.date(2026, 11, 27)])
        self.assertEqual(r["recontact_date"], "2026-11-30")

    def test_tool_flag_counts_as_auto_reply(self):
        r = auto_reply.classify(subject="Re: hello", body="Thanks for your message.", is_auto_reply=True)
        self.assertEqual((r["label"], r["ooo"]), ("auto_reply", False))

    def test_human_who_mentions_vacation_is_still_human(self):
        r = auto_reply.classify(subject="Re: hello", body="On vacation till Dec 3 but yes, send them over.")
        self.assertEqual(r["label"], "human")

    def test_bounce_and_unsubscribe(self):
        b = auto_reply.classify(sender="mailer-daemon@example.net", subject="Undeliverable",
                                body="550 5.1.1 user unknown")
        self.assertEqual(b, {"label": "bounce", "hard": True})
        self.assertEqual(auto_reply.classify(body="Please remove me from your list.")["label"], "unsubscribe")

    def test_quoted_thread_is_ignored(self):
        body = "Sounds good, call me Tuesday.\n\nOn Mon, Nov 23, 2026 Jane wrote:\n> unsubscribe here"
        self.assertEqual(auto_reply.classify(body=body)["label"], "human")


class BounceGuardTests(unittest.TestCase):
    def test_needs_volume_count_and_rate(self):
        self.assertFalse(evaluate(10, 2)["trip"])     # too few contacted
        self.assertFalse(evaluate(100, 1)["trip"])    # a single bounce never trips
        self.assertTrue(evaluate(50, 2)["trip"])      # 4%
        self.assertFalse(evaluate(200, 3)["trip"])    # 1.5%

    def test_baseline_ignores_bounces_before_last_pause(self):
        self.assertFalse(evaluate(60, 3, {"contacted": 40, "bounced": 3})["trip"])

    def test_custom_rule(self):
        self.assertTrue(evaluate(5, 3, rule=Rule(threshold=0.0, min_contacted=0, min_bounced=3))["trip"])


if __name__ == "__main__":
    unittest.main()
