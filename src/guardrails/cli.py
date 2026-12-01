"""Command line: guardrails mx | dns-gate | classify | bounce-guard."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
from pathlib import Path

from guardrails import auto_reply, dns_gate
from guardrails.mx import mailbox_provider


def _resolver():
    from guardrails.dns import DnsPythonResolver

    return DnsPythonResolver()


def cmd_mx(a) -> int:
    res = _resolver()
    for d in a.domains:
        r = mailbox_provider(res, d)
        print(json.dumps({"domain": r.domain, "mx_provider": r.mx_provider, "mailbox": r.mailbox,
                          "behind_gateway": r.behind_gateway, "mx": r.mx}))
    return 0


def cmd_dns_gate(a) -> int:
    domains = {}
    for line in Path(a.file).read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            dom, _, prov = line.partition(",")
            domains[dom.strip()] = (prov.strip() or "google")
    base = Path(a.baseline) if a.baseline else None
    checks = dns_gate.run(_resolver(), domains, min_policy=a.min_policy,
                          baseline=dns_gate.load_baseline(base) if base else None)
    for c in checks:
        print(("PASS " if c.passed else "FAIL ") + c.domain + ("" if c.passed else ": " + "; ".join(c.failures)))
    if base and a.save_baseline:
        dns_gate.save_baseline(base, checks)
    return 0 if all(c.passed for c in checks) else 1


def cmd_classify(a) -> int:
    body = Path(a.file).read_text() if a.file != "-" else sys.stdin.read()
    received = dt.date.fromisoformat(a.received) if a.received else None
    print(json.dumps(auto_reply.classify(sender=a.sender, subject=a.subject, body=body, received=received)))
    return 0


def cmd_bounce_guard(a) -> int:
    from guardrails.bounce_guard import InstantlyGuard, Rule

    key = os.environ.get("INSTANTLY_API_KEY")
    if not key:
        print("set INSTANTLY_API_KEY", file=sys.stderr)
        return 2
    g = InstantlyGuard(key, Rule(a.threshold, a.min_contacted, a.min_bounced), dry_run=not a.pause)
    for d in g.run(a.campaign_ids):
        print(json.dumps(d))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="guardrails", description="Cold email guardrails")
    sub = p.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("mx", help="mailbox provider of one or more domains")
    m.add_argument("domains", nargs="+")
    m.set_defaults(fn=cmd_mx)
    g = sub.add_parser("dns-gate", help="check sending domains (file lines: domain,provider)")
    g.add_argument("file")
    g.add_argument("--min-policy", default="quarantine", choices=["none", "quarantine", "reject"])
    g.add_argument("--baseline", help="JSON file with the last known-good records")
    g.add_argument("--save-baseline", action="store_true", help="write today's records to --baseline")
    g.set_defaults(fn=cmd_dns_gate)
    c = sub.add_parser("classify", help="classify one reply (body from a file or - for stdin)")
    c.add_argument("file")
    c.add_argument("--sender", default="")
    c.add_argument("--subject", default="")
    c.add_argument("--received", help="YYYY-MM-DD (default today)")
    c.set_defaults(fn=cmd_classify)
    b = sub.add_parser("bounce-guard", help="check Instantly campaigns (dry run unless --pause)")
    b.add_argument("campaign_ids", nargs="+")
    b.add_argument("--threshold", type=float, default=0.02)
    b.add_argument("--min-contacted", type=int, default=20)
    b.add_argument("--min-bounced", type=int, default=2)
    b.add_argument("--pause", action="store_true", help="actually pause campaigns that trip")
    b.set_defaults(fn=cmd_bounce_guard)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())
