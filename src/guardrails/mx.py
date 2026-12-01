"""Which mailbox provider does a domain use? Google, Microsoft 365, GoDaddy, other, none or unknown.

Many companies put a security gateway (Proofpoint, Mimecast, Barracuda...) in front of Microsoft 365,
so their MX records say "pphosted.com", not "outlook.com". For those, the SPF record usually still names
the real mailbox host, so `mailbox_provider()` looks there too.

"unknown" means the lookup failed (timeout, SERVFAIL). It is never counted as "none".
"""

from __future__ import annotations

from dataclasses import dataclass, field

from guardrails.dns import DNSLookupError, Resolver

MX_RULES = [  # (host suffix, provider); GoDaddy-sold Microsoft 365 uses outlook.com MX
    ("google.com", "google"), ("googlemail.com", "google"),
    ("outlook.com", "microsoft365"),
    ("secureserver.net", "godaddy"),
]
GATEWAYS = ("pphosted.com", "ppe-hosted.com", "mimecast.com", "barracudanetworks.com", "arsmtp.com",
            "mailspamprotection.com", "iphmx.com", "messagelabs.com", "sophos.com", "trendmicro.com")
SPF_MAILBOX = [("spf.protection.outlook.com", "microsoft365"), ("_spf.google.com", "google"),
               ("secureserver.net", "godaddy")]


def _norm(hosts: list[str]) -> list[str]:
    return [h.lower().rstrip(".") for h in hosts if h and h.strip(".")]


def classify_mx(hosts: list[str] | None) -> str:
    """MX hostnames -> google / microsoft365 / godaddy / other / none / unknown (None = lookup failed)."""
    if hosts is None:
        return "unknown"
    hosts = _norm(hosts)
    if not hosts:
        return "none"
    for suffix, name in MX_RULES:
        if any(h == suffix or h.endswith("." + suffix) for h in hosts):
            return name
    return "other"


def mx_hosts(res: Resolver, domain: str) -> list[str] | None:
    """MX hosts by preference, [] if the domain has none, None if the lookup failed."""
    try:
        recs = res.query(domain, "MX")
    except DNSLookupError:
        return None
    pairs = []
    for r in recs:
        pref, _, host = r.partition(" ")
        pairs.append((int(pref) if pref.isdigit() else 0, host))
    return [h for _, h in sorted(pairs)]


@dataclass
class MailboxResult:
    domain: str
    mx_provider: str           # from MX alone
    mailbox: str               # best guess of the real mailbox host (SPF looked at behind gateways)
    behind_gateway: bool
    mx: list[str] | None = field(default=None)

    @property
    def is_microsoft365(self) -> bool:
        return self.mailbox == "microsoft365"


def mailbox_provider(res: Resolver, domain: str) -> MailboxResult:
    d = domain.lower().strip().strip(".")
    hosts = mx_hosts(res, d)
    prov = classify_mx(hosts)
    gateway = any(h.endswith(g) for h in _norm(hosts or []) for g in GATEWAYS)
    mailbox = prov
    if prov == "other":
        try:
            spf = " ".join(t.lower() for t in res.query(d, "TXT") if "v=spf1" in t.lower())
        except DNSLookupError:
            spf = None
        if spf is None:
            mailbox = "unknown"
        else:
            mailbox = next((name for mark, name in SPF_MAILBOX if mark in spf),
                           "gateway_unknown" if gateway else "other")
    return MailboxResult(domain=d, mx_provider=prov, mailbox=mailbox, behind_gateway=gateway, mx=hosts)
