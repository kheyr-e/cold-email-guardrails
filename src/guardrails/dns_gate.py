"""Sending-domain DNS gate: SPF, DKIM, DMARC and MX checks, with drift detection against a baseline.

Run it before every send day. A domain fails if:
- SPF is missing, or doesn't include the mail provider (Google or Microsoft);
- no DKIM key resolves at the provider's selectors;
- DMARC is missing or weaker than the minimum policy (default: quarantine);
- MX doesn't point at the provider;
- or anything changed from the saved baseline (e.g. a vendor quietly switched DMARC to p=none).
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from guardrails.dns import DNSLookupError, Resolver
from guardrails.mx import classify_mx, mx_hosts

PROVIDER_ALIASES = {"google": "google", "gmail": "google", "workspace": "google",
                    "microsoft": "microsoft365", "outlook": "microsoft365", "microsoft365": "microsoft365",
                    "m365": "microsoft365"}
SPF_INCLUDE = {"google": "_spf.google.com", "microsoft365": "spf.protection.outlook.com"}
DKIM_SELECTORS = {"google": ["google"], "microsoft365": ["selector1", "selector2"]}
POLICY_RANK = {"none": 0, "quarantine": 1, "reject": 2}


@dataclass
class DomainCheck:
    domain: str
    provider: str
    spf: str | None = None
    dkim_selectors: list[str] = field(default_factory=list)
    dmarc: str | None = None
    dmarc_policy: str | None = None
    mx_provider: str | None = None
    failures: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.failures

    def fingerprint(self) -> dict:
        return {"spf": self.spf, "dkim_selectors": sorted(self.dkim_selectors), "dmarc": self.dmarc,
                "mx_provider": self.mx_provider}


def _txt(res: Resolver, name: str, prefix: str) -> str | None:
    recs = [t for t in res.query(name, "TXT") if t.lower().startswith(prefix)]
    return recs[0] if recs else None


def dmarc_policy(record: str | None) -> str | None:
    m = re.search(r"\bp\s*=\s*(none|quarantine|reject)\b", record or "", re.I)
    return m.group(1).lower() if m else None


def check_domain(res: Resolver, domain: str, provider: str, min_policy: str = "quarantine") -> DomainCheck:
    prov = PROVIDER_ALIASES.get(provider.lower(), provider.lower())
    c = DomainCheck(domain=domain.lower(), provider=prov)
    try:
        c.spf = _txt(res, c.domain, "v=spf1")
        if not c.spf:
            c.failures.append("SPF missing")
        elif SPF_INCLUDE.get(prov, "") not in c.spf.lower():
            c.failures.append(f"SPF doesn't include {SPF_INCLUDE.get(prov, prov)}")
        for sel in DKIM_SELECTORS.get(prov, []):
            name = f"{sel}._domainkey.{c.domain}"
            if any("p=" in t for t in res.query(name, "TXT")) or res.query(name, "CNAME"):
                c.dkim_selectors.append(sel)
        if DKIM_SELECTORS.get(prov) and not c.dkim_selectors:
            c.failures.append(f"DKIM: no key at {DKIM_SELECTORS[prov]}")
        c.dmarc = _txt(res, f"_dmarc.{c.domain}", "v=dmarc1")
        c.dmarc_policy = dmarc_policy(c.dmarc)
        if not c.dmarc:
            c.failures.append("DMARC missing")
        elif POLICY_RANK.get(c.dmarc_policy or "", -1) < POLICY_RANK[min_policy]:
            c.failures.append(f"DMARC p={c.dmarc_policy} (minimum p={min_policy})")
        c.mx_provider = classify_mx(mx_hosts(res, c.domain))
        if c.mx_provider != prov:
            c.failures.append(f"MX provider {c.mx_provider} != {prov}")
    except DNSLookupError as e:
        c.failures.append(f"DNS lookup failed: {e}")
    return c


def compare(checks: list[DomainCheck], baseline: dict[str, dict]) -> None:
    """Adds a failure to every domain whose records changed since the baseline."""
    for c in checks:
        old = baseline.get(c.domain)
        if old is None:
            continue
        new = c.fingerprint()
        changed = [k for k in new if new[k] != old.get(k)]
        if changed:
            c.failures.append("changed since baseline: " + ", ".join(
                f"{k} {old.get(k)!r} -> {new[k]!r}" for k in changed))


def load_baseline(path: Path) -> dict[str, dict]:
    return json.loads(path.read_text()) if path.exists() else {}


def save_baseline(path: Path, checks: list[DomainCheck]) -> None:
    path.write_text(json.dumps({c.domain: c.fingerprint() for c in checks}, indent=2, sort_keys=True))


def run(res: Resolver, domains: dict[str, str], *, min_policy: str = "quarantine",
        baseline: dict[str, dict] | None = None) -> list[DomainCheck]:
    """domains: {domain: provider}. Returns one DomainCheck per domain; send only if all passed."""
    checks = [check_domain(res, d, p, min_policy) for d, p in domains.items()]
    if baseline:
        compare(checks, baseline)
    return checks


def to_dict(c: DomainCheck) -> dict:
    return {**asdict(c), "passed": c.passed}
