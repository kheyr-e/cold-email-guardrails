"""Bounce guard for Instantly (API v2): pause a campaign when its bounce rate gets dangerous.

Trips only when ALL of these hold in the window since the last pause (so one early bounce never pauses):
contacted >= min_contacted, bounced >= min_bounced, bounced / contacted >= threshold.
It only ever pauses. Resuming is left to a human, after the list has been re-verified.
"""

from __future__ import annotations

from dataclasses import dataclass

API = "https://api.instantly.ai/api/v2"
PAUSED = 2   # Instantly campaign status code


@dataclass(frozen=True)
class Rule:
    threshold: float = 0.02
    min_contacted: int = 20
    min_bounced: int = 2


def evaluate(contacted: int, bounced: int, baseline: dict | None = None, rule: Rule = Rule()) -> dict:
    """baseline: {"contacted", "bounced"} at the last pause (counts before it are ignored)."""
    b0 = baseline or {}
    sent = int(contacted) - int(b0.get("contacted", 0))
    bad = int(bounced) - int(b0.get("bounced", 0))
    rate = bad / sent if sent > 0 else 0.0
    trip = sent >= rule.min_contacted and bad >= rule.min_bounced and rate >= rule.threshold
    return {"contacted": sent, "bounced": bad, "rate": round(rate, 4), "trip": trip}


class InstantlyGuard:
    """Checks the given campaigns and pauses the ones that trip. dry_run=True (default) never pauses."""

    def __init__(self, api_key: str, rule: Rule = Rule(), dry_run: bool = True, session=None) -> None:
        import requests

        self.s = session or requests.Session()
        self.s.headers.update({"Authorization": f"Bearer {api_key}"})
        self.rule, self.dry_run = rule, dry_run

    def analytics(self, ids: list[str]) -> dict[str, dict]:
        r = self.s.get(f"{API}/campaigns/analytics", params=[("ids", i) for i in ids], timeout=30)
        r.raise_for_status()
        data = r.json()
        rows = data if isinstance(data, list) else data.get("items", [])
        return {row["campaign_id"]: row for row in rows}

    def pause(self, campaign_id: str) -> None:
        r = self.s.post(f"{API}/campaigns/{campaign_id}/pause", json={}, timeout=30)
        r.raise_for_status()

    def run(self, campaign_ids: list[str], baselines: dict[str, dict] | None = None) -> list[dict]:
        out = []
        for cid, a in self.analytics(campaign_ids).items():
            d = evaluate(a.get("contacted_count") or 0, a.get("bounced_count") or 0,
                         (baselines or {}).get(cid), self.rule)
            d.update(campaign_id=cid, name=a.get("campaign_name"), action="none")
            if d["trip"]:
                if a.get("campaign_status") == PAUSED:
                    d["action"] = "already paused"
                elif self.dry_run:
                    d["action"] = "would pause"
                else:
                    self.pause(cid)
                    d["action"] = "paused"
            out.append(d)
        return out
