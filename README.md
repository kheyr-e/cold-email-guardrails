# cold-email-guardrails

Small Python checks that keep a cold email operation from hurting itself. Each one is a plain function
you can call from your own scripts, plus a command line.

| Module | What it does |
|---|---|
| `mx` | Finds which mailbox provider a domain uses (Google, Microsoft 365, GoDaddy, other, none). It also catches **Microsoft 365 hidden behind a security gateway** (Proofpoint, Mimecast, Barracuda...) by reading SPF. That's useful for routing and for spotting recipients that bounce more. |
| `dns_gate` | Checks your sending domains' SPF, DKIM, DMARC and MX before you send, and **flags anything that changed** since your last known-good baseline (for example, a vendor quietly switching DMARC to `p=none`). |
| `auto_reply` | Sorts replies into bounce / auto-reply / unsubscribe / human with plain rules. For out-of-office replies it pulls out the **return date** and a **re-contact date**, so they're never counted as real replies. |
| `bounce_guard` | Pauses an Instantly (API v2) campaign when its bounce rate gets dangerous. Dry run by default; it never resumes anything. |

No AI model, no paid service. DNS lookups use `dnspython`; the bounce guard uses `requests`.

## Install

```bash
pip install git+https://github.com/kheyr-e/cold-email-guardrails
```

## Command line

```bash
guardrails mx acme.com example.org
# {"domain": "acme.com", "mx_provider": "other", "mailbox": "microsoft365", "behind_gateway": true, ...}

# domains.txt: one "domain,provider" per line (provider: google or microsoft)
guardrails dns-gate domains.txt --baseline baseline.json --save-baseline   # first run: save known-good
guardrails dns-gate domains.txt --baseline baseline.json                   # daily: exit code 1 if any fail

guardrails classify reply.txt --subject "Automatic reply: hello" --received 2026-11-23
# {"label": "auto_reply", "ooo": true, "return_date": "2026-12-04", "recontact_date": "2026-12-07"}

INSTANTLY_API_KEY=... guardrails bounce-guard <campaign_id> [<campaign_id> ...]          # dry run
INSTANTLY_API_KEY=... guardrails bounce-guard <campaign_id> --pause                      # really pause
```

## In Python

```python
from guardrails.dns import DnsPythonResolver
from guardrails.mx import mailbox_provider
from guardrails.auto_reply import classify

res = DnsPythonResolver()
if mailbox_provider(res, "acme.com").is_microsoft365:
    ...  # e.g. route to a different inbox group, or hold

result = classify(sender=msg_from, subject=msg_subject, body=msg_body)
if result["label"] == "auto_reply" and result["recontact_date"]:
    ...  # schedule a follow-up instead of alerting a human
```

## Defaults and limits

- DNS gate: DMARC must be at least `p=quarantine` (`--min-policy` to change). DKIM selectors checked:
  `google` for Google Workspace, `selector1`/`selector2` for Microsoft 365.
- Bounce guard: trips at **2% bounces with at least 2 bounces and 20 contacted** since the last pause.
- The reply rules are English-only and deliberately conservative: anything unclear is `human`.
- Provider detection is a best guess from public DNS. A domain can route mail in ways DNS doesn't show.

## Tests

```bash
pip install -e . && python -m unittest discover -s tests
```

Tests run offline (a fake DNS resolver, no network calls).

## License

MIT
