"""Reply classification with plain rules (no model): bounce, auto-reply / out-of-office, unsubscribe or human.

For out-of-office replies it also extracts the stated return date and a re-contact date (the next working
day after it), so the lead can be followed up when they're back instead of being counted as a "reply".

Reply text is untrusted: it can only ever land in one of these labels or yield a calendar date inside a
bounded window. Nothing in it chooses an action.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Iterable

BOUNCE_FROM = re.compile(r"^(mailer-daemon|postmaster|mail-daemon|bounces?)@", re.I)
BOUNCE_SUBJECT = re.compile(r"undeliver|delivery (status|failure|has failed)|mail delivery failed|returned mail|"
                            r"failure notice|delivery notification", re.I)
HARD_BOUNCE = re.compile(r"\b5\.\d\.\d+\b|user unknown|does not exist|no such user|address rejected|"
                         r"mailbox unavailable|recipient (address )?rejected|invalid recipient", re.I)
AUTO_SUBJECT = re.compile(r"^\s*(automatic reply|auto[- ]?reply|autoreply|auto[- ]?response|out of (the )?office|"
                          r"ooo\b)", re.I)
OOO = re.compile(r"out of (the )?office|on (annual |parental |maternity |paternity )?leave|away from (the )?office|"
                 r"automatic reply|auto(matic)?[- ]?reply|limited access to (my )?email|i('m| am) (currently )?away|"
                 r"vacation|returning on|back (in the office )?on", re.I)
UNSUB = re.compile(r"\b(unsubscribe|remove me|take me off|stop (emailing|contacting|sending)|opt(ed)? out|"
                   r"do not (email|contact)|don'?t (email|contact) me)\b", re.I)
UNSUB_MAX_CHARS = 400   # a long reply that mentions it goes to a human instead
QUOTE_START = re.compile(r"^(on .{5,200}wrote:|-{2,} ?original message|from: .+@|>)", re.I | re.M)

MONTHS = {m: i for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], 1)}
_MON = r"(jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\.?"
DATE_MD = re.compile(r"\b" + _MON + r"\s+(\d{1,2})(?:st|nd|rd|th)?(?:,?\s+(\d{4}))?\b", re.I)
DATE_DM = re.compile(r"\b(\d{1,2})(?:st|nd|rd|th)?\s+(?:of\s+)?" + _MON + r"(?:,?\s+(\d{4}))?\b", re.I)
DATE_NUM = re.compile(r"\b(\d{1,2})/(\d{1,2})(?:/(\d{2,4}))?\b")   # US month/day
MAX_AWAY_DAYS = 120


def strip_quoted(text: str) -> str:
    """The part of the reply above the quoted thread, so your own email is never read as theirs."""
    m = QUOTE_START.search(text or "")
    return (text[: m.start()] if m else text or "").strip()


def _date(y: int | None, m: int, d: int, ref: dt.date) -> dt.date | None:
    try:
        x = dt.date(y or ref.year, m, d)
    except ValueError:
        return None
    if not y and x < ref - dt.timedelta(days=7):   # "Jan 5" written in December means next year
        x = x.replace(year=x.year + 1)
    return x


def return_date(text: str, received: dt.date) -> dt.date | None:
    """Latest date stated in the text between `received` and +120 days, or None."""
    found = []
    for m in DATE_MD.finditer(text):
        found.append(_date(int(m[3]) if m[3] else None, MONTHS[m[1][:3].lower()], int(m[2]), received))
    for m in DATE_DM.finditer(text):
        found.append(_date(int(m[3]) if m[3] else None, MONTHS[m[2][:3].lower()], int(m[1]), received))
    for m in DATE_NUM.finditer(text):
        y = (int(m[3]) + (2000 if len(m[3]) == 2 else 0)) if m[3] else None
        found.append(_date(y, int(m[1]), int(m[2]), received) if 1 <= int(m[1]) <= 12 else None)
    ok = [x for x in found if x and received <= x <= received + dt.timedelta(days=MAX_AWAY_DAYS)]
    return max(ok) if ok else None


def next_working_day(d: dt.date, holidays: Iterable[dt.date] = ()) -> dt.date:
    skip = set(holidays)
    d += dt.timedelta(days=1)
    while d.weekday() >= 5 or d in skip:
        d += dt.timedelta(days=1)
    return d


def classify(*, sender: str = "", subject: str = "", body: str = "", is_auto_reply: bool = False,
             received: dt.date | None = None, holidays: Iterable[dt.date] = ()) -> dict:
    """Returns {"label": bounce | auto_reply | unsubscribe | human, ...}.

    bounce:      {"hard": bool}
    auto_reply:  {"ooo": bool, "return_date": "YYYY-MM-DD" | None, "recontact_date": ... | None}
    is_auto_reply: pass your sending tool's auto-reply flag if it has one (e.g. Instantly's).
    """
    received = received or dt.date.today()
    own = strip_quoted(body)
    if BOUNCE_FROM.search(sender or "") or BOUNCE_SUBJECT.search(subject or ""):
        return {"label": "bounce", "hard": bool(HARD_BOUNCE.search(body or ""))}
    if is_auto_reply or AUTO_SUBJECT.search(subject or ""):
        text = f"{subject}\n{own}"
        if not OOO.search(text):
            return {"label": "auto_reply", "ooo": False, "return_date": None, "recontact_date": None}
        ret = return_date(text, received)
        return {"label": "auto_reply", "ooo": True, "return_date": ret.isoformat() if ret else None,
                "recontact_date": next_working_day(ret, holidays).isoformat() if ret else None}
    if own and len(own) <= UNSUB_MAX_CHARS and UNSUB.search(own):
        return {"label": "unsubscribe"}
    return {"label": "human"}
