"""Redaction filter for screen and audio capture, run before anything is stored or sent to an AI.

Each captured frame has OCR text, the app name and (for browsers) the URL. The filter:
1. drops frames from excluded apps and URLs entirely (password managers, banking, private windows);
2. redacts sensitive spans in kept text: emails, phone numbers, card numbers (Luhn-checked so
   order ids aren't hit), API keys and tokens, IBANs, and one-time codes near words like 'code';
3. keeps a count of what was removed per frame, never the removed values themselves."""
import fnmatch, re

EXCLUDE_APPS = {"1Password", "Bitwarden", "Keychain Access"}
EXCLUDE_URLS = ["*://*bank*/*", "*://accounts.google.com/*", "*incognito*", "*://*/login*"]

PATTERNS = [
    ("email", re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")),
    ("api_key", re.compile(r"\b(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|xox[bpa]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b")),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b")),
    ("otp", re.compile(r"(?i)(?<=code[: ])\s*\d{4,8}\b|\b\d{6}\b(?=\s+is your (?:verification|login) code)")),
    ("phone", re.compile(r"(?<!\d)(\+?\d{1,3}[ -]?)?\(?\d{3}\)?[ -]?\d{3}[ -]?\d{4}(?!\d)")),
]
CARD = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")


def luhn(digits):
    s, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        s, alt = s + d, not alt
    return s % 10 == 0


def redact_text(text):
    counts = {}

    def card(m):
        digits = re.sub(r"\D", "", m.group())
        if 13 <= len(digits) <= 19 and luhn(digits):
            counts["card"] = counts.get("card", 0) + 1
            return "[CARD]"
        return m.group()
    text = CARD.sub(card, text)
    for name, rx in PATTERNS:
        text, n = rx.subn(f"[{name.upper()}]", text)
        if n:
            counts[name] = counts.get(name, 0) + n
    return text, counts


def excluded(frame):
    if frame["app"] in EXCLUDE_APPS:
        return f"app {frame['app']}"
    url = frame.get("url") or ""
    for pat in EXCLUDE_URLS:
        if url and fnmatch.fnmatch(url, pat):
            return f"url matches {pat}"
    return None


def process(frames):
    kept, log = [], []
    for f in frames:
        why = excluded(f)
        if why:
            log.append({"ts": f["ts"], "action": "dropped", "why": why})
            continue
        text, counts = redact_text(f["text"])
        kept.append(dict(f, text=text))
        log.append({"ts": f["ts"], "action": "kept", "redacted": counts})
    return kept, log
