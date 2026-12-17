# Redaction filter for screen and audio capture

**An independent proof of concept for Screenpipe, built by Soham Umap ([Narrator Systems](https://narrator.systems)).**

> I am not affiliated with Screenpipe. I read your public site and launch post, worked out a problem I think you are likely to face as you grow, and built a small working answer to it. Everything here runs on made-up sample data. Nothing comes from your systems.

## What I understand you do

Screenpipe is a local app that records your screen and audio so AI tools can search and use your work history.

## The problem I think you face

Recording everything means recording everything: API keys pasted in Slack, card numbers at checkout, one-time codes in Messages, bank balances, password manager windows. For individuals that's a risk, and for teams it's the blocker that stops security from approving the app. The filter has to work before data is stored or sent to a model, and it can't be so blunt that it wipes out order numbers and code.

## What this proof of concept does

- Drops whole frames from excluded apps and URLs, such as password managers, bank sites, sign-in pages and private windows.
- Redacts emails, phone numbers, API keys and tokens, IBANs and one-time codes in OCR text.
- Only redacts a 13 to 19 digit number as a card when it passes the Luhn check, so order numbers survive.
- Logs what kind of data was removed per frame, never the removed values, so a team can audit the filter.

## How it works

```mermaid
flowchart TD
    C[Captured frame: app, URL, OCR text] --> X{Excluded app or URL?}
    X -->|yes| D[Drop frame, log reason]
    X -->|no| K[Find 13-19 digit numbers]
    K --> L{Passes Luhn check?}
    L -->|yes| RC[Redact as CARD]
    L -->|no| KP[Keep, e.g. order number]
    RC --> P[Redact emails, phones, keys, IBANs, OTPs]
    KP --> P
    P --> S[Store + index redacted text]
    P --> A[Audit log: counts per type, no values]
```

## Architecture

```mermaid
flowchart LR
    CAP[Screen + audio capture] --> OCR[OCR / transcription]
    OCR --> RED[redact.process]
    POL[(Exclusion list)] --> RED
    RED --> DB[(Local index)]
    DB --> AI[AI tools / MCP]
    RED --> AUD[(Audit log)]
```

## Run it

Needs Python 3.10 or newer. No other packages are needed except `pytest` for the tests.

```bash
python3 demo.py          # runs the end-to-end demo on the sample data
python3 -m pytest -q     # runs the tests (5 passed)
```

## Demo output

```text
09:00:01 kept    email x1, api_key x1, phone x1
09:00:06 kept    card x1
09:00:11 dropped app 1Password
09:00:16 dropped url matches *://*bank*/*
09:00:21 kept    otp x1
09:00:26 kept    nothing sensitive
09:00:31 kept    iban x1

What gets stored and indexed:
  [Slack] Hey Dana, the staging key is [API_KEY], ping me at [EMAIL] or [PHONE]
  [Chrome] Card [CARD] exp 08/29  Order 1234 5678 9012 3456
  [Messages] [OTP] is your verification code. Don't share it.
  [VS Code] def total(items): return sum(i.price for i in items)  # TODO ship v2 by Friday
  [Mail] Please pay invoice to IBAN [IBAN] by Friday
```

## What's in the repo

| File | What it does |
|---|---|
| `redact.py` | Exclusions, Luhn-checked card detection and pattern redaction |
| `data/frames.json` | Seven mock captured frames (fake values) |
| `demo.py` | Filters the frames and shows what gets stored |
| `tests/` | Tests for Luhn, each pattern and exclusions |

## What I inferred, and the limits

I inferred this from Screenpipe's public description of local screen and audio recording for AI. I don't know how your pipeline orders OCR and storage; regex patterns stand in for a proper PII model, and all keys, cards and codes in the sample data are fake.

This is a starting point, sized to show the approach in an afternoon's read, not a finished product. In a real engagement I would build it against your actual stack, data and edge cases.

## Work with me

I'm Soham Umap, founder of [Narrator Systems](https://narrator.systems). I build practical AI agents and automation, and I'd be glad to take this further with your team, whether that means hardening this idea, building something adjacent, or a written review of where your product could improve.

- Website: [narrator.systems](https://narrator.systems)
- GitHub: [@Sohamumap](https://github.com/Sohamumap)
