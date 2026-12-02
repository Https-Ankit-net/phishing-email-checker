# PhishLens

PhishLens reads a raw email (`.eml`), checks its headers, links, attachments and wording for the signs of phishing, and explains every finding with a 0-100 risk score. It works entirely offline: no DNS lookups, no reputation APIs, no AI. The email never leaves your computer.

![Verdict page](docs/screenshots/verdict-phishing.png)

## Why phishing matters

Most breaches start with a person, not a firewall. One convincing email gets a password typed into a fake page, an invoice opened, or money sent to a "CEO". Spam filters catch most of it. What gets through has to be caught by the person reading it, so PhishLens explains each warning sign in plain words and doesn't only give a verdict.

## The checks

Every check is a small rule with a weight, a reason and the exact evidence that fired it.

| Area | Check | Points | Why it matters |
|---|---|---|---|
| Headers | SPF / DKIM / DMARC `fail`, `softfail` or `none` in `Authentication-Results` | 5-25 each | The receiving server already tested whether the sender is allowed and the message unchanged |
| Headers | `Reply-To` or `Return-Path` on a different domain from `From` | 25 / 10 | Your reply goes to the attacker, not the name you see |
| Headers | Display name claims a protected brand ("ExampleBank Support") on another domain, or an organisation ("IT Helpdesk") on a free mailbox | 25 | Mail apps show the name and hide the address |
| Headers | Sender domain imitates a protected domain: digit swaps (`examp1e`), typos (`exampel`), extra words (`examplebank-secure`), punycode homographs (`xn--`) | 35 | Looks right at a glance |
| Links | Link text shows one domain, `href` opens another | 30 | The classic hidden-destination trick |
| Links | `@` trick (`https://examplebank.in@evil.example`) | 30 | Everything before `@` is ignored by the browser |
| Links | Raw IP address, URL shortener, very long URL or many subdomains | 20 / 15 / 10 | Hides where the link really goes |
| Links | `http://` login or verify page; risky top-level domain (`.xyz`, `.top`...) | 15 / 10 | Plain-text passwords; cheap domains favoured by phishers |
| Links | Link domain imitates a protected domain | 30 | Same as the sender check, for the link |
| Attachments | Double extension (`invoice.pdf.exe`), dangerous type (`.exe .scr .js .vbs .bat .iso .lnk`) | 40 | Runs code the moment it's opened |
| Attachments | Macro-enabled Office file (`.docm .xlsm`) | 30 | Macros are a common malware loader |
| Attachments | Archive with its password in the body | 25 | Encryption stops the mail scanner from looking inside |
| Wording | Urgency, threat and credential phrases in English and Hindi / Hinglish ("within 24 hours", "OTP", "KYC update", "aapka khata band", "तुरंत") | 6 each, max 30 | Pressure makes people act before they think |

Score = sum of the weights, capped at 100. **Safe** 0-24, **Suspicious** 25-59, **Phishing** 60+.

## Usage

```bash
bash scripts/setup.sh                                  # venv, packages, .env with a random SECRET_KEY
.venv/bin/python -m phishlens check mail.eml           # findings in the terminal (exit 1 if Phishing)
.venv/bin/python -m phishlens check mail.eml --json r.json --html r.html
.venv/bin/python -m phishlens batch samples/           # one line per email
.venv/bin/python -m phishlens evaluate samples/        # confusion table against samples/labels.json
```

Web page: http://127.0.0.1:3021 (runs under PM2 as `phishlens`, gunicorn bound to localhost). Upload an `.eml` or paste the raw source. To get an `.eml`: Gmail ⋮ › Download message; Outlook File › Save as.

The protected domains, shorteners, risky TLDs and phrase lists are plain text files in `phishlens/data/`. Edit them, no code change needed.

## Demo

```bash
.venv/bin/python -m phishlens evaluate samples/        # 10/10: TP 6, FN 0, FP 0, TN 4
.venv/bin/python -m phishlens check samples/04-kyc-otp-hinglish.eml
```

Then open http://127.0.0.1:3021, upload `samples/01-credential-harvest-lookalike.eml` (Phishing, 100) and `samples/07-newsletter.eml` (Safe, 0).

All 10 samples are synthetic, using fictional organisations (`examplebank.in`, `contoso-mail.example`, `fabrikam-it.example`, `northwind-traders.example`) and documentation IP addresses (203.0.113.x). Regenerate them with `scripts/make_samples.py`.

| | |
|---|---|
| ![Home](docs/screenshots/home.png) | ![Safe](docs/screenshots/verdict-safe.png) |

Sample outputs: [HTML report](docs/sample-report.html), [JSON](docs/sample-report.json), [terminal](docs/sample-terminal.txt), [batch](docs/sample-batch.txt), [evaluation](docs/sample-evaluate.txt).

## Web page security

The email is untrusted input, so the page treats it that way:

- Its HTML is never rendered. Every value is shown as escaped text (a `<script>` subject appears as text).
- CSRF token on the form (400 without it), 1 MB upload limit (413), only `.eml` / `.txt`.
- Uploads are read in memory and never written to disk; responses are `Cache-Control: no-store`.
- Content-Security-Policy `default-src 'self'`, `X-Frame-Options: DENY`, `nosniff`.

## Tests

```bash
.venv/bin/python -m pytest -q      # 49 tests
```

One test per rule (fires and stays quiet), the lookalike cases (`examp1e-bank.in`, `exampel-bank.in`, `examplebank-secure.in`, an `xn--` domain caught; `examplebank.in` not), link tricks, `invoice.pdf.exe` and `.docm` flagged but `.pdf` not, English and Hindi phrases, thresholds, all 10 samples, and the web page (CSRF, 413, escaping, nothing written to disk).

## Limits, and what production tools add

- PhishLens trusts the `Authentication-Results` header written by your mail server. It doesn't do its own DNS lookups for SPF, DKIM keys or DMARC policy. A production gateway checks these live.
- No URL reputation feeds (Google Safe Browsing, PhishTank), no domain-age lookup, no sandbox that opens attachments and links to watch what they do.
- Rules can be fooled by an attacker who knows them; real products add machine-learning models trained on millions of emails.
- Lookalike detection only protects the domains in `protected-domains.txt`.
- Image-only emails and text inside PDFs aren't read.
- Registered domains use a short list of two-part endings (`co.in`, `co.uk`...), not the full Public Suffix List.

## Docs

- [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md): SMTP, headers, SPF vs DKIM vs DMARC, lookalikes and homographs, the score
- [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md): every file explained
- [docs/DECISIONS.md](docs/DECISIONS.md): choices made while building
