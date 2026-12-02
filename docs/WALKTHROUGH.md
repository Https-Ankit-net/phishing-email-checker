# Walkthrough

**`phishlens/parse.py`** turns raw bytes into an `Email`. Python's `email` package (with `policy.default`) parses the headers and walks every MIME part: plain text and HTML bodies are kept, parts with a filename become `Attachment`s. `_LinkCollector` (an `html.parser.HTMLParser`) collects each `<a href>` with the text shown to the reader; `URL_RE` finds bare URLs in plain text. `domain_of` pulls the domain out of an address or URL.

**`phishlens/domains.py`** holds the domain logic. `load_list` reads the editable lists in `data/`. `registered_domain` finds the part someone bought (`mail.examplebank.co.in` → `examplebank.co.in`). `squash` drops hyphens and turns look-alike digits back into letters; `edit_distance` counts single-letter changes; `CONFUSABLES` maps Cyrillic and Greek look-alikes to Latin. `lookalike` combines them and returns which protected domain is imitated and how.

**`phishlens/score.py`** defines `Finding` (rule, area, weight, title, reason, evidence), `total` (sum capped at 100), `verdict` (the thresholds) and `analyse`, which runs every rule and sorts the findings by weight.

**`phishlens/rules/headers.py`**: `auth_results` reads SPF/DKIM/DMARC from `Authentication-Results`; `reply_mismatch` compares `Reply-To` and `Return-Path` domains with `From`; `display_name_spoof` looks for organisation words or a protected brand in the display name of a free-mail or unrelated address; `lookalike_sender` runs `lookalike` on the `From` domain.

**`phishlens/rules/links.py`**: one pass over every link checks text/href mismatch, the `@` trick, raw IPs, shorteners, long URLs or deep subdomains, `http` login pages, risky TLDs and lookalike link domains. Each rule fires at most once per email.

**`phishlens/rules/attachments.py`**: double extensions, dangerous types, macro-enabled Office files, and archives whose password is in the body.

**`phishlens/rules/wording.py`**: matches the English and Hindi phrase lists as whole words and adds 6 points a phrase, up to 30.

**`phishlens/report.py`**: `terminal` prints the findings, `to_json` saves them, `html` writes one self-contained page with `static/style.css` inlined, every value passed through `html.escape`, and a CSP that blocks scripts and remote loads.

**`phishlens/web.py`**: the Flask app. `InMemoryRequest` keeps uploads in memory so nothing is written to disk. A `before_request` hook checks the CSRF token; an `after_request` hook adds the security headers. `/` shows the form, `/check` takes a file or pasted source, refuses other file types and NUL bytes, and renders the result. 400 and 413 re-show the form with a message.

**`phishlens/__main__.py`**: the CLI (`check`, `batch`, `evaluate`). `evaluate` prints the confusion table against `samples/labels.json`; Suspicious counts as flagged.

**`phishlens/templates/`** and **`static/style.css`**: the page (dark "Console" theme shared with the other portfolio projects). Jinja2 escapes every value. The score bar uses width classes (`w0`..`w100`) because the CSP forbids inline styles.

**`phishlens/data/`**: `protected-domains.txt`, `free-mail.txt`, `shorteners.txt`, `risky-tlds.txt`, `phrases-en.txt`, `phrases-hi.txt`. Plain text, one entry per line, `#` for comments.

**`scripts/make_samples.py`** writes the 10 synthetic emails and `labels.json`. **`scripts/setup.sh`** makes the venv and a `.env` with a random `SECRET_KEY`. **`wsgi.py`** is the gunicorn entry.

**`tests/`**: `test_rules.py` has one test per rule plus the lookalike, link, attachment, wording and threshold cases; `test_samples_and_web.py` checks the 10 samples, the CLI reports and the web page (CSRF, 413, wrong type, escaping, nothing written to disk).

## One email, start to finish

1. `parse` reads `01-credential-harvest-lookalike.eml`: From `ExampleBank Security <alerts@examp1e-bank.in>`, an HTML body with one link.
2. `lookalike_sender`: `examp1e-bank` squashes to `examplebank`, the protected name. +35.
3. `links.check`: the link text says `https://www.examplebank.in/login` but the `href` is `http://examp1e-bank.in.verify-session.xyz/login`. Text mismatch +30, http login +15, `.xyz` +10.
4. `display_name_spoof`: the name mentions ExampleBank, the address isn't examplebank.in. +25.
5. `wording`: four phrases ("verify your account", "within 24 hours"...). +24.
6. `auth_results`: DKIM and DMARC `none`. +5 +5.
7. Sum 149, capped at 100: **Phishing**.
