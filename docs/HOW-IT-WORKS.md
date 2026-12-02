# How it works

## How an email travels (SMTP)

1. You press Send. Your mail app hands the message to your provider's outgoing server using **SMTP** (Simple Mail Transfer Protocol).
2. That server looks up the recipient domain's **MX record** in DNS to find which server accepts its mail, and connects to it, again over SMTP.
3. The receiving server stores the message; the recipient's app fetches it (IMAP, POP3 or a web app).

SMTP is from 1982 and trusts what it's told. The sender can write anything in the `From:` line, the same way anyone can write any return address on a paper envelope. Everything below was added later to make up for that.

## Headers

An email is a block of `Name: value` header lines, an empty line, then the body. A few that matter here:

| Header | Who writes it | What it says |
|---|---|---|
| `From` | The sender (can be anything) | The name and address you see |
| `Reply-To` | The sender | Where replies go, if not to `From` |
| `Return-Path` | The receiving server, from the SMTP envelope | Where bounces go: the real sending address |
| `Received` | Every server on the way | The path the message took |
| `Authentication-Results` | **Your** receiving server | Whether SPF, DKIM and DMARC passed |

Download a message as `.eml` and open it in a text editor to see them all.

## SPF, DKIM and DMARC in plain words

- **SPF** (Sender Policy Framework): the domain publishes in DNS a list of servers allowed to send its mail. The receiver checks the connecting server against it. *"Is this postman allowed to deliver for this company?"* It checks the hidden envelope sender, not the `From` you see.
- **DKIM** (DomainKeys Identified Mail): the sending server signs the message with a private key; the public key is in DNS. The receiver checks the signature. *"Is the seal on the envelope unbroken, and is it this company's seal?"* It proves the message wasn't changed and came through that domain.
- **DMARC**: ties the two to the `From` domain you actually see (alignment) and publishes what to do on failure: `none`, `quarantine` or `reject`. It also sends reports to the domain owner. *"The visible name must match a passed check, and here's what to do if it doesn't."*

Results: `pass` is good; `fail` means the check ran and failed (strong sign); `softfail` (SPF only) means "probably not allowed"; `none` means the domain doesn't publish a record, so nothing could be checked. PhishLens reads these results from the `Authentication-Results` header your server added; it doesn't repeat the DNS lookups (see DECISIONS).

## Lookalike domains and homographs

Attackers register a domain that reads like the real one:

| Trick | Example (real: `examplebank.in`) | How PhishLens catches it |
|---|---|---|
| Digits for letters | `examp1e-bank.in` | Turn digits back (1→l, 0→o, 3→e...) and drop hyphens: `examplebank` = the real name |
| Typos, swapped or doubled letters | `exampel-bank.in`, `exxamplebank.in` | Edit distance ≤ 2: the number of single-letter changes to get from one to the other |
| Extra words (combosquatting) | `examplebank-secure.in` | The real name is inside the domain |
| Homograph | `exаmplebank.in` with a Cyrillic `а`, sent as `xn--exmplebank-r9i.in` | Any `xn--` (punycode) domain is flagged; it's decoded and look-alike letters folded back to Latin to name the target |

**Punycode**: domain names can only carry ASCII, so international names are encoded as `xn--...`. Browsers show the decoded form, and Cyrillic `а` looks exactly like Latin `a`. That's a homograph attack.

The real domain and its subdomains (`mail.examplebank.in`) are never flagged: PhishLens compares the *registered* domain (the part someone bought, including two-part endings such as `.co.in`).

## How the score is built

Each rule returns findings with a weight. Strong, hard-to-explain signs weigh most (an `.exe` behind a `.pdf` name: 40; lookalike sender: 35); weak ones that legitimate mail sometimes shows weigh little (DKIM `none`: 5; one urgency word: 6). Each link rule counts once per email, so ten bad links don't add ten times. Wording is capped at 30 so pressure words alone can't reach Phishing.

```
score   = min(100, sum of weights)
verdict = Safe 0-24 | Suspicious 25-59 | Phishing 60+
```

The thresholds mean one strong sign alone makes an email Suspicious, and it takes two or more independent signs to say Phishing.
