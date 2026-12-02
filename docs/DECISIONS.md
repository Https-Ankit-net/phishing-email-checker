# Decisions

1. **Folder** `~/whitenoise/projects/Cyber/phishing-email-checker`, not `~/whitenoise/projects/phishlens`: the owner keeps every cyber portfolio project in its own folder under `Cyber/`, named after the project table. The package and PM2 app are still called `phishlens`.
2. **Port 3021**, a free frontend port (checked with `ss -tlnp`); 3019 is SecureLogin Monitor, 3020 was left alone.
3. **Trust `Authentication-Results`, don't do DNS.** The brief says offline. The receiving server already ran SPF/DKIM/DMARC and wrote the result, which is what real clients show. A missing header adds nothing (old or internal mail often lacks it).
4. **Weights.** Signs that legitimate mail almost never shows weigh most: executable/double extension 40, lookalike sender 35, text/href mismatch and the `@` trick 30. Signs that real mail sometimes has weigh little: `none` results 5, one phrase 6, long URL 10. DMARC fail (25) outweighs SPF/DKIM fail (20) because it covers the `From` you see.
5. **Thresholds** Safe < 25, Suspicious 25-59, Phishing ≥ 60: one strong sign makes an email Suspicious; Phishing needs at least two independent signs.
6. **Each link rule counts once per email**, and wording is capped at 30, so one email with many links or a wordy body can't score high on a single kind of sign.
7. **Evaluate counts Suspicious as flagged.** In practice a Suspicious email is one you don't click; the confusion table is "flagged vs not".
8. **Tuning for the samples.** The weights were set from the reasoning in #4 before the samples were scored, and all 10 came out right on the first evaluation, so no rule was changed for a sample. The two closest calls show why the weights are where they are: the real password-reset email (10) still says "reset your password" and "OTP", so wording gives it 18, and it stays Safe because it passes SPF/DKIM/DMARC and has nothing else wrong; that's why wording alone is capped at 30 and can't reach Phishing. The CEO-fraud email (03) has no link or attachment, so it is caught by DMARC fail (25), Reply-To to another domain (25), wording (12), SPF softfail (10) and DKIM none (5): 77.
9. **Lookalike edit distance only for names of 5+ letters**, so short real domains (e.g. `ab.in` vs `ac.in`) don't flag each other. Distance is measured after squashing (digits to letters, hyphens dropped).
10. **Any `xn--` domain is flagged**, even if it doesn't imitate a protected domain. Legitimate IDN domains exist, but in an Indian/English inbox they're rare and worth a look; the reason text says so. When it does imitate one, the finding names it.
11. **Registered domain without the Public Suffix List.** A short list of two-part endings (`co.in`, `org.in`, `co.uk`...) covers this project without a dependency; an unusual ending could be misjudged.
12. **Display-name rule**: fires in two cases: the name mentions a protected brand ("ExampleBank Security") but the address isn't that brand's domain, or the name holds an organisation word (support, helpdesk, HR, IT team, security, CEO...) and the address is a free mailbox. An organisation word on a company's own domain is normal and doesn't fire, nor does a person's name at gmail ("Priya Sharma").
13. **Hindi in both scripts.** Indian phishing SMS and emails mix Devanagari and Hinglish ("aapka khata band ho jayega", "तुरंत"), so both are in `phrases-hi.txt`.
14. **Web upload never touches disk.** Werkzeug normally spools uploads above 500 KB to a temp file. `InMemoryRequest` overrides that; a test blocks `tempfile` and writing `open()` during a 900 KB upload to prove it.
15. **Email HTML is never rendered**, not even sanitised: only escaped text. Simpler and safer than an HTML sanitiser.
16. **Only `.eml` and `.txt` uploads**, and NUL bytes are refused, so a binary can't be passed in by renaming.
17. **CSRF by hand** (token in the session, `hmac.compare_digest`), same as SecureLogin Monitor, instead of adding Flask-WTF.
18. **Score bar with width classes** (`w0`..`w100`): the CSP forbids inline `style=`.
19. **CLI exit code 1 for Phishing**, so it can be used in a script or mail-filter hook.
20. **Design**: the Hallmark "Console" theme shared by all four portfolio projects, so they read as one series. sloplint clean on the page and report.
21. **Samples use reserved names**: `.example` domains, `examplebank.in` as the protected brand, 203.0.113.x (TEST-NET-3) IPs. No real brands, logos or people.
