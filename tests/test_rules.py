"""One test per rule: fires on a crafted example, stays quiet on a clean one."""
import pytest

from conftest import eml
from phishlens.domains import lookalike
from phishlens.parse import parse
from phishlens.rules import attachments, headers, links, wording
from phishlens.score import Finding, analyse, total, verdict

PROTECTED = ["examplebank.in", "contoso-mail.example"]


def rules(findings):
    return {f.rule for f in findings}


# ---------------------------------------------------------------- 1. SPF/DKIM/DMARC
def test_auth_results_fail_and_pass():
    bad = eml("Authentication-Results: mx; spf=fail; dkim=fail; dmarc=fail\n")
    assert rules(headers.auth_results(bad)) == {"spf-fail", "dkim-fail", "dmarc-fail"}
    soft = eml("Authentication-Results: mx; spf=softfail; dkim=none; dmarc=none\n")
    assert rules(headers.auth_results(soft)) == {"spf-softfail", "dkim-none", "dmarc-none"}
    good = eml("Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\n")
    assert headers.auth_results(good) == []


# ---------------------------------------------------------------- 2. Reply-To / Return-Path
def test_reply_to_and_return_path_mismatch():
    bad = eml("Reply-To: boss@proton.me\nReturn-Path: <x@bulk-mailer.example>\n")
    assert rules(headers.reply_mismatch(bad)) == {"reply-to-mismatch", "return-path-mismatch"}
    good = eml("Reply-To: team@fabrikam-it.example\nReturn-Path: <bounce@mail.fabrikam-it.example>\n")
    assert headers.reply_mismatch(good) == []


# ---------------------------------------------------------------- 3. display name spoofing
def test_display_name_spoofing():
    free = parse(b'From: "IT Helpdesk" <it.helpdesk.desk@gmail.com>\nSubject: x\n\nhi')
    brand = parse(b'From: "ExampleBank Support" <care@random-mail.example>\nSubject: x\n\nhi')
    assert rules(headers.display_name_spoof(free)) == {"display-name-spoof"}
    assert rules(headers.display_name_spoof(brand)) == {"display-name-spoof"}
    person = parse(b'From: "Priya Sharma" <priya.sharma@gmail.com>\nSubject: x\n\nhi')
    real = parse(b'From: "ExampleBank" <no-reply@examplebank.in>\nSubject: x\n\nhi')
    assert headers.display_name_spoof(person) == [] and headers.display_name_spoof(real) == []


# ---------------------------------------------------------------- 4. lookalike domains
@pytest.mark.parametrize("domain", ["examp1e-bank.in", "exampel-bank.in", "examplebank-secure.in",
                                    "xn--exmplebank-r9i.in", "examplebnak.in", "exxamplebank.in"])
def test_lookalikes_caught(domain):
    assert lookalike(domain, PROTECTED) is not None


@pytest.mark.parametrize("domain", ["examplebank.in", "www.examplebank.in", "mail.examplebank.in",
                                    "fabrikam-it.example", "gmail.com"])
def test_real_and_unrelated_domains_not_flagged(domain):
    assert lookalike(domain, PROTECTED) is None


def test_punycode_homograph_names_its_target():
    # "exаmplebank" with a Cyrillic а, written in punycode
    puny = "exаmplebank.in".encode("idna").decode()
    assert puny.startswith("xn--")
    real, how = lookalike(puny, PROTECTED)
    assert real == "examplebank.in" and "homograph" in how


def test_lookalike_sender_rule():
    bad = parse(b'From: "Alerts" <alerts@examp1e-bank.in>\nSubject: x\n\nhi')
    assert rules(headers.lookalike_sender(bad)) == {"lookalike-from"}
    assert headers.lookalike_sender(parse(b"From: a@examplebank.in\nSubject: x\n\nhi")) == []


# ---------------------------------------------------------------- 5 + 6. links
def test_link_text_mismatch():
    bad = eml(html='<a href="https://evil-site.example/login">https://www.examplebank.in</a>')
    assert "link-text-mismatch" in rules(links.check(bad))
    ok = eml(html='<a href="https://www.examplebank.in/help">www.examplebank.in/help</a>'
                  '<a href="https://evil-site.example">Click here</a>')
    assert "link-text-mismatch" not in rules(links.check(ok))


@pytest.mark.parametrize("url,rule", [
    ("https://examplebank.in@evil.example/login", "at-trick"),
    ("http://203.0.113.9/pay", "ip-link"),
    ("https://bit.ly/abc123", "shortener"),
    ("https://tinyurl.com/x", "shortener"),
    ("https://a.b.c.d.evil.example/x", "long-url"),
    ("https://evil.example/" + "x" * 120, "long-url"),
    ("http://portal.example/login", "http-login"),
    ("https://prizes.xyz/claim", "risky-tld"),
    ("https://examp1e-bank.in/verify", "lookalike-link"),
])
def test_link_tricks(url, rule):
    assert rule in rules(links.check(eml(body=f"Go to {url} now\n")))


def test_clean_links_quiet():
    assert links.check(eml(body="Docs: https://www.examplebank.in/help and https://contoso-mail.example/a\n")) == []


# ---------------------------------------------------------------- 7. attachments
def attach(name, body="See attached."):
    raw = (f'From: a@contoso-mail.example\nSubject: x\nMIME-Version: 1.0\n'
           f'Content-Type: multipart/mixed; boundary="B"\n\n--B\nContent-Type: text/plain\n\n{body}\n'
           f'--B\nContent-Type: application/octet-stream\nContent-Disposition: attachment; filename="{name}"\n'
           f'Content-Transfer-Encoding: base64\n\nZGVtbw==\n--B--\n')
    return parse(raw.encode())


def test_attachment_rules():
    assert rules(attachments.check(attach("invoice.pdf.exe"))) == {"double-extension"}
    assert rules(attachments.check(attach("Salary.docm"))) == {"macro-attachment"}
    assert rules(attachments.check(attach("setup.scr"))) == {"dangerous-attachment"}
    assert rules(attachments.check(attach("files.zip", "The password is 4421"))) == {"password-archive"}
    assert attachments.check(attach("invoice.pdf")) == []
    assert attachments.check(attach("files.zip", "Here are the photos")) == []


# ---------------------------------------------------------------- 8. wording
def test_english_and_hindi_phrases():
    en = wording.check(eml(body="Verify your account within 24 hours or it will be closed.\n"))
    assert en and "within 24 hours" in en[0].evidence
    hi = wording.check(eml(body="Aapka khata band ho jayega. तुरंत OTP bhejein.\n"))
    assert hi and "Hindi" in hi[0].title and "तुरंत" in hi[0].evidence
    assert wording.check(eml(body="See you at lunch on Friday.\n")) == []
    assert wording.check(eml(body="x " * 5 + " ".join(["urgent", "otp", "kyc", "cvv", "lottery", "act now"])))[0].weight == 30


# ---------------------------------------------------------------- scoring
def test_score_and_verdict_thresholds():
    assert [verdict(s) for s in (0, 24, 25, 59, 60, 100)] == \
        ["Safe", "Safe", "Suspicious", "Suspicious", "Phishing", "Phishing"]
    many = [Finding("r", "a", 40, "t", "w", "e")] * 4
    assert total(many) == 100  # capped
    assert analyse(eml())[:2] == (0, "Safe")
