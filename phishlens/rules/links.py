"""Link rules: where does each link really go?"""
import ipaddress
import re
from urllib.parse import urlsplit

from ..domains import load_list, lookalike, registered_domain
from ..score import Finding

LOGIN_WORDS = re.compile(r"login|log-in|signin|sign-in|verify|account|password|kyc|update|secure|otp", re.I)
DOMAIN_IN_TEXT = re.compile(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})", re.IGNORECASE)


def host_of(url):
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def check(email):
    shorteners = set(load_list("shorteners.txt"))
    risky_tlds = set(load_list("risky-tlds.txt"))
    protected = load_list("protected-domains.txt")
    hits = {}  # rule -> Finding; each rule counts once per email, with its first evidence

    def add(rule, weight, title, reason, evidence):
        hits.setdefault(rule, Finding(rule, "links", weight, title, reason, evidence))

    for link in email.links:
        href = link.href
        if not href.lower().startswith(("http://", "https://")):
            continue
        parts = urlsplit(href)
        host = host_of(href)
        # 5. the text shows one domain, the link goes to another
        shown = DOMAIN_IN_TEXT.search(link.text or "")
        if shown and link.text != href and host and \
                registered_domain(shown.group(1)) != registered_domain(host):
            add("link-text-mismatch", 30, "Link text and real destination differ",
                f"The link reads {shown.group(1)} but opens {host}. Hover before you click.",
                f"text '{link.text}' -> {href}")
        # 6. the other link tricks
        if "@" in parts.netloc:
            add("at-trick", 30, "'@' trick in a link",
                "Everything before '@' in a web address is ignored, so https://bank.com@evil.example opens evil.example.",
                href)
        if is_ip(host):
            add("ip-link", 20, "Link to a raw IP address",
                "Real organisations link to their domain name, not a bare number.", href)
        if registered_domain(host) in shorteners:
            add("shortener", 15, "Shortened link", "A short link hides where it really goes.", href)
        if len(href) > 100 or host.count(".") >= 4:
            add("long-url", 10, "Very long link or many subdomains",
                "Long addresses push the real domain out of sight (paypal.com.account.secure.evil.example).",
                href[:120])
        if parts.scheme == "http" and LOGIN_WORDS.search(href + " " + link.text):
            add("http-login", 15, "Login or verification page without HTTPS",
                "Anything you type on an http:// page travels unencrypted. Real login pages use https.", href)
        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        if tld in risky_tlds:
            add("risky-tld", 10, f"Risky top-level domain (.{tld})",
                "Some cheap or free domain endings are used far more often for phishing.", href)
        hit = lookalike(host, protected)
        if hit:
            add("lookalike-link", 30, f"Link to a lookalike of {hit[0] or 'a protected domain'}",
                hit[1].capitalize() + ".", href)
    return list(hits.values())
