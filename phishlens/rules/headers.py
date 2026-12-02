"""Header rules: who really sent this, and can the sending domain vouch for it?"""
import re

from ..domains import load_list, lookalike, registered_domain
from ..score import Finding

AUTH_WEIGHTS = {
    "spf": {"fail": 20, "softfail": 10, "none": 5, "neutral": 5},
    "dkim": {"fail": 20, "none": 5, "neutral": 5},
    "dmarc": {"fail": 25, "none": 5},
}
AUTH_WHY = {
    "spf": "SPF checks that the sending server is allowed to send mail for this domain.",
    "dkim": "DKIM checks a digital signature showing the message wasn't changed and came from the domain.",
    "dmarc": "DMARC ties SPF/DKIM to the From address you see, and says what to do when they fail.",
}
ORG_WORDS = re.compile(r"\b(bank|support|helpdesk|help desk|it team|it department|it support|hr|human "
                       r"resources|payroll|security|admin|administrator|accounts?|billing|customer care|"
                       r"service desk|ceo|director|manager|team|official|verification)\b", re.IGNORECASE)


def auth_results(email):
    """Rule 1: SPF / DKIM / DMARC results recorded by the receiving server."""
    found = []
    for mech, weights in AUTH_WEIGHTS.items():
        m = re.search(rf"\b{mech}=(\w+)", email.auth_results, re.IGNORECASE)
        result = m.group(1).lower() if m else ""
        if result in weights:
            found.append(Finding(f"{mech}-{result}", "headers", weights[result],
                                 f"{mech.upper()} {result}", AUTH_WHY[mech] + f" Here it is '{result}'.",
                                 f"Authentication-Results: {mech}={result}"))
    return found


def reply_mismatch(email):
    """Rule 2: replies or bounces go to a different domain from the one you see."""
    found, sender = [], registered_domain(email.from_domain) if email.from_domain else ""
    for header, addr, weight in (("Reply-To", email.reply_to, 25), ("Return-Path", email.return_path, 10)):
        other = addr.rsplit("@", 1)[-1] if "@" in addr else ""
        if sender and other and registered_domain(other) != sender:
            found.append(Finding(f"{header.lower()}-mismatch", "headers", weight,
                                 f"{header} goes to a different domain",
                                 f"The email says it's from {sender}, but {'your reply' if header == 'Reply-To' else 'bounces'} "
                                 f"would go to {registered_domain(other)}. CEO-fraud emails use this to receive your answer.",
                                 f"From: {email.from_addr} / {header}: {addr}"))
    return found


def display_name_spoof(email):
    """Rule 3: the name claims an organisation, the address is a free mailbox or unrelated."""
    name, domain = email.from_name, email.from_domain
    if not name or not domain:
        return []
    free = registered_domain(domain) in set(load_list("free-mail.txt"))
    protected = load_list("protected-domains.txt")
    claims_protected = [p for p in protected if p.split(".")[0].replace("-", "") in name.lower().replace(" ", "")]
    if claims_protected and registered_domain(domain) not in protected:
        why = f"The name mentions {claims_protected[0]} but the address is at {domain}."
    elif ORG_WORDS.search(name) and free:
        why = f"The name sounds like an organisation, but the address is a free personal mailbox ({domain})."
    else:
        return []
    return [Finding("display-name-spoof", "headers", 25, "Display name doesn't match the address",
                    why + " Most mail apps show only the name, so this fools people.",
                    f"From: {name} <{email.from_addr}>")]


def lookalike_sender(email):
    """Rule 4: the sender (or reply) domain imitates a protected domain."""
    protected = load_list("protected-domains.txt")
    found, seen = [], set()
    for header, addr in (("From", email.from_addr), ("Reply-To", email.reply_to)):
        domain = addr.rsplit("@", 1)[-1] if "@" in addr else ""
        hit = lookalike(domain, protected) if domain not in seen else None
        seen.add(domain)
        if hit:
            real, how = hit
            found.append(Finding(f"lookalike-{header.lower()}", "headers", 35,
                                 f"{header} domain imitates {real or 'a protected domain'}",
                                 f"{how.capitalize()}.", f"{header}: {addr}"))
    return found


def check(email):
    return auth_results(email) + reply_mismatch(email) + display_name_spoof(email) + lookalike_sender(email)
