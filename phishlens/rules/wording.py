"""Wording rules: urgency, threats and requests for credentials, in English and
Hindi (Devanagari and Hinglish). Each phrase adds a little; together they add up."""
import re

from ..domains import load_list
from ..score import Finding

PER_PHRASE, CAP = 6, 30


def check(email):
    text = f"{email.subject}\n{email.text}".lower()
    hits = []
    for lang, file in (("English", "phrases-en.txt"), ("Hindi", "phrases-hi.txt")):
        for phrase in load_list(file):
            if re.search(r"(?<!\w)" + re.escape(phrase) + r"(?!\w)", text):
                hits.append((lang, phrase))
    if not hits:
        return []
    langs = sorted({lang for lang, _ in hits})
    return [Finding("pressure-words", "wording", min(CAP, PER_PHRASE * len(hits)),
                    f"Urgency, threat or credential words ({' and '.join(langs)})",
                    "Phishing rushes you ('within 24 hours', 'account suspended') so you act before you think, "
                    "and asks for things no real organisation asks by email (OTP, password, KYC).",
                    ", ".join(f"'{p}'" for _, p in hits[:8]))]
