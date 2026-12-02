"""Findings, weights and the verdict.

Every rule returns Findings. Each has a weight (how strongly it points to
phishing), a plain reason and the evidence that triggered it. The score is the
sum of the weights, capped at 100:
    0-24 Safe      25-59 Suspicious      60-100 Phishing
"""
from dataclasses import dataclass

SAFE_BELOW, PHISHING_FROM = 25, 60


@dataclass
class Finding:
    rule: str        # short id, e.g. "reply-to-mismatch"
    area: str        # headers / links / attachments / wording
    weight: int
    title: str
    reason: str      # why this matters, in plain words
    evidence: str    # the exact header, link or word that triggered it


def verdict(score):
    if score >= PHISHING_FROM:
        return "Phishing"
    if score >= SAFE_BELOW:
        return "Suspicious"
    return "Safe"


def total(findings):
    return min(100, sum(f.weight for f in findings))


def analyse(email):
    """Run every rule on a parsed Email. Returns (score, verdict, findings)."""
    from .rules import attachments, headers, links, wording
    findings = []
    for rule_module in (headers, links, attachments, wording):
        findings += rule_module.check(email)
    findings.sort(key=lambda f: -f.weight)
    score = total(findings)
    return score, verdict(score), findings
