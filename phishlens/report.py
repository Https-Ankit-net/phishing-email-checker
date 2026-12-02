"""Results as terminal text, JSON, or a self-contained HTML page.

The email is untrusted input. Its subject, addresses and evidence are shown
only as escaped text (html.escape / Jinja autoescape), never as HTML, so a
<script> in a subject can't run.
"""
import json
from dataclasses import asdict
from html import escape
from pathlib import Path

STATIC = Path(__file__).parent / "static"


def terminal(name, email, score, verdict, findings):
    out = [f"{name}", f"  From:    {email.from_name} <{email.from_addr}>", f"  Subject: {email.subject}",
           f"  Score:   {score}/100  ->  {verdict.upper()}", ""]
    for f in findings:
        out += [f"  +{f.weight:<3} [{f.area}] {f.title}", f"        why: {f.reason}", f"        evidence: {f.evidence}"]
    if not findings:
        out.append("  No warning signs found.")
    return "\n".join(out)


def to_json(name, email, score, verdict, findings):
    return json.dumps({"file": name, "from": email.from_addr, "subject": email.subject, "score": score,
                       "verdict": verdict, "findings": [asdict(f) for f in findings]}, indent=2, ensure_ascii=False)


def findings_html(findings):
    e = escape
    return "".join(
        f'<article class="finding"><p class="finding-head"><span class="weight mono">+{f.weight}</span> '
        f'<strong>{e(f.title)}</strong> <span class="chip">{e(f.area)}</span></p>'
        f'<p>{e(f.reason)}</p><p class="evidence mono">{e(f.evidence)}</p></article>'
        for f in findings
    ) or '<p class="quiet">No warning signs found.</p>'


def html(name, email, score, verdict, findings):
    e = escape
    css = (STATIC / "style.css").read_text()
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="PhishLens report: {e(verdict)}">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>PhishLens: {e(verdict)}</title>
<style>{css}</style>
</head>
<body>
<main class="wrap">
<h1>PhishLens report</h1>
<p class="lede">{e(name)}</p>
<section class="panel result verdict-{e(verdict.lower())}">
  <p class="verdict">{e(verdict)}</p>
  <p class="score mono">{score}/100</p>
  <div class="bar" role="img" aria-label="Score {score} out of 100"><span class="fill w{score // 5 * 5}"></span></div>
  <dl class="meta">
    <dt>From</dt><dd>{e(email.from_name)} &lt;{e(email.from_addr)}&gt;</dd>
    <dt>Subject</dt><dd>{e(email.subject)}</dd>
  </dl>
</section>
<h2 class="section">What we found</h2>
<div class="findings">{findings_html(findings)}</div>
<p class="note">Rules only, offline. Safe 0 to 24, Suspicious 25 to 59, Phishing 60 and above.</p>
</main>
</body>
</html>
"""
