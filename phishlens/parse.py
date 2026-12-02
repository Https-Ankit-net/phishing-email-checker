"""Read a raw email (.eml) into the parts the rules look at.

An email is plain text: headers ("From:", "Subject:", ...), a blank line, then
the body. Modern emails have several parts (MIME): a text version, an HTML
version, attachments. Python's `email` package does the hard parsing.
"""
import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)


@dataclass
class Link:
    text: str   # what the reader sees
    href: str   # where it really goes


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int


@dataclass
class Email:
    subject: str = ""
    from_name: str = ""
    from_addr: str = ""
    reply_to: str = ""
    return_path: str = ""
    auth_results: str = ""
    text: str = ""          # plain-text body (or text pulled out of the HTML)
    links: list = field(default_factory=list)
    attachments: list = field(default_factory=list)

    @property
    def from_domain(self):
        return domain_of(self.from_addr)


def domain_of(address):
    return address.rsplit("@", 1)[-1].strip().lower().rstrip(">") if "@" in address else ""


class _LinkCollector(HTMLParser):
    """Collect <a href="...">text</a> pairs and the visible text of an HTML body."""

    def __init__(self):
        super().__init__()
        self.links, self.text, self._href, self._buf = [], [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href, self._buf = dict(attrs).get("href", ""), []

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append(Link(" ".join("".join(self._buf).split()), self._href.strip()))
            self._href = None

    def handle_data(self, data):
        self.text.append(data)
        if self._href is not None:
            self._buf.append(data)


def parse(raw):
    """raw: bytes or str of a whole .eml file -> Email."""
    if isinstance(raw, str):
        raw = raw.encode("utf-8", errors="replace")
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    name, addr = parseaddr(str(msg.get("From", "")))
    em = Email(
        subject=str(msg.get("Subject", "")),
        from_name=name, from_addr=addr.lower(),
        reply_to=parseaddr(str(msg.get("Reply-To", "")))[1].lower(),
        return_path=parseaddr(str(msg.get("Return-Path", "")))[1].lower(),
        auth_results=" ".join(str(h) for h in msg.get_all("Authentication-Results", [])),
    )
    texts = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        if filename or part.get_content_disposition() == "attachment":
            payload = part.get_payload(decode=True) or b""
            em.attachments.append(Attachment(filename or "(no name)", part.get_content_type(), len(payload)))
            continue
        try:
            content = part.get_content()
        except (LookupError, ValueError):
            continue
        if part.get_content_type() == "text/html":
            collector = _LinkCollector()
            collector.feed(content)
            em.links += collector.links
            texts.append(" ".join(collector.text))
        elif part.get_content_type() == "text/plain":
            texts.append(content)
            em.links += [Link(u, u) for u in URL_RE.findall(content)]
    em.text = "\n".join(texts)
    return em
