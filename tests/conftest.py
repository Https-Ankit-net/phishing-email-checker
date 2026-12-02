import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from phishlens.parse import parse  # noqa: E402


def eml(headers="", body="Hello,\nsee you at the meeting.\n", html=None):
    """Build a tiny raw email. `headers` are extra header lines."""
    base = 'From: "Priya Sharma" <priya@fabrikam-it.example>\nTo: a@contoso-mail.example\nSubject: Hi\n'
    if html is None:
        return parse((base + headers + 'MIME-Version: 1.0\nContent-Type: text/plain; charset="utf-8"\n\n' + body).encode())
    return parse((base + headers + 'MIME-Version: 1.0\nContent-Type: text/html; charset="utf-8"\n\n' + html).encode())


@pytest.fixture
def client():
    from phishlens.web import create_app
    app = create_app({"SECRET_KEY": "test", "TESTING": True})
    return app.test_client()
