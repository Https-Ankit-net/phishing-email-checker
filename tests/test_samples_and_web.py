import builtins
import io
import json
import re
import tempfile
from pathlib import Path

import pytest

from conftest import ROOT
from phishlens.__main__ import main
from phishlens.parse import parse
from phishlens.score import analyse

SAMPLES = ROOT / "samples"
LABELS = json.loads((SAMPLES / "labels.json").read_text())


@pytest.mark.parametrize("name,label", sorted(LABELS.items()))
def test_every_sample_classified_as_labelled(name, label):
    _, verdict, _ = analyse(parse((SAMPLES / name).read_bytes()))
    assert (verdict != "Safe") == (label == "phishing"), f"{name}: {verdict}"


def test_evaluate_command_all_correct(capsys):
    assert main(["evaluate", str(SAMPLES)]) == 0
    assert "accuracy 10/10" in capsys.readouterr().out


def test_cli_reports(tmp_path):
    j, h = tmp_path / "r.json", tmp_path / "r.html"
    main(["check", str(SAMPLES / "02-fake-invoice-double-extension.eml"), "--json", str(j), "--html", str(h)])
    assert json.loads(j.read_text())["verdict"] == "Phishing"
    assert "Double extension" in h.read_text()


# ---------------------------------------------------------------- web page
def token(client):
    return re.search(r'name="csrf_token" value="([^"]+)"', client.get("/").get_data(as_text=True)).group(1)


def test_home_page_and_headers(client):
    r = client.get("/")
    assert r.status_code == 200 and "Is this email phishing?" in r.get_data(as_text=True)
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY"


def test_missing_csrf_token_is_400(client):
    assert client.post("/check", data={"source": "From: a@b.example\n\nhi"}).status_code == 400


def test_oversized_upload_rejected(client):
    big = b"From: a@b.example\nSubject: big\n\n" + b"x" * (1024 * 1024 + 10)
    r = client.post("/check", data={"csrf_token": token(client), "file": (io.BytesIO(big), "big.eml")},
                    content_type="multipart/form-data")
    assert r.status_code == 413


def test_wrong_file_type_rejected(client):
    r = client.post("/check", data={"csrf_token": token(client), "file": (io.BytesIO(b"MZ..."), "x.exe")},
                    content_type="multipart/form-data")
    assert r.status_code == 400


def test_script_in_subject_rendered_as_text(client):
    raw = 'From: "Evil" <a@evil.example>\nSubject: <script>alert(1)</script>\n\nhello'
    page = client.post("/check", data={"csrf_token": token(client), "source": raw}).get_data(as_text=True)
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page


def test_upload_verdict_page(client):
    data = (SAMPLES / "01-credential-harvest-lookalike.eml").read_bytes()
    page = client.post("/check", data={"csrf_token": token(client), "file": (io.BytesIO(data), "01.eml")},
                       content_type="multipart/form-data").get_data(as_text=True)
    assert "Phishing" in page and "imitates examplebank.in" in page


def test_nothing_written_to_disk(client, monkeypatch):
    t = token(client)

    def refuse(*a, **k):
        raise AssertionError("tried to create a temporary file")
    for name in ("TemporaryFile", "NamedTemporaryFile", "SpooledTemporaryFile", "mkstemp"):
        monkeypatch.setattr(tempfile, name, refuse)
    real_open = builtins.open

    def guarded_open(file, mode="r", *a, **k):
        assert not any(c in mode for c in "wax+"), f"tried to write {file}"
        return real_open(file, mode, *a, **k)
    monkeypatch.setattr(builtins, "open", guarded_open)
    # 900 KB: bigger than the 500 KB at which Werkzeug normally spills uploads to disk
    big = (SAMPLES / "05-link-text-mismatch.eml").read_bytes() + b"\n" + b"y" * 900_000
    r = client.post("/check", data={"csrf_token": t, "file": (io.BytesIO(big), "big.eml")},
                    content_type="multipart/form-data")
    assert r.status_code == 200 and "Phishing" in r.get_data(as_text=True)
