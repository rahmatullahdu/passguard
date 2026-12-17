import io
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from passguard import cli
from passguard.hibp import BreachLookupError, fetch_range, split_hash, times_pwned
from passguard.strength import estimate

# SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
PASSWORD_SUFFIX = "1E4C9B93F3F0682250B6CF8331B7EE68FD8"


@pytest.fixture
def fake_api(monkeypatch):
    """A local stand-in for api.pwnedpasswords.com that records what it was sent."""
    seen = {"paths": [], "headers": []}
    body = {"status": 200, "text": f"{PASSWORD_SUFFIX}:9659365\r\n0000000000000000000000000000000000A:0\r\n"}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen["paths"].append(self.path)
            seen["headers"].append(dict(self.headers))
            self.send_response(body["status"])
            self.end_headers()
            self.wfile.write(body["text"].encode())

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("PASSGUARD_API", f"http://127.0.0.1:{server.server_port}/range/")
    yield seen, body
    server.shutdown()


def run(monkeypatch, capsys, stdin, *args):
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    code = cli.main(["--stdin", "--json", *args])
    return code, json.loads(capsys.readouterr().out or "null")


def test_split_hash():
    assert split_hash("password") == ("5BAA6", PASSWORD_SUFFIX)


def test_only_the_prefix_is_sent(fake_api):
    seen, _ = fake_api
    assert times_pwned("password") == 9659365
    assert seen["paths"] == ["/range/5BAA6"]
    assert seen["headers"][0].get("Add-Padding") == "true"


def test_unknown_password_counts_zero(fake_api):
    assert times_pwned("this one is not in the fake list") == 0


def test_bad_response_raises(fake_api):
    _, body = fake_api
    body["text"] = "ABC:notanumber\n"
    with pytest.raises(BreachLookupError):
        fetch_range("5BAA6")


def test_server_error_raises(fake_api):
    _, body = fake_api
    body["status"] = 503
    with pytest.raises(BreachLookupError):
        fetch_range("5BAA6")


def test_cli_flags_breached_password_and_never_echoes_it(fake_api, monkeypatch, capsys):
    code, results = run(monkeypatch, capsys, "password\nCorrect-Horse-Battery-9\n")
    assert code == 1
    assert [r["breach_count"] for r in results] == [9659365, 0]
    assert [r["number"] for r in results] == [1, 2]
    assert "Correct-Horse" not in json.dumps(results)


def test_cli_clean_passwords_exit_0(fake_api, monkeypatch, capsys):
    code, results = run(monkeypatch, capsys, "Correct-Horse-Battery-9\n")
    assert code == 0 and results[0]["breach_count"] == 0


def test_cli_offline_makes_no_request(fake_api, monkeypatch, capsys):
    seen, _ = fake_api
    code, results = run(monkeypatch, capsys, "password\n", "--offline")
    assert code == 0
    assert results[0]["breach_count"] is None
    assert seen["paths"] == []


def test_cli_unreachable_api_exits_2(monkeypatch, capsys):
    monkeypatch.setenv("PASSGUARD_API", "http://127.0.0.1:9/range/")
    monkeypatch.setattr("sys.stdin", io.StringIO("password\n"))
    assert cli.main(["--stdin", "--timeout", "2"]) == 2
    assert "--offline" in capsys.readouterr().err


def test_cli_empty_input_exits_2(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("\n\n"))
    assert cli.main(["--stdin", "--offline"]) == 2


def test_text_output(fake_api, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("password\n"))
    cli.main(["--stdin", "--no-color"])
    out = capsys.readouterr().out
    assert "Password #1  (8 characters)" in out
    assert "seen 9,659,365 times" in out


@pytest.mark.parametrize("pw,expected", [
    ("password", 0),
    ("abc", 0),
    ("abcd1234", 0),
    ("Summer2026", 1),
    ("Tr0ub4dor&3x", 3),
    ("correct horse battery staple", 4),
    ("G7#kq!Lz9@vR2&mW", 4),
])
def test_strength_scores(pw, expected):
    assert estimate(pw).score == expected


def test_strength_feedback_mentions_sequences_and_repeats():
    tips = " ".join(estimate("aaaqwer1234X!").feedback)
    assert "sequences" in tips and "repeated" in tips


def test_word_plus_number_is_penalised():
    assert any("word followed by a number" in t for t in estimate("Summer2026").feedback)
