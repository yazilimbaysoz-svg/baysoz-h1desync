# Built by Baysöz Labs <baysozlabs@proton.me>.
from baysoz_h1desync.parser import parse_request


def test_parse_basic_request():
    raw = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    req = parse_request(raw)
    assert req.method == "GET"
    assert req.target == "/"
    assert req.version == "HTTP/1.1"
    assert req.headers[0].name == "Host"
    assert req.headers[0].value == "example.com"
    assert req.parse_errors == []


def test_parse_detects_bare_lf():
    raw = b"GET / HTTP/1.1\nHost: example.com\n\n"
    req = parse_request(raw)
    assert req.line_endings["bare_lf"] > 0
    assert req.line_endings["crlf"] == 0


def test_parse_obs_fold():
    raw = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Test: one\r\n two\r\n\r\n"
    req = parse_request(raw)
    folded = [h for h in req.headers if h.obs_fold]
    assert len(folded) == 1
    assert "one" in folded[0].value
    assert "two" in folded[0].value


def test_parse_duplicate_headers_preserved():
    raw = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello"
    req = parse_request(raw)
    cls = req.headers_named("content-length")
    assert len(cls) == 2
    assert cls[0].value == "5"
    assert cls[1].value == "6"
