# Built by Baysöz Labs <baysozlabs@proton.me>.
from baysoz_h1desync.engine import analyze_request


def _ids(report):
    return [f.rule_id for f in report.findings]


def test_cl_te_conflict_detected():
    raw = (
        b"POST / HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Content-Length: 6\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"\r\n"
        b"0\r\n\r\n"
    )
    r = analyze_request(raw, source="clte.http")
    ids = _ids(r)
    assert "H1D001" in ids
    assert "H1D011" in ids
    assert not r.ok


def test_te_obfuscation_detected():
    raw = (
        b"POST / HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Content-Length: 5\r\n"
        b"Transfer-Encoding: xchunked\r\n"
        b"\r\n"
        b"hello"
    )
    r = analyze_request(raw)
    ids = _ids(r)
    assert "H1D002" in ids
    assert "H1D001" in ids


def test_duplicate_cl_conflict():
    raw = (
        b"POST / HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Content-Length: 5\r\n"
        b"Content-Length: 6\r\n"
        b"\r\n"
        b"hello"
    )
    r = analyze_request(raw)
    ids = _ids(r)
    assert "H1D003" in ids
    assert "H1D004" in ids


def test_bare_lf_detected():
    raw = b"POST / HTTP/1.1\nHost: example.com\nContent-Length: 5\n\nhello"
    r = analyze_request(raw)
    assert "H1D006" in _ids(r)


def test_obs_fold_detected():
    raw = b"GET / HTTP/1.1\r\nHost: example.com\r\nX: one\r\n two\r\n\r\n"
    r = analyze_request(raw)
    assert "H1D007" in _ids(r)


def test_missing_host():
    raw = b"GET / HTTP/1.1\r\nUser-Agent: t\r\n\r\n"
    r = analyze_request(raw)
    assert "H1D008" in _ids(r)


def test_clean_get_request_passes():
    raw = b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: ok\r\n\r\n"
    r = analyze_request(raw)
    assert r.ok
    assert r.stats["critical"] == 0
    assert r.stats["high"] == 0


def test_differential_cl_vs_te():
    raw = (
        b"POST / HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Content-Length: 11\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"\r\n"
        b"5\r\nhello\r\n0\r\n\r\n"
    )
    r = analyze_request(raw)
    decisions = {p.profile: p.decision.value for p in r.profiles}
    # cl_priority should pick content-length, te_priority should pick chunked
    assert decisions["cl_priority"] == "content-length"
    assert decisions["te_priority"] == "chunked"
    assert decisions["rfc_strict"] == "reject"
    assert "H1D011" in _ids(r)


def test_space_before_colon():
    raw = b"GET / HTTP/1.1\r\nHost : example.com\r\n\r\n"
    r = analyze_request(raw)
    assert "H1D013" in _ids(r)


def test_te_not_final_chunked():
    raw = (
        b"POST / HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Transfer-Encoding: chunked, gzip\r\n"
        b"\r\n"
        b"0\r\n\r\n"
    )
    r = analyze_request(raw)
    assert "H1D010" in _ids(r)


def test_invalid_cl_value():
    raw = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5abc\r\n\r\nhello"
    r = analyze_request(raw)
    assert "H1D005" in _ids(r)
