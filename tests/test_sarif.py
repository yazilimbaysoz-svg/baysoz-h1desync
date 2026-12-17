import json

from baysoz_h1desync.engine import analyze_request
from baysoz_h1desync.sarif import to_sarif


def test_sarif_shape():
    raw = (
        b"POST / HTTP/1.1\r\n"
        b"Host: x\r\n"
        b"Content-Length: 4\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"\r\n"
        b"0\r\n\r\n"
    )
    report = analyze_request(raw, source="sample.http")
    sarif = to_sarif([report])
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "baysoz-h1desync"
    assert run["tool"]["driver"]["organization"] == "Baysöz Labs"
    assert run["results"]
    # ensure all results have required fields
    for res in run["results"]:
        assert "ruleId" in res
        assert "level" in res
        assert "message" in res
        assert "locations" in res
    # round-trip json
    json.dumps(sarif)
