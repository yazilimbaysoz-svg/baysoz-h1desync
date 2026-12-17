import json
import subprocess
import sys
from pathlib import Path

BIN = [sys.executable, "-m", "baysoz_h1desync"]


def run(*args: str, cwd: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(  # noqa: S603
        BIN + list(args), text=True, capture_output=True, cwd=cwd, check=False
    )


def test_version():
    p = run("--version")
    assert p.returncode == 0
    assert "baysoz-h1desync" in p.stdout
    assert "Baysöz Labs" in p.stdout
    assert "baysozlabs@proton.me" in p.stdout


def test_help():
    p = run("--help")
    assert p.returncode == 0
    assert "Baysöz Labs" in p.stdout
    assert "baysozlabs@proton.me" in p.stdout
    assert "scan" in p.stdout


def test_scan_text_clean(tmp_path: Path):
    req = tmp_path / "ok.http"
    req.write_text("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", encoding="latin-1")
    p = run("scan", str(req), "--format", "text")
    assert p.returncode == 0
    assert "[PASS]" in p.stdout
    assert "Baysöz Labs" in p.stdout


def test_scan_detects_conflict_json(tmp_path: Path):
    req = tmp_path / "bad.http"
    req.write_bytes(
        b"POST / HTTP/1.1\r\n"
        b"Host: a\r\n"
        b"Content-Length: 6\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"\r\n"
        b"0\r\n\r\n"
    )
    p = run("scan", str(req), "--format", "json")
    assert p.returncode == 2
    data = json.loads(p.stdout)
    assert data["tool"] == "baysoz-h1desync"
    assert data["producer"] == "Baysöz Labs <baysozlabs@proton.me>"
    report = data["reports"][0]
    ids = [f["rule_id"] for f in report["findings"]]
    assert "H1D001" in ids
    assert "H1D011" in ids


def test_scan_sarif_output(tmp_path: Path):
    req = tmp_path / "bad.http"
    req.write_bytes(
        b"POST / HTTP/1.1\r\n"
        b"Host: a\r\n"
        b"Content-Length: 6\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"\r\n"
        b"0\r\n\r\n"
    )
    p = run("scan", str(req), "--format", "sarif")
    assert p.returncode == 2
    sarif = json.loads(p.stdout)
    assert sarif["version"] == "2.1.0"
    run0 = sarif["runs"][0]
    assert run0["tool"]["driver"]["name"] == "baysoz-h1desync"
    assert run0["tool"]["driver"]["organization"] == "Baysöz Labs"
    assert run0["invocations"][0]["properties"]["producer"] == "Baysöz Labs <baysozlabs@proton.me>"
    rule_ids = [r["ruleId"] for r in run0["results"]]
    assert "H1D001" in rule_ids


def test_diff_detects_framing_delta(tmp_path: Path):
    a = tmp_path / "a.http"
    b = tmp_path / "b.http"
    a.write_bytes(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
    b.write_bytes(
        b"POST / HTTP/1.1\r\n"
        b"Host: a\r\n"
        b"Content-Length: 5\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"\r\n"
        b"0\r\n\r\n"
    )
    p = run("diff", str(a), str(b), "--format", "json")
    assert p.returncode == 2
    data = json.loads(p.stdout)
    assert data["identical_framing"] is False
    assert len(data["deltas"]) > 0


def test_witness_json(tmp_path: Path):
    req = tmp_path / "ok.http"
    req.write_text("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", encoding="latin-1")
    p = run("witness", str(req), "--format", "json")
    assert p.returncode == 0
    data = json.loads(p.stdout)
    assert data["tool"] == "baysoz-h1desync"
    assert "profiles" in data


def test_rules_command():
    p = run("rules", "--format", "json")
    assert p.returncode == 0
    data = json.loads(p.stdout)
    assert data["producer"] == "Baysöz Labs <baysozlabs@proton.me>"
    ids = [r["id"] for r in data["rules"]]
    assert "H1D001" in ids
    assert "H1D011" in ids
