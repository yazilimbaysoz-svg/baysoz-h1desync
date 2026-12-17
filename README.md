# baysoz-h1desync

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-h1desync/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-h1desync/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-3776AB.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-blue.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

Offline HTTP/1.1 request-framing differential and desync oracle with deterministic SARIF CI gates.

Built by **Baysöz Labs** (<baysozlabs@proton.me>).

## Why
HTTP/1.1 request smuggling survives because parsers disagree. A proxy may honor `Content-Length` while a backend honors `Transfer-Encoding`; a lenient hop may accept bare LF or obs-fold headers that a strict hop rejects. Most existing scanners are live network probers. `baysoz-h1desync` is the offline, deterministic counterpart: feed it raw request captures and get a reproducible framing-differential verdict for CI, red-team triage, and normalization review.

## What it detects
- CL+TE ambiguity (`H1D001`)
- Transfer-Encoding obfuscation / non-canonical tokens (`H1D002`)
- Multiple / conflicting / invalid Content-Length (`H1D003`, `H1D004`, `H1D005`)
- Bare LF line endings (`H1D006`)
- Obsolete header folding / obs-fold (`H1D007`)
- Missing / duplicate Host (`H1D008`, `H1D009`)
- TE not ending with `chunked` (`H1D010`)
- **Parser differential / desync framing disagreement** (`H1D011`)
- Ambiguous body with no framing (`H1D012`)
- Space-before-colon header names (`H1D013`)
- Duplicate singular header conflicts (`H1D014`)
- Request-line anomalies (`H1D015`)
- Transfer-Encoding on non-HTTP/1.1 (`H1D016`)

## Parser profiles
The differential engine evaluates explicit, documented models:

| Profile | Behavior |
|---|---|
| `rfc_strict` | RFC 9112-oriented: rejects ambiguity, bare LF, obs-fold, obfuscated TE |
| `cl_priority` | Prefers Content-Length when CL+TE both present (proxy-like hazard model) |
| `te_priority` | Prefers Transfer-Encoding when CL+TE both present (backend-like hazard model) |
| `lenient_line_endings` | Accepts bare LF/obs-fold/unknown TE tokens (legacy-lenient model) |
| `obs_fold_tolerant` | Accepts obs-fold but rejects CL/TE ambiguity |

Profiles are deterministic models for differential analysis, not byte-perfect emulations of specific vendor products.

## Install
```bash
uv venv
uv pip install -e .
```

## Usage
```bash
# scan a request capture
baysoz-h1desync scan tests/fixtures/cl_te.http

# JSON report
baysoz-h1desync scan tests/fixtures/cl_te.http --format json

# SARIF 2.1.0 for CI/code scanning
baysoz-h1desync scan tests/fixtures/ --format sarif -o results.sarif

# compare two requests
baysoz-h1desync diff clean.http suspicious.http

# emit a framing witness
baysoz-h1desync witness suspicious.http --format json

# list rules
baysoz-h1desync rules
```

## Real CLI output
```text
$ baysoz-h1desync --version
baysoz-h1desync 0.1.0 — by Baysöz Labs <baysozlabs@proton.me>

$ baysoz-h1desync scan tests/fixtures/cl_te.http
baysoz-h1desync 0.1.0 — by Baysöz Labs <baysozlabs@proton.me>

[FAIL] tests/fixtures/cl_te.http
  request: POST / HTTP/1.1
  findings: 2 (critical=2 high=0 medium=0 low=0)
  profiles:
    - rfc_strict: reject (both Content-Length and Transfer-Encoding present (ambiguous))
    - cl_priority: content-length (both CL and TE present; profile prioritizes Content-Length)
    - te_priority: chunked (both CL and TE present; profile prioritizes Transfer-Encoding)
    - lenient_line_endings: chunked (both CL and TE present; profile prioritizes Transfer-Encoding)
    - obs_fold_tolerant: reject (both Content-Length and Transfer-Encoding present (ambiguous))
  [CRITICAL] H1D001 Content-Length and Transfer-Encoding both present
    Request contains both Content-Length and Transfer-Encoding headers.
    evidence: {"content_length_values": ["6"], "transfer_encoding_values": ["chunked"]}
    fix: Remove one framing header. Prefer Transfer-Encoding: chunked only when necessary and ensure all hops reject ambiguous framing.
  [CRITICAL] H1D011 Parser differential: framing disagreement detected
    Parser profiles disagree on request framing: rfc_strict=reject, cl_priority=content-length, te_priority=chunked, lenient_line_endings=chunked, obs_fold_tolerant=reject
    evidence: {"decisions": {"cl_priority": "content-length", "lenient_line_endings": "chunked", "obs_fold_tolerant": "reject", "rfc_strict": "reject", "te_priority": "chunked"}, "profiles": {"cl_priority": {"content_length": 6, "decision": "content-length", "flags": ["conflict:cl+te", "resolution:cl"], "profile": "cl_priority", "reason": "both CL and TE present; profile prioritizes Content-Length", "transfer_encoding": "chunked"}, ...}}
    fix: Eliminate framing ambiguity. Enforce RFC-strict parsing at all hops and reject messages with CL/TE conflicts or malformed framing.

summary: critical=2 high=0 medium=0 low=0 info=0 files=1
```

## Exit codes
- `0`: no findings at/above selected threshold
- `2`: findings met `--fail-on` threshold (`high` by default)
- `1`: operational/input error

## Architecture
See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

```mermaid
flowchart LR
    A[Raw HTTP/1 request] --> B[Evidence parser]
    B --> C[Profile evaluator]
    B --> D[Rule engine]
    C --> E[Differential detector]
    D --> F[ScanReport]
    E --> F
    F --> G[text]
    F --> H[JSON]
    F --> I[SARIF 2.1.0]
```

## Development
```bash
uv venv
uv pip install -e .
uv pip install pytest ruff
uv run pytest -q
uv run ruff check --select E,F,W,S,B .
```

## Security
See [SECURITY.md](SECURITY.md). Report issues to **Baysöz Labs** at <baysozlabs@proton.me>.

## License
MIT — Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>. See [LICENSE](LICENSE).

## Attribution
`baysoz-h1desync` is built and maintained by **Baysöz Labs** (<baysozlabs@proton.me>).
