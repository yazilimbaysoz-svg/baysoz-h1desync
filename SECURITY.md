# Security Policy — baysoz-h1desync

**Baysöz Labs** (<baysozlabs@proton.me>)

## Scope
`baysoz-h1desync` is an offline HTTP/1.1 request-framing differential and desync oracle. It analyzes local request captures and emits findings; it does not send network traffic.

## Supported versions
| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Reporting a vulnerability
Please report security issues privately to **Baysöz Labs** at <baysozlabs@proton.me>.

Include:
- affected version (`baysoz-h1desync --version`)
- reproduction input (sanitized request capture)
- expected vs actual behavior
- impact assessment (e.g., missed detection / false positive / parser crash)

We aim to acknowledge reports within 5 business days.

## Security design notes
- No network probing, no remote fetches, no telemetry.
- No dynamic code execution, no deserialization of untrusted object formats.
- Dependencies are limited to Python stdlib for runtime; dev tools are pinned by minimum versions in `pyproject.toml`.
- CLI exits non-zero on selected risk thresholds for CI gating.
- SARIF output follows SARIF 2.1.0 schema structure.

## Safe use
This tool is intended for defensive validation, red-team analysis, and CI conformance checks. Do not use it to attack systems without authorization.
