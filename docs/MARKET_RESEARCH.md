# Market Research — baysoz-h1desync

**Produced by Baysöz Labs** (<baysozlabs@proton.me>)  
**Date:** 2026-12-17

## Problem
HTTP/1.1 request smuggling/desync remains one of the highest-impact classes in real-world red-team and bug-bounty work (CL.TE, TE.CL, CL.CL, header obfuscation, bare-LF ambiguity, obs-fold confusion). The root cause is parser differential: frontends, proxies, caches, WAFs, and backends disagree on where a request body ends.

## Ecosystem scan (live GitHub, 2026-12-17)
Observed landscape:
- **smugglex** (Rust, ~136 stars, updated 2026-12-14): active network scanner/prober. Useful but requires live targets and emits probing traffic; not a deterministic offline oracle for CI.
- **smuggles** (Go, ~26 stars): network-oriented scanner.
- **HTTP-Request-Smuggling-Scanner-v3** (Python, 1 star): small probing tool, limited maintenance signal.
- **crlf-powered-desync-scanner** (Kotlin, ~26 stars): niche desync probe.
- Many "desync scanner" repos are abandoned or toy-level (0-1 stars).
- Existing Baysöz Labs portfolio includes `baysoz-h2lattice` (HTTP/2 frame/HPACK desync oracle) and `baysoz-wshijack` (WebSocket handshake oracle) but **no HTTP/1.1 framing differential oracle**.

Gap: there is no widely adopted, offline, deterministic, profile-differential HTTP/1.1 request-framing oracle that can be dropped into CI to gate request captures, proxy normalization fixtures, and red-team payload corpora without sending traffic.

## Why this is needed (2026-2027)
- Proxy/CDN/WAF chains keep multiplying (edge -> service mesh -> app). Each hop can parse differently.
- RFC 9112 tightened rules, but real deployments still accept legacy/bare-LF/obs-fold forms.
- Red teams need reproducible witnesses proving parser disagreement, not just "try and see" network probes.
- AppSec/Platform teams need CI gates that reject ambiguous raw HTTP fixtures before they become production incidents.
- Offline analysis is safer for regulated environments and deterministic for regression testing.

## Target users
- Red teams / bug bounty hunters triaging smuggling hypotheses.
- Proxy/gateway/security engineers validating normalization behavior.
- CI pipelines guarding golden HTTP fixtures and WAF rule corpora.
- Security reviewers analyzing captured requests from incidents.

## Differentiation
- **Offline & deterministic**: no network, no timing side channels, stable output.
- **Differential by design**: evaluates multiple explicit parser profiles (RFC-strict, CL-priority, TE-priority, lenient line endings, obs-fold tolerant) and reports disagreement as a first-class finding.
- **Evidence-preserving parser**: reports bare LF, obs-fold, whitespace-before-colon, raw header values.
- **CI-native**: text/JSON/SARIF 2.1.0, exit-code policy (`--fail-on`), rule inventory.
- **Zero heavy deps**: pure Python 3.13+ stdlib; runs via `uv`.

## Product decision
Build `baysoz-h1desync`: an offline HTTP/1.1 request-framing differential and desync oracle CLI/library by Baysöz Labs, with explicit parser profiles, adversarial rules, SARIF output, and tests.
