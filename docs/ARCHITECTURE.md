# Architecture — baysoz-h1desync

**Baysöz Labs** (<baysozlabs@proton.me>)

## Overview
`baysoz-h1desync` is a deterministic offline oracle. It reads raw HTTP/1.x request captures, parses them into an evidence-preserving model, evaluates framing decisions under multiple parser profiles, runs security rules, and emits reports (text/JSON/SARIF).

```
raw request (.http/.req/.txt/.raw)
        |
        v
  parser.parse_request  ----> ParsedRequest (headers, line endings, obs-fold, errors)
        |                              |
        |                              v
        |                    rules/engine.analyze_request
        |                              |
        +--> profiles.evaluate_all --> ProfileResult per profile
                                       |
                                       v
                                 ScanReport (findings + profile decisions)
                                       |
                         +-------------+-------------+
                         v             v             v
                       text          JSON        SARIF 2.1.0
```

## Modules
- `model.py` — dataclasses/enums: `Severity`, `FramingDecision`, `HeaderField`, `ParsedRequest`, `Finding`, `ProfileResult`, `ScanReport`.
- `parser.py` — tolerant byte/latin-1 parser. Normalizes line endings for analysis but records CRLF/bare-LF/bare-CR stats; preserves raw header names/values and obs-fold evidence.
- `profiles.py` — explicit parser models:
  - `rfc_strict`: rejects ambiguity/bare-LF/obs-fold/obfuscated TE.
  - `cl_priority`: prefers Content-Length on CL+TE conflict (proxy-like hazard model).
  - `te_priority`: prefers Transfer-Encoding on CL+TE conflict (backend-like hazard model).
  - `lenient_line_endings`: accepts bare LF/obs-fold and unknown TE tokens.
  - `obs_fold_tolerant`: legacy obs-fold acceptance but otherwise strict.
- `rules.py` — rule registry (H1D001-H1D016) with severity, description, remediation.
- `engine.py` — orchestrates parsing, profile evaluation, rule checks, differential detection, dedupe/sort, and report assembly.
- `sarif.py` — SARIF 2.1.0 builder mapping findings to rules/results.
- `cli.py` — argparse CLI: `scan`, `diff`, `witness`, `rules`, `--version`.

## Detection model
### Evidence rules
Rules flag concrete malformed/ambiguous inputs (CL+TE, multiple CL, conflicting CL, invalid CL, TE obfuscation, bare LF, obs-fold, missing/duplicate Host, space-before-colon, TE not final chunked, TE on non-HTTP/1.1).

### Differential rule
`H1D011` fires when modeled profiles disagree on framing decision (`CONTENT_LENGTH` vs `CHUNKED` vs `REJECT` vs `NONE`). CL-vs-TE disagreement is escalated to CRITICAL.

## Trust boundaries / security posture
- Input is untrusted: parser never executes payloads, never follows network targets, never decodes chunk bodies into execution.
- No external dependencies; no network I/O.
- Output is deterministic for same input/profile selection.
- SARIF/text output escapes/serializes data; no shell evaluation.

## Extensibility
- Add profiles in `profiles.py` without changing rule engine.
- Add rules in `rules.py` and wire in `engine.py`.
- Future: chunked-body syntax validator, request-smuggling payload corpus generator, HTTP/1 parsing golden fixtures.

## Limitations
- Profiles are explicit models, not byte-perfect emulations of specific vendor parsers.
- Body length is not fully consumed according to chunked framing; tool focuses on boundary ambiguity signals.
- No live probing by design (offline oracle).
