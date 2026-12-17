# PLAN — baysoz-h1desync

## Mission
Deliver an offline HTTP/1.1 request-framing differential and desync oracle for red teams and proxy/security engineers. The tool statically analyzes raw HTTP/1 request captures, models how distinct parser profiles frame message boundaries, and flags ambiguities that create request-smuggling/desync risk. Deterministic, zero-network, CI-gatable.

## Scope
- Parse raw HTTP/1.1 request bytes/text (CRLF/LF tolerant reader with explicit normalization report).
- Extract request-line, headers, and body boundary signals (Content-Length, Transfer-Encoding, connection tokens).
- Evaluate with multiple parser profiles (model-based): `rfc_strict`, `cl_priority`, `te_priority`, `lenient_line_endings`, `obs_fold_tolerant`.
- Detect hazards: CL.TE/TE.CL conflict, multiple Content-Length, invalid Content-Length, TE obfuscation, duplicate/conflicting framing headers, obs-fold header injection, bare LF, missing Host, ambiguous body length, smuggle-preamble payloads.
- Differential engine: compute per-profile framing decision and emit DESYNC_RISK when profiles disagree.
- Witness generator: emit normalized/canonicalized request forms for regression tests.
- Outputs: human text, JSON, SARIF 2.1.0.
- CLI: `scan`, `diff`, `witness`, `rules`, `--version`.

## Non-goals
- No live network probing, no traffic generation, no proxy exploitation.
- No LLMs, no external services, no heavy runtime dependencies.
- Not a claim of byte-exact parity with any specific vendor implementation; profiles are documented models.

## Quality gates
- `uv venv && uv pip install -e . && uv pip install pytest && uv run pytest -q`
- `ruff check --select E,F,W,S,B .`
- `semgrep --config p/default --error .`
- Supreme Grand Jury Tribunal: live CLI execution against adversarial fixtures with zero stubs/hallucinations, unanimous PASS.

## Release
- GitHub public repo under `yazilimbaysoz-svg` with CI, docs, MIT license, Baysöz Labs attribution.
