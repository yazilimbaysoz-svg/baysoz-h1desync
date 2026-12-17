# Changelog

All notable changes to **baysoz-h1desync** by **Baysöz Labs** (<baysozlabs@proton.me>) are documented here.

## [0.1.0] - 2026-12-17

### Added
- Initial release of `baysoz-h1desync`.
- Evidence-preserving HTTP/1.1 request parser (CRLF/bare-LF/obs-fold/space-before-colon signals).
- Five parser profiles for framing differential analysis: `rfc_strict`, `cl_priority`, `te_priority`, `lenient_line_endings`, `obs_fold_tolerant`.
- 16 detection rules covering CL/TE ambiguity, obfuscation, duplicate/conflicting headers, line-ending anomalies, and parser differentials.
- CLI commands: `scan`, `diff`, `witness`, `rules`, `--version`.
- Output formats: text, JSON, SARIF 2.1.0.
- Test suite, CI workflow, and project documentation.
